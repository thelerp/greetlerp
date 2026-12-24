mod ioctl;

use crate::error::Error;
use nix::{
    fcntl::{open, OFlag},
    sys::stat::Mode,
    unistd::{close, dup2, write},
};
use std::{
    ffi::CStr,
    os::unix::io::{BorrowedFd, RawFd},
};

#[allow(dead_code)]
pub enum KdMode {
    Text,
    Graphics,
}

impl KdMode {
    fn to_const(&self) -> i32 {
        match self {
            KdMode::Text => ioctl::KDTEXT,
            KdMode::Graphics => ioctl::KDGRAPHICS,
        }
    }
}

pub struct Terminal {
    fd: RawFd,
    autoclose: bool,
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if self.autoclose {
            close(self.fd).unwrap();
        }
    }
}

/// Returns true when the currently active VT is wedged in Linux's broken
/// `VT_AUTO + KD_GRAPHICS` state (e.g. a crashed compositor died, the kernel
/// reset `vt_mode` to `VT_AUTO`, and `KD_GRAPHICS` remained set). Switching
/// away from such a VT hangs `VT_WAITACTIVE` indefinitely unless `KD_TEXT` is
/// restored first (matching GDM `fix_terminal_vt_mode` and SDDM `fixVtMode`).
fn needs_vt_auto_graphics_repair(
    active_vt: Option<usize>,
    target_vt: usize,
    vt_mode: u8,
    kd_mode: i32,
) -> bool {
    active_vt != Some(target_vt) && vt_mode == ioctl::VT_AUTO && kd_mode == ioctl::KDGRAPHICS
}

fn ttyname_r(fd: RawFd) -> Result<String, Error> {
    let mut arr: [u8; 32] = [0; 32];
    let buf = (&raw mut arr[0]).cast::<libc::c_char>();
    let res = unsafe { libc::ttyname_r(fd as libc::c_int, buf, 31) };
    if res != 0 {
        return Err("ttyname_r failed".into());
    }
    let cs = (&raw const arr[0]).cast::<libc::c_char>();
    let len = unsafe { libc::strnlen(cs, 31) };
    let s = CStr::from_bytes_with_nul(&arr[..=len])
        .map_err(|e| Error::Other(format!("ttyname_r result conversion failed: {e}")))?;
    Ok(s.to_str()
        .map_err(|e| Error::Other(format!("ttyname_r result conversion failed: {e}")))?
        .to_string())
}

impl Terminal {
    /// Open the terminal file for the specified terminal number.
    pub fn open(terminal: &str) -> Result<Terminal, Error> {
        let res = open(
            terminal,
            OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o666),
        );
        match res {
            Ok(fd) => Ok(Terminal {
                fd,
                autoclose: true,
            }),
            Err(e) => Err(format!("terminal: unable to open: {e}").into()),
        }
    }

    /// Open the terminal from stdin
    pub fn stdin() -> Terminal {
        Terminal {
            fd: 0 as RawFd,
            autoclose: false,
        }
    }

    /// Returns the name of the TTY
    pub fn ttyname(&self) -> Result<String, Error> {
        ttyname_r(self.fd)
    }

    /// Set the kernel display to either graphics or text mode. Graphivs mode
    /// disables the kernel console on this VT, and also disables blanking
    /// between VT switches if both source and target VT is in graphics mode.
    pub fn kd_setmode(&self, mode: KdMode) -> Result<(), Error> {
        let mode = mode.to_const();
        let ret = unsafe { ioctl::kd_setmode(self.fd, mode) };

        if let Err(v) = ret {
            Err(format!("terminal: unable to set kernel display mode: {v}").into())
        } else {
            Ok(())
        }
    }

    /// Switches to the specified VT and waits for completion of switch.
    fn vt_activate(&self, target_vt: usize) -> Result<(), Error> {
        if let Err(v) = unsafe { ioctl::vt_activate(self.fd, target_vt as i32) } {
            return Err(format!("terminal: unable to activate: {v}").into());
        }
        if let Err(v) = unsafe { ioctl::vt_waitactive(self.fd, target_vt as i32) } {
            return Err(format!("terminal: unable to wait for activation: {v}").into());
        }
        Ok(())
    }

    /// Waits for specified VT to become active.
    pub fn vt_waitactive(&self, target_vt: usize) -> Result<(), Error> {
        if let Err(v) = unsafe { ioctl::vt_waitactive(self.fd, target_vt as i32) } {
            return Err(format!("terminal: unable to wait for activation: {v}").into());
        }
        Ok(())
    }

    /// Set the VT mode to `VT_AUTO` with everything cleared.
    fn vt_mode_clean(&self) -> Result<(), Error> {
        let mode = ioctl::vt_mode {
            mode: ioctl::VT_AUTO,
            waitv: 0,
            relsig: 0,
            acqsig: 0,
            frsig: 0,
        };
        let res = unsafe { ioctl::vt_setmode(self.fd, &mode) };

        if let Err(v) = res {
            Err(format!("terminal: unable to set vt mode: {v}").into())
        } else {
            Ok(())
        }
    }

    /// Query the kernel display mode (`KDTEXT` or `KDGRAPHICS`) on this VT.
    fn kd_getmode(&self) -> Result<i32, Error> {
        let mut mode: libc::c_int = 0;
        let ret = unsafe { ioctl::kd_getmode(self.fd, &raw mut mode) };
        if let Err(v) = ret {
            Err(format!("terminal: unable to get kernel display mode: {v}").into())
        } else {
            Ok(mode)
        }
    }

    /// Query the VT switching mode (`VT_AUTO` / `VT_PROCESS`) on this VT.
    fn vt_getmode(&self) -> Result<ioctl::vt_mode, Error> {
        let mut mode = ioctl::vt_mode {
            mode: 0,
            waitv: 0,
            relsig: 0,
            acqsig: 0,
            frsig: 0,
        };
        let ret = unsafe { ioctl::vt_getmode(self.fd, &raw mut mode) };
        if let Err(v) = ret {
            Err(format!("terminal: unable to get vt mode: {v}").into())
        } else {
            Ok(mode)
        }
    }

    /// Best-effort repair of `/dev/tty0` if a crashed compositor or previous DM
    /// left the active VT wedged in `VT_AUTO + KD_GRAPHICS`. Never disturbs a
    /// live compositor holding `VT_PROCESS`, and never modifies `target_vt`.
    fn repair_active_vt_if_wedged(target_vt: usize) {
        let Ok(active_term) = Terminal::open("/dev/tty0") else {
            return;
        };
        let active_vt = active_term.vt_get_current().ok();
        let (Ok(vt_mode), Ok(kd_mode)) = (active_term.vt_getmode(), active_term.kd_getmode())
        else {
            return;
        };
        if needs_vt_auto_graphics_repair(active_vt, target_vt, vt_mode.mode, kd_mode) {
            eprintln!(
                "terminal: active VT {:?} stuck in VT_AUTO + KD_GRAPHICS; resetting to KD_TEXT before switching to VT {target_vt}",
                active_vt
            );
            let _ = active_term.kd_setmode(KdMode::Text);
        }
    }

    /// Set a VT mode, switch to the VT and wait for its activation. On Linux,
    /// this will use `VT_SETACTIVATE`, which will both set the mode and switch
    /// to the VT under the kernel console lock. On other platforms,
    /// `VT_SETMODE` followed by `VT_ACTIVATE` is used. For all platforms,
    /// `VT_WAITACTIVE` is used to wait for shell activation.
    pub fn vt_setactivate(&self, target_vt: usize) -> Result<(), Error> {
        if cfg!(target_os = "linux") {
            Self::repair_active_vt_if_wedged(target_vt);
            let arg = ioctl::vt_setactivate {
                console: target_vt as u32,
                mode: ioctl::vt_mode {
                    mode: ioctl::VT_AUTO,
                    waitv: 0,
                    relsig: 0,
                    acqsig: 0,
                    frsig: 0,
                },
            };
            if let Err(v) = unsafe { ioctl::vt_setactivate(self.fd, &arg) } {
                return Err(format!("terminal: unable to setactivate: {v}").into());
            }
            if let Err(v) = unsafe { ioctl::vt_waitactive(self.fd, target_vt as i32) } {
                return Err(format!("terminal: unable to wait for activation: {v}").into());
            }
        } else {
            self.vt_mode_clean()?;
            self.vt_activate(target_vt)?;
        }
        Ok(())
    }

    /// Retrieves the current VT number.
    pub fn vt_get_current(&self) -> Result<usize, Error> {
        let mut state = ioctl::vt_state {
            v_active: 0,
            v_signal: 0,
            v_state: 0,
        };
        let res = unsafe { ioctl::vt_getstate(self.fd, &raw mut state) };

        if let Err(v) = res {
            Err(format!("terminal: unable to get current vt: {v}").into())
        } else if state.v_active < 1 {
            Err(format!("terminal: current vt invalid: {}", state.v_active).into())
        } else {
            Ok(state.v_active as usize)
        }
    }

    /// Find the next unallocated VT, allocate it and return the number. Note
    /// that allocation does not mean exclusivity, and another process may take
    /// and use the VT before you get to it.
    pub fn vt_get_next(&self) -> Result<usize, Error> {
        let mut next_vt: libc::c_int = 0;
        let res = unsafe { ioctl::vt_openqry(self.fd, &raw mut next_vt) };

        if let Err(v) = res {
            Err(format!("terminal: unable to get next vt: {v}").into())
        } else if next_vt < 1 {
            Err(format!("terminal: next vt invalid: {next_vt}").into())
        } else {
            Ok(next_vt as usize)
        }
    }

    /// Best-effort deallocation of an unused, inactive VT on Linux so
    /// `VT_OPENQRY` can reuse it on subsequent seamless handovers without
    /// climbing VT numbers across login/logout cycles.
    pub fn vt_disallocate(&self, target_vt: usize) -> Result<(), Error> {
        if cfg!(target_os = "linux") && target_vt > 1 {
            if let Err(v) = unsafe { ioctl::vt_disallocate(self.fd, target_vt as i32) } {
                return Err(format!("terminal: unable to disallocate vt {target_vt}: {v}").into());
            }
        }
        Ok(())
    }

    /// Hook up stdin, stdout and stderr of the current process ot this
    /// terminal.
    pub fn term_connect_pipes(&self) -> Result<(), Error> {
        let res = dup2(self.fd, 0)
            .and_then(|_| dup2(self.fd, 1))
            .and_then(|_| dup2(self.fd, 2));

        if let Err(v) = res {
            Err(format!("terminal: unable to connect pipes: {v}").into())
        } else {
            Ok(())
        }
    }

    /// Clear this terminal by sending the appropciate escape codes to it. Only
    /// affects text mode.
    pub fn term_clear(&self) -> Result<(), Error> {
        let res = write(unsafe { BorrowedFd::borrow_raw(self.fd) }, b"\x1B[H\x1B[2J");
        if let Err(v) = res {
            Err(format!("terminal: unable to clear: {v}").into())
        } else {
            Ok(())
        }
    }

    // Forcibly take control of the terminal referred to by this fd.
    pub fn term_take_ctty(&self) -> Result<(), Error> {
        let res = unsafe { ioctl::term_tiocsctty(self.fd, 1) };

        match res {
            Err(e) => Err(format!("terminal: unable to take controlling terminal: {e}").into()),
            Ok(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ioctl, needs_vt_auto_graphics_repair};

    #[test]
    fn repairs_wedged_vt_auto_kd_graphics_on_other_vt() {
        assert!(needs_vt_auto_graphics_repair(
            Some(1),
            2,
            ioctl::VT_AUTO,
            ioctl::KDGRAPHICS,
        ));
        // Unknown active VT number still repairs when stuck in VT_AUTO + KD_GRAPHICS.
        assert!(needs_vt_auto_graphics_repair(
            None,
            2,
            ioctl::VT_AUTO,
            ioctl::KDGRAPHICS,
        ));
    }

    #[test]
    fn does_not_disturb_live_compositor_or_text_vt_or_target_vt() {
        // Live compositor managing its VT via VT_PROCESS (seamless handover).
        assert!(!needs_vt_auto_graphics_repair(
            Some(1),
            2,
            ioctl::VT_PROCESS,
            ioctl::KDGRAPHICS,
        ));
        // Normal text VT.
        assert!(!needs_vt_auto_graphics_repair(
            Some(1),
            2,
            ioctl::VT_AUTO,
            ioctl::KDTEXT,
        ));
        // Already on target VT: never clobber KD_GRAPHICS on the target itself.
        assert!(!needs_vt_auto_graphics_repair(
            Some(2),
            2,
            ioctl::VT_AUTO,
            ioctl::KDGRAPHICS,
        ));
    }
}
