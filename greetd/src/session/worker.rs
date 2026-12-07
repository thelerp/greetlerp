use std::{
    env,
    ffi::CString,
    os::unix::{
        io::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        net::UnixDatagram,
    },
};

use nix::{
    fcntl::{fcntl, FcntlArg, FdFlag},
    sys::wait::waitpid,
    unistd::{execve, fork, initgroups, setgid, setsid, setuid, ForkResult},
};
use pam_sys::{PamFlag, PamItemType};
use serde::{Deserialize, Serialize};

use super::{
    conv::SessionConv,
    prctl::{prctl, PrctlOption},
};
use crate::{
    error::Error,
    pam::{session::PamSession, PamError},
    terminal,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AuthMessageType {
    Visible,
    Secret,
    Info,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TerminalMode {
    Terminal {
        path: String,
        vt: usize,
        switch: bool,
        graphics: bool,
    },
    Stdin,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SessionClass {
    Greeter,
    User,
}

impl SessionClass {
    fn as_str(&self) -> &str {
        match self {
            SessionClass::Greeter => "greeter",
            SessionClass::User => "user",
        }
    }
}

/// Returns true if the session environment explicitly targets a graphical session
/// (Wayland or X11). Checks the last `XDG_SESSION_TYPE=` entry to match `putenv`
/// semantics so untyped or `tty` sessions always stay in `KD_TEXT`.
pub fn is_graphical_env(env: &[String]) -> bool {
    let last_type = env
        .iter()
        .rev()
        .find_map(|e| e.strip_prefix("XDG_SESSION_TYPE="));
    matches!(last_type, Some("wayland" | "x11"))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ParentToSessionChild<'a> {
    InitiateLogin {
        service: &'a str,
        class: SessionClass,
        user: &'a str,
        authenticate: bool,
        tty: TerminalMode,
        source_profile: bool,
        listener_path: &'a str,
    },
    PamResponse {
        resp: Option<String>,
    },
    Args {
        env: Vec<String>,
        cmd: Vec<String>,
    },
    Start {
        tty: Option<TerminalMode>,
    },
    Cancel,
}

impl<'a> ParentToSessionChild<'a> {
    pub fn recv(
        sock: &UnixDatagram,
        data: &'a mut [u8; 10240],
    ) -> Result<ParentToSessionChild<'a>, Error> {
        let len = sock.recv(&mut data[..])?;
        let msg = serde_json::from_slice(&data[..len])?;
        Ok(msg)
    }

    pub fn recv_with_fd(
        sock: &UnixDatagram,
        data: &'a mut [u8; 10240],
    ) -> Result<(ParentToSessionChild<'a>, Option<OwnedFd>), Error> {
        let (len, received_fd) = recv_msg_with_fd(sock.as_raw_fd(), &mut data[..])?;
        let msg = serde_json::from_slice(&data[..len])?;
        Ok((msg, received_fd))
    }
}

/// Send a datagram payload together with a single file descriptor over a Unix
/// socket via `SCM_RIGHTS`.
pub(crate) fn send_msg_with_fd(sock_fd: RawFd, payload: &[u8], fd: RawFd) -> std::io::Result<usize> {
    #[repr(C)]
    union CmsgBuf {
        buf: [u8; 64],
        _align: libc::cmsghdr,
    }

    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    assert!(space <= std::mem::size_of::<CmsgBuf>());
    let mut cmsg_buf = CmsgBuf { buf: [0u8; 64] };

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
    msg.msg_controllen = space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        assert!(!cmsg.is_null());
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&fd as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }

    let n = unsafe { libc::sendmsg(sock_fd, &msg, 0) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Receive a datagram payload and an optional `SCM_RIGHTS` file descriptor
/// (always marked `FD_CLOEXEC` via `MSG_CMSG_CLOEXEC`).
pub(crate) fn recv_msg_with_fd(
    sock_fd: RawFd,
    data: &mut [u8],
) -> std::io::Result<(usize, Option<OwnedFd>)> {
    #[repr(C)]
    union CmsgBuf {
        buf: [u8; 128],
        _align: libc::cmsghdr,
    }
    let mut cmsg_buf = CmsgBuf { buf: [0u8; 128] };
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: data.len(),
    };

    loop {
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
        msg.msg_controllen = std::mem::size_of::<CmsgBuf>() as _;

        let n = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        let mut received_fd: Option<OwnedFd> = None;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let cmsg_len = (*cmsg).cmsg_len as usize;
                    if cmsg_len > hdr_len {
                        let count = (cmsg_len - hdr_len) / std::mem::size_of::<RawFd>();
                        let data_ptr = libc::CMSG_DATA(cmsg);
                        for i in 0..count {
                            let mut raw_fd: RawFd = 0;
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(i * std::mem::size_of::<RawFd>()),
                                (&mut raw_fd as *mut RawFd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                            // Own every received fd so extras are closed cleanly on drop.
                            let owned = OwnedFd::from_raw_fd(raw_fd);
                            if received_fd.is_none() {
                                received_fd = Some(owned);
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        return Ok((n as usize, received_fd));
    }
}

/// Ensure an ancillary FD does not occupy stdin/stdout/stderr (0..=2) before
/// `term_connect_pipes()` runs `dup2(..., 0/1/2)`.
fn ensure_fd_above_stdio(fd: OwnedFd) -> Result<OwnedFd, Error> {
    if fd.as_raw_fd() > 2 {
        return Ok(fd);
    }
    let duped = fcntl(fd.as_raw_fd(), FcntlArg::F_DUPFD_CLOEXEC(3))?;
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SessionChildToParent {
    Success,
    Error(Error),
    PamMessage { style: AuthMessageType, msg: String },
    FinalChildPid(u64),
}

impl SessionChildToParent {
    pub fn send(&self, sock: &UnixDatagram) -> Result<(), Error> {
        let out = serde_json::to_vec(self)?;
        sock.send(&out)?;
        Ok(())
    }
}

/// The entry point for the session worker process. The session worker is
/// responsible for the entirety of the session setup and execution. It is
/// started by [`crate::session::interface::Session::start`].
fn worker(sock: &UnixDatagram) -> Result<(), Error> {
    let mut data = [0; 10240];
    let (service, class, user, authenticate, mut tty, source_profile, listener_path) =
        match ParentToSessionChild::recv(sock, &mut data)? {
            ParentToSessionChild::InitiateLogin {
                service,
                class,
                user,
                authenticate,
                tty,
                source_profile,
                listener_path,
            } => (
                service,
                class,
                user,
                authenticate,
                tty,
                source_profile,
                listener_path,
            ),
            ParentToSessionChild::Cancel => return Err("cancelled".into()),
            msg => return Err(format!("expected InitiateLogin or Cancel, got: {msg:?}").into()),
        };

    let conv = Box::pin(SessionConv::new(sock));
    let mut pam = PamSession::start(service, user, conv)?;

    if authenticate {
        pam.authenticate(PamFlag::NONE)?;
    }
    match pam.acct_mgmt(PamFlag::NONE) {
        Err(PamError::NewAuthTokenRequired(_)) => {
            pam.change_auth_token(PamFlag::CHANGE_EXPIRED_AUTHTOK)?;
        }
        Err(e) => return Err(e.into()),
        _ => {}
    };

    // Not the credentials you think.
    pam.setcred(PamFlag::ESTABLISH_CRED)?;

    // Mark authentication as a success.
    SessionChildToParent::Success.send(sock)?;

    // Add GREETD_SOCK if this is a greeter session - we do this early as we are about to reuse the
    // buffer, invalidating our borrow.
    if let SessionClass::Greeter = class {
        pam.putenv(&format!("GREETD_SOCK={}", &listener_path))?;
        if matches!(tty, TerminalMode::Terminal { graphics: true, .. }) {
            pam.putenv("GREETD_SEAMLESS_HANDOVER=1")?;
        }
    }

    // Fetch our arguments from the parent.
    let (env, cmd) = match ParentToSessionChild::recv(sock, &mut data)? {
        ParentToSessionChild::Args { env, cmd } => (env, cmd),
        ParentToSessionChild::Cancel => return Err("cancelled".into()),
        msg => return Err(format!("expected Args or Cancel, got: {msg:?}").into()),
    };

    SessionChildToParent::Success.send(sock)?;

    // Await start request from our parent (along with any deferred user VT and
    // seamless Frame-1 readiness pipe FD).
    let mut ready_fd = match ParentToSessionChild::recv_with_fd(sock, &mut data)? {
        (ParentToSessionChild::Start { tty: override_tty }, fd) => {
            if let Some(new_tty) = override_tty {
                tty = new_tty;
            }
            fd
        }
        (ParentToSessionChild::Cancel, _) => return Err("cancelled".into()),
        (msg, _) => return Err(format!("expected Start or Cancel, got: {msg:?}").into()),
    };
    if let Some(fd) = ready_fd.take() {
        ready_fd = Some(ensure_fd_above_stdio(fd)?);
    }

    let pam_username = pam.get_user()?;

    let user = nix::unistd::User::from_name(&pam_username)?.ok_or("unable to get user info")?;

    // Make this process a session leader.
    setsid().map_err(|e| format!("unable to become session leader: {e}"))?;

    // For seamless graphics handovers, defer VT_ACTIVATE until after pam.open_session()
    // so keyring unlock and PAM session setup do not stall the active greeter VT.
    let mut deferred_vt_switch: Option<(terminal::Terminal, usize)> = None;
    let mut target_vt: Option<usize> = None;

    match tty {
        TerminalMode::Stdin => (),
        TerminalMode::Terminal {
            path,
            vt,
            switch,
            graphics,
        } => {
            // Tell PAM what TTY we're targeting, which is used by logind.
            pam.set_item(PamItemType::TTY, &format!("tty{vt}"))?;
            target_vt = Some(vt);

            // Opening our target terminal.
            let target_term = terminal::Terminal::open(&path)?;

            let use_graphics = graphics
                && match class {
                    SessionClass::Greeter => true,
                    SessionClass::User => is_graphical_env(&env),
                };

            let defer_user_graphics = use_graphics && matches!(class, SessionClass::User) && switch;

            if use_graphics && !defer_user_graphics {
                // Set KD_GRAPHICS before activating the target VT so the kernel skips
                // fbcon and preserves scanout across graphics->graphics VT switches.
                target_term.kd_setmode(terminal::KdMode::Graphics)?;
            } else if !use_graphics {
                // Set the target VT mode to text for compatibility. Other login managers
                // set this to graphics, but that disallows start of textual applications,
                // which greetd aims to support.
                target_term.kd_setmode(terminal::KdMode::Text)?;

                // Clear TTY so that it will be empty when we switch to it.
                target_term.term_clear()?;
            }

            // Connect std(in|out|err), and make this our controlling TTY.
            target_term.term_connect_pipes()?;
            target_term.term_take_ctty()?;

            // A bit more work if a VT switch is required.
            if defer_user_graphics {
                deferred_vt_switch = Some((target_term, vt));
            } else if switch && vt != target_term.vt_get_current()? {
                // Perform a switch to the target VT, simultaneously resetting it to
                // VT_AUTO.
                target_term.vt_setactivate(vt)?;
            }
        }
    }

    // PAM has to be provided a bunch of environment variables before
    // open_session. We pass any environment variables from our greeter
    // through here as well. This allows them to affect PAM (more
    // specifically, pam_systemd.so), as well as make it easier to gather
    // and set all environment variables later.
    let prepared_env = [
        "XDG_SEAT=seat0".to_string(),
        format!("XDG_SESSION_CLASS={}", class.as_str()),
        format!("USER={}", user.name),
        format!("LOGNAME={}", user.name),
        format!("HOME={}", user.dir.to_string_lossy()),
        format!("SHELL={}", user.shell.to_string_lossy()),
        format!(
            "TERM={}",
            env::var("TERM").unwrap_or_else(|_| "linux".to_string())
        ),
    ];
    for e in env
        .iter()
        .filter(|e| !e.starts_with("GREETD_SEAMLESS_READY_FD="))
        .chain(prepared_env.iter())
    {
        pam.putenv(e)?;
    }
    if let Some(vt) = target_vt {
        // Set after greeter-supplied env so a greeter cannot spoof XDG_VTNR to pam_systemd.
        pam.putenv(&format!("XDG_VTNR={vt}"))?;
    }

    // Session time!
    pam.open_session(PamFlag::NONE)?;

    // Configure KD_GRAPHICS and switch to the target graphics VT only after PAM session
    // setup (and keyring unlock) has succeeded, keeping the greeter VT untouched on error.
    if let Some((target_term, vt)) = deferred_vt_switch.take() {
        target_term.kd_setmode(terminal::KdMode::Graphics)?;
        if vt != target_term.vt_get_current()? {
            target_term.vt_setactivate(vt)?;
        }
    }

    // We are done with PAM, clear variables that the child will not need.
    _ = pam.putenv("XDG_SESSION_CLASS");

    // Expose the Frame-1 readiness pipe FD only to the user session child,
    // after pam.open_session() so PAM modules/logind do not observe it.
    if let Some(ref fd) = ready_fd {
        pam.putenv(&format!("GREETD_SEAMLESS_READY_FD={}", fd.as_raw_fd()))?;
    }

    // Prepare some strings in C format that we'll need.
    let cusername = CString::new(user.name)?;
    let command = if source_profile {
        format!(
            "[ -f /etc/profile ] && . /etc/profile; [ -f $HOME/.profile ] && . $HOME/.profile; exec {}",
            cmd.join(" ")
        )
    } else {
        format!("exec {}", cmd.join(" "))
    };

    // Extract PAM environment for use with execve below.
    let pamenvlist = pam.getenvlist()?;
    let envvec = pamenvlist.to_vec();

    // PAM is weird and gets upset if you exec from the process that opened
    // the session, registering it automatically as a log-out. Thus, we must
    // exec in a new child.
    let ready_raw_fd = ready_fd.as_ref().map(|f| f.as_raw_fd());
    #[allow(unreachable_code)]
    let child = match unsafe { fork() }.map_err(|e| format!("unable to fork: {e}"))? {
        ForkResult::Parent { child, .. } => {
            // Close the write end in the session worker so ONLY the user
            // session child holds it; EOF is then observed immediately if the
            // child closes it or exits.
            drop(ready_fd);
            child
        }
        ForkResult::Child => {
            // It is important that we do *not* return from here by
            // accidentally using '?'. The process *must* exit from within
            // this match arm.

            // Clear FD_CLOEXEC on the seamless readiness pipe ONLY in the user
            // session child so the compositor inherits it across execve.
            if let Some(fd) = ready_raw_fd {
                let mut cur_flags = FdFlag::from_bits_retain(
                    fcntl(fd, FcntlArg::F_GETFD).expect("unable to get ready fd flags"),
                );
                cur_flags.remove(FdFlag::FD_CLOEXEC);
                fcntl(fd, FcntlArg::F_SETFD(cur_flags))
                    .expect("unable to clear cloexec on ready fd");
            }

            // Drop privileges to target user
            initgroups(&cusername, user.gid).expect("unable to init groups");
            setgid(user.gid).expect("unable to set GID");
            setuid(user.uid).expect("unable to set UID");

            // Set our parent death signal. setuid/setgid above resets the
            // death signal, which is why we do this here.
            prctl(PrctlOption::SET_PDEATHSIG(libc::SIGTERM)).expect("unable to set death signal");

            // Change working directory
            if let Err(e) = env::set_current_dir(user.dir) {
                eprintln!("unable to set working directory: {e}");
            }

            // Run
            let cpath = CString::new("/bin/sh").unwrap();

            execve(
                &cpath,
                &[
                    &cpath,
                    &CString::new("-c").unwrap(),
                    &CString::new(command).unwrap(),
                ],
                &envvec,
            )
            .expect("unable to exec");

            unreachable!("after exec");
        }
    };

    // Signal the inner PID to the parent process.
    SessionChildToParent::FinalChildPid(child.as_raw() as u64).send(sock)?;
    sock.shutdown(std::net::Shutdown::Both)?;

    // Set our parent death signal. setsid above resets the signal, hence our
    // late assignment, which is why we do this here.
    prctl(PrctlOption::SET_PDEATHSIG(libc::SIGTERM))?;

    // Wait for process to terminate, handling EINTR as necessary.
    loop {
        match waitpid(child, None) {
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                eprintln!("session: waitpid on inner child failed: {e}");
                break;
            }
            Ok(_) => break,
        }
    }

    // Close the session. This step requires root privileges to run, as it
    // will result in various forms of login teardown (including unmounting
    // home folders, telling logind that the session ended, etc.). This is
    // why we cannot drop privileges in this process, but must do it in the
    // inner-most child.
    pam.close_session(PamFlag::NONE)?;
    pam.setcred(PamFlag::DELETE_CRED)?;
    pam.end()?;

    Ok(())
}

pub fn main(sock: &UnixDatagram) -> Result<(), Error> {
    if let Err(e) = worker(sock) {
        SessionChildToParent::Error(e.clone()).send(sock)?;
        Err(e)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphical_env_allowlist() {
        assert!(is_graphical_env(&["XDG_SESSION_TYPE=wayland".into()]));
        assert!(is_graphical_env(&["XDG_SESSION_TYPE=x11".into()]));
        assert!(!is_graphical_env(&["XDG_SESSION_TYPE=tty".into()]));
        assert!(!is_graphical_env(&[]));
        assert!(!is_graphical_env(&["FOO=bar".into()]));
        assert!(!is_graphical_env(&[
            "XDG_SESSION_TYPE=wayland".into(),
            "XDG_SESSION_TYPE=tty".into(),
        ]));
        assert!(is_graphical_env(&[
            "XDG_SESSION_TYPE=tty".into(),
            "XDG_SESSION_TYPE=wayland".into(),
        ]));
    }

    #[test]
    fn start_message_scm_rights_roundtrip_and_cloexec() {
        let (parent, child) = UnixDatagram::pair().expect("socketpair");

        let mut pipe_fds = [0 as RawFd; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let read_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };

        let msg = ParentToSessionChild::Start {
            tty: Some(TerminalMode::Terminal {
                path: "/dev/tty2".into(),
                vt: 2,
                switch: true,
                graphics: true,
            }),
        };
        let payload = serde_json::to_vec(&msg).expect("serialize");
        send_msg_with_fd(parent.as_raw_fd(), &payload, write_fd.as_raw_fd()).expect("sendmsg");
        drop(write_fd);

        let mut buf = [0u8; 10240];
        let (decoded, received_fd) =
            ParentToSessionChild::recv_with_fd(&child, &mut buf).expect("recv_with_fd");
        match decoded {
            ParentToSessionChild::Start {
                tty: Some(TerminalMode::Terminal { vt, graphics, .. }),
            } => {
                assert_eq!(vt, 2);
                assert!(graphics);
            }
            other => panic!("unexpected decoded message: {:?}", other),
        }

        let received_fd = received_fd.expect("expected readiness pipe fd");
        let flags = FdFlag::from_bits_retain(
            fcntl(received_fd.as_raw_fd(), FcntlArg::F_GETFD).expect("F_GETFD"),
        );
        assert!(
            flags.contains(FdFlag::FD_CLOEXEC),
            "received SCM_RIGHTS fd must start with FD_CLOEXEC set"
        );

        let ready_byte = b"R";
        let written = unsafe {
            libc::write(
                received_fd.as_raw_fd(),
                ready_byte.as_ptr().cast(),
                ready_byte.len(),
            )
        };
        assert_eq!(written, 1);

        let mut got = [0u8; 1];
        let n = unsafe { libc::read(read_fd.as_raw_fd(), got.as_mut_ptr().cast(), got.len()) };
        assert_eq!(n, 1);
        assert_eq!(&got, b"R");
    }
}
