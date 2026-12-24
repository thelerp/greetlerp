use std::{
    env,
    ffi::CString,
    os::unix::{
        io::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        net::UnixDatagram,
    },
    path::Path,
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

/// Returns true if the session environment explicitly opts into seamless 2-VT
/// `KD_GRAPHICS` handover (`XDG_SESSION_TYPE=wayland` and
/// `GREETD_SEAMLESS_HANDOVER=1`). Checks the last entry of each variable to
/// match `putenv` semantics so non-participating Wayland compositors (e.g.
/// KDE Plasma / GNOME), X11 (`startx`/`Xorg`), and `tty` sessions receive a
/// clean single-VT handoff without `KD_GRAPHICS` pre-locking or leaked
/// `GREETD_SEAMLESS_READY_FD` pipes.
pub fn is_seamless_handover_env(env: &[String]) -> bool {
    let last_type = env
        .iter()
        .rev()
        .find_map(|e| e.strip_prefix("XDG_SESSION_TYPE="));
    let last_seamless = env
        .iter()
        .rev()
        .find_map(|e| e.strip_prefix("GREETD_SEAMLESS_HANDOVER="));
    matches!(last_type, Some("wayland")) && matches!(last_seamless, Some("1"))
}

/// Returns true for internal greetd handover FD env vars that must never be
/// accepted from greeter- or user-supplied session environments.
fn is_internal_handover_env(entry: &str) -> bool {
    matches!(
        entry.split_once('=').map_or(entry, |(k, _)| k),
        "GREETD_SEAMLESS_READY_FD" | "GREETD_SEAMLESS_LOGOUT_FD"
    )
}
/// Returns true if the target VT should be placed into `KD_GRAPHICS` instead of
/// `KD_TEXT` + `term_clear()`.
pub(crate) fn should_use_graphics(graphics: bool, class: &SessionClass, env: &[String]) -> bool {
    graphics
        && match class {
            SessionClass::Greeter => true,
            SessionClass::User => is_seamless_handover_env(env),
        }
}

trait SessionRollback {
    fn restore_text_mode(&mut self);
    fn close_and_end_pam(&mut self);
}

struct WorkerRollback<'a, 'b> {
    pam: &'a mut PamSession<'b>,
    graphics_term: Option<terminal::Terminal>,
}

impl SessionRollback for WorkerRollback<'_, '_> {
    fn restore_text_mode(&mut self) {
        if let Some(term) = self.graphics_term.take() {
            let _ = term.kd_setmode(terminal::KdMode::Text);
        }
    }

    fn close_and_end_pam(&mut self) {
        let _ = self.pam.close_session(PamFlag::NONE);
        let _ = self.pam.setcred(PamFlag::DELETE_CRED);
        let _ = self.pam.end();
    }
}

struct GraphicsTermGuard(Option<terminal::Terminal>);

impl Drop for GraphicsTermGuard {
    fn drop(&mut self) {
        if let Some(term) = self.0.take() {
            let _ = term.kd_setmode(terminal::KdMode::Text);
        }
    }
}

fn run_with_session_rollback<T, R: SessionRollback, F: FnOnce(&mut R) -> Result<T, Error>>(
    rollback: &mut R,
    f: F,
) -> Result<T, Error> {
    match f(rollback) {
        Ok(val) => Ok(val),
        Err(err) => {
            rollback.restore_text_mode();
            rollback.close_and_end_pam();
            Err(err)
        }
    }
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
        #[serde(default)]
        has_ready_fd: bool,
        #[serde(default)]
        has_logout_fd: bool,
    },
    Cancel,
}

impl<'a> ParentToSessionChild<'a> {
    pub fn recv(
        sock: &UnixDatagram,
        data: &'a mut [u8; 10240],
    ) -> Result<ParentToSessionChild<'a>, Error> {
        let len = sock.recv(&mut data[..])?;
        if len == 0 {
            return Err("parent closed connection unexpectedly".into());
        }
        let msg = serde_json::from_slice(&data[..len])?;
        Ok(msg)
    }

    pub fn recv_with_fds(
        sock: &UnixDatagram,
        data: &'a mut [u8; 10240],
    ) -> Result<(ParentToSessionChild<'a>, Vec<OwnedFd>), Error> {
        let (len, received_fds) = recv_msg_with_fds(sock.as_raw_fd(), &mut data[..])?;
        if len == 0 {
            return Err("parent closed connection unexpectedly".into());
        }
        let msg = serde_json::from_slice(&data[..len])?;
        Ok((msg, received_fds))
    }
}

pub(crate) fn create_worker_socketpair() -> Result<(UnixDatagram, UnixDatagram), Error> {
    let mut fds = [0 as RawFd; 2];
    let res = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if res != 0 {
        return Err(format!(
            "could not create socketpair: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    let parent = unsafe { UnixDatagram::from_raw_fd(fds[0]) };
    let child = unsafe { UnixDatagram::from_raw_fd(fds[1]) };
    Ok((parent, child))
}

/// Send a datagram payload together with one or more file descriptors over a
/// Unix socket via `SCM_RIGHTS`.
pub(crate) fn send_msg_with_fds(
    sock_fd: RawFd,
    payload: &[u8],
    fds: &[RawFd],
) -> std::io::Result<usize> {
    #[repr(C)]
    union CmsgBuf {
        buf: [u8; 128],
        _align: libc::cmsghdr,
    }

    let fds_bytes = std::mem::size_of_val(fds);
    let space = if fds.is_empty() {
        0
    } else {
        (unsafe { libc::CMSG_SPACE(fds_bytes as u32) }) as usize
    };
    assert!(space <= std::mem::size_of::<CmsgBuf>());
    let mut cmsg_buf = CmsgBuf { buf: [0u8; 128] };

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
        msg.msg_controllen = space as _;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fds_bytes,
            );
        }
    }

    let n = unsafe { libc::sendmsg(sock_fd, &msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Receive a datagram payload and any `SCM_RIGHTS` file descriptors (always
/// marked `FD_CLOEXEC` via `MSG_CMSG_CLOEXEC`).
pub(crate) fn recv_msg_with_fds(
    sock_fd: RawFd,
    data: &mut [u8],
) -> std::io::Result<(usize, Vec<OwnedFd>)> {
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

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control message truncated while receiving SCM_RIGHTS fds",
            ));
        }

        let mut received_fds: Vec<OwnedFd> = Vec::new();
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
                            received_fds.push(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        return Ok((n as usize, received_fds));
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
        pam.putenv(&format!("GREETD_SOCK={listener_path}"))?;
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

    // Await start request from our parent (along with any deferred target VT
    // and seamless Frame-1 readiness / logout handover FDs).
    let (mut ready_fd, mut logout_fd) = match ParentToSessionChild::recv_with_fds(sock, &mut data)?
    {
        (
            ParentToSessionChild::Start {
                tty: override_tty,
                has_ready_fd,
                has_logout_fd,
            },
            fds,
        ) => {
            if let Some(new_tty) = override_tty {
                tty = new_tty;
            }
            let mut iter = fds.into_iter();
            let ready = if has_ready_fd { iter.next() } else { None };
            let logout = if has_logout_fd { iter.next() } else { None };
            (ready, logout)
        }
        (ParentToSessionChild::Cancel, _) => return Err("cancelled".into()),
        (msg, _) => return Err(format!("expected Start or Cancel, got: {msg:?}").into()),
    };
    if let Some(fd) = ready_fd.take() {
        ready_fd = Some(ensure_fd_above_stdio(fd)?);
    }
    if let Some(fd) = logout_fd.take() {
        if matches!(class, SessionClass::User) {
            logout_fd = Some(ensure_fd_above_stdio(fd)?);
        }
    }

    let pam_username = pam.get_user()?;

    let user = nix::unistd::User::from_name(&pam_username)?.ok_or("unable to get user info")?;

    // Make this process a session leader.
    setsid().map_err(|e| format!("unable to become session leader: {e}"))?;

    // For seamless graphics handovers, defer VT_ACTIVATE until after pam.open_session()
    // so keyring unlock and PAM session setup do not stall the active greeter VT.
    let mut deferred_vt_switch: Option<(terminal::Terminal, usize)> = None;
    let mut graphics_guard = GraphicsTermGuard(None);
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

            let target_term = terminal::Terminal::open(&path)?;
            let use_graphics = should_use_graphics(graphics, &class, &env);
            let defer_graphics = use_graphics && switch;

            if use_graphics && !defer_graphics {
                // Enter KD_GRAPHICS before activating the VT so fbcon doesn't flash.
                target_term.kd_setmode(terminal::KdMode::Graphics)?;
                graphics_guard.0 = Some(target_term);
                let term = graphics_guard.0.as_ref().unwrap();
                term.term_connect_pipes()?;
                term.term_take_ctty()?;
                if switch && vt != term.vt_get_current()? {
                    term.vt_setactivate(vt)?;
                }
            } else {
                if !use_graphics {
                    target_term.kd_setmode(terminal::KdMode::Text)?;
                    target_term.term_clear()?;
                }
                target_term.term_connect_pipes()?;
                target_term.term_take_ctty()?;
                if defer_graphics {
                    deferred_vt_switch = Some((target_term, vt));
                } else if switch && vt != target_term.vt_get_current()? {
                    target_term.vt_setactivate(vt)?;
                }
            }
        }
    }

    // Pass session environment to PAM before open_session (needed by pam_systemd).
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
        .filter(|e| !is_internal_handover_env(e))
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

    // Roll back KD_GRAPHICS and PAM session state on any post-open_session failure.
    let mut rollback = WorkerRollback {
        pam: &mut pam,
        graphics_term: graphics_guard.0.take(),
    };
    let child = run_with_session_rollback(&mut rollback, |rb| {
        // Configure KD_GRAPHICS and switch to the target graphics VT only after PAM session
        // setup (and keyring unlock) has succeeded, keeping the greeter VT untouched on error.
        if let Some((target_term, vt)) = deferred_vt_switch.take() {
            target_term.kd_setmode(terminal::KdMode::Graphics)?;
            rb.graphics_term = Some(target_term);
            let term = rb.graphics_term.as_ref().unwrap();
            if vt != term.vt_get_current()? {
                term.vt_setactivate(vt)?;
            }
        }

        // We are done with PAM, clear variables that the child will not need.
        _ = rb.pam.putenv("XDG_SESSION_CLASS");

        // Expose the Frame-1 readiness pipe and logout handover socket FDs only
        // to the session child, after pam.open_session() so PAM/logind do not
        // observe them.
        if let Some(ref fd) = ready_fd {
            rb.pam
                .putenv(&format!("GREETD_SEAMLESS_READY_FD={}", fd.as_raw_fd()))?;
        }
        if let Some(ref fd) = logout_fd {
            rb.pam
                .putenv(&format!("GREETD_SEAMLESS_LOGOUT_FD={}", fd.as_raw_fd()))?;
        }

        // Prepare some strings in C format that we'll need.
        let cusername = CString::new(user.name)?;
        let sh_argv = build_sh_argv(&cmd, source_profile)?;

        // Extract PAM environment for use with execve below.
        let pamenvlist = rb.pam.getenvlist()?;
        let envvec = pamenvlist.to_vec();

        // PAM is weird and gets upset if you exec from the process that opened
        // the session, registering it automatically as a log-out. Thus, we must
        // exec in a new child.
        let ready_raw_fd = ready_fd.as_ref().map(|f| f.as_raw_fd());
        let logout_raw_fd = logout_fd.as_ref().map(|f| f.as_raw_fd());
        #[allow(unreachable_code)]
        match unsafe { fork() }.map_err(|e| format!("unable to fork: {e}"))? {
            ForkResult::Parent { child, .. } => {
                // Close our copies in the session worker so ONLY the session
                // child holds them; EOF is then observed immediately if the
                // child closes them or exits.
                drop(ready_fd);
                drop(logout_fd);
                Ok(child)
            }
            ForkResult::Child => {
                // It is important that we do *not* return from here by
                // accidentally using '?'. The process *must* exit from within
                // this match arm.

                // Clear FD_CLOEXEC on seamless handover FDs ONLY in the session
                // child so the compositor inherits them across execve.
                for fd in [ready_raw_fd, logout_raw_fd].iter().flatten().copied() {
                    let mut cur_flags = FdFlag::from_bits_retain(
                        fcntl(fd, FcntlArg::F_GETFD).expect("unable to get handover fd flags"),
                    );
                    cur_flags.remove(FdFlag::FD_CLOEXEC);
                    fcntl(fd, FcntlArg::F_SETFD(cur_flags))
                        .expect("unable to clear cloexec on handover fd");
                }

                // Drop privileges to target user
                initgroups(&cusername, user.gid).expect("unable to init groups");
                setgid(user.gid).expect("unable to set GID");
                setuid(user.uid).expect("unable to set UID");

                // Set our parent death signal. setuid/setgid above resets the
                // death signal, which is why we do this here.
                prctl(PrctlOption::SET_PDEATHSIG(libc::SIGTERM))
                    .expect("unable to set death signal");

                // Change working directory
                if let Err(e) = env::set_current_dir(user.dir) {
                    eprintln!("unable to set working directory: {e}");
                }

                // Run
                execve(&sh_argv[0], &sh_argv, &envvec).expect("unable to exec");

                unreachable!("after exec");
            }
        }
    })?;
    // Retain the target VT fd for graphical user sessions so KD_TEXT is restored on exit;
    // greeters skip this so retiring during seamless handover leaves the VT intact.
    let user_graphics_guard = GraphicsTermGuard(
        matches!(class, SessionClass::User)
            .then(|| rollback.graphics_term.take())
            .flatten(),
    );
    drop(rollback);

    // Signal the inner PID to the parent process.
    SessionChildToParent::FinalChildPid(child.as_raw() as u64).send(sock)?;
    let _ = sock.shutdown(std::net::Shutdown::Both);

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

    drop(user_graphics_guard);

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

pub(crate) fn build_sh_argv(cmd: &[String], source_profile: bool) -> Result<Vec<CString>, Error> {
    if cmd.is_empty() {
        return Err("empty session command".into());
    }
    let profile_prefix = if source_profile {
        "[ -f /etc/profile ] && . /etc/profile; [ -f \"$HOME/.profile\" ] && . \"$HOME/.profile\"; "
    } else {
        ""
    };
    // Multi-element commands are already split into argv tokens (e.g. from .desktop Exec=);
    // single-element commands that point to a file path on disk are also executed directly
    // without shell word-splitting, while single-element shell command-lines (config.toml /
    // agreety) keep POSIX `sh -c` parsing.
    let use_argv = cmd.len() > 1 || Path::new(&cmd[0]).is_file();
    let mut argv = Vec::with_capacity(if use_argv { 4 + cmd.len() } else { 3 });
    argv.push(CString::new("/bin/sh")?);
    argv.push(CString::new("-c")?);
    if use_argv {
        argv.push(CString::new(format!("{profile_prefix}exec \"$@\""))?);
        argv.push(CString::new("--")?);
        for arg in cmd {
            argv.push(CString::new(arg.as_str())?);
        }
    } else {
        argv.push(CString::new(format!("{profile_prefix}exec {}", cmd[0]))?);
    }
    Ok(argv)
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
    fn seamless_handover_env_allowlist() {
        assert!(is_seamless_handover_env(&[
            "XDG_SESSION_TYPE=wayland".into(),
            "GREETD_SEAMLESS_HANDOVER=1".into(),
        ]));
        // Plain Wayland session without opt-in (e.g. KDE Plasma Wayland / GNOME) stays non-seamless.
        assert!(!is_seamless_handover_env(&[
            "XDG_SESSION_TYPE=wayland".into()
        ]));
        assert!(!is_seamless_handover_env(&[
            "XDG_SESSION_TYPE=x11".into(),
            "GREETD_SEAMLESS_HANDOVER=1".into(),
        ]));
        assert!(!is_seamless_handover_env(&[
            "XDG_SESSION_TYPE=tty".into(),
            "GREETD_SEAMLESS_HANDOVER=1".into(),
        ]));
        assert!(!is_seamless_handover_env(&[]));
        assert!(!is_seamless_handover_env(&[
            "XDG_SESSION_TYPE=wayland".into(),
            "GREETD_SEAMLESS_HANDOVER=1".into(),
            "GREETD_SEAMLESS_HANDOVER=0".into(),
        ]));
        assert!(is_seamless_handover_env(&[
            "XDG_SESSION_TYPE=tty".into(),
            "XDG_SESSION_TYPE=wayland".into(),
            "GREETD_SEAMLESS_HANDOVER=1".into(),
        ]));
    }

    #[test]
    fn start_message_scm_rights_roundtrip_and_cloexec() {
        let (parent, child) = create_worker_socketpair().expect("socketpair");

        let mut pipe_fds = [0 as RawFd; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let read_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };

        let (logout_parent, logout_child) = create_worker_socketpair().expect("logout socketpair");

        let msg = ParentToSessionChild::Start {
            tty: Some(TerminalMode::Terminal {
                path: "/dev/tty2".into(),
                vt: 2,
                switch: true,
                graphics: true,
            }),
            has_ready_fd: true,
            has_logout_fd: true,
        };
        let payload = serde_json::to_vec(&msg).expect("serialize");
        send_msg_with_fds(
            parent.as_raw_fd(),
            &payload,
            &[write_fd.as_raw_fd(), logout_child.as_raw_fd()],
        )
        .expect("sendmsg");
        drop(write_fd);
        drop(logout_child);

        let mut buf = [0u8; 10240];
        let (decoded, received_fds) =
            ParentToSessionChild::recv_with_fds(&child, &mut buf).expect("recv_with_fds");
        match decoded {
            ParentToSessionChild::Start {
                tty: Some(TerminalMode::Terminal { vt, graphics, .. }),
                has_ready_fd: true,
                has_logout_fd: true,
            } => {
                assert_eq!(vt, 2);
                assert!(graphics);
            }
            other => panic!("unexpected decoded message: {:?}", other),
        }

        assert_eq!(received_fds.len(), 2);
        let mut iter = received_fds.into_iter();
        let received_fd = iter.next().expect("expected readiness pipe fd");
        let received_logout_fd = iter.next().expect("expected logout socket fd");
        for fd in [&received_fd, &received_logout_fd] {
            let flags = FdFlag::from_bits_retain(
                fcntl(fd.as_raw_fd(), FcntlArg::F_GETFD).expect("F_GETFD"),
            );
            assert!(
                flags.contains(FdFlag::FD_CLOEXEC),
                "received SCM_RIGHTS fd must start with FD_CLOEXEC set"
            );
        }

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

        let logout_req = b"L";
        let n = unsafe {
            libc::send(
                received_logout_fd.as_raw_fd(),
                logout_req.as_ptr().cast(),
                logout_req.len(),
                0,
            )
        };
        assert_eq!(n, 1);
        let mut lbuf = [0u8; 4];
        let n = logout_parent.recv(&mut lbuf).expect("recv logout req");
        assert_eq!(&lbuf[..n], b"L");
    }

    #[test]
    fn should_use_graphics_matrix() {
        let seamless_wayland = vec![
            "XDG_SESSION_TYPE=wayland".to_string(),
            "GREETD_SEAMLESS_HANDOVER=1".to_string(),
        ];
        let plain_wayland = vec!["XDG_SESSION_TYPE=wayland".to_string()];
        let x11 = vec![
            "XDG_SESSION_TYPE=x11".to_string(),
            "GREETD_SEAMLESS_HANDOVER=1".to_string(),
        ];
        let tty = vec!["XDG_SESSION_TYPE=tty".to_string()];
        let empty: Vec<String> = vec![];

        assert!(should_use_graphics(true, &SessionClass::Greeter, &empty));
        assert!(!should_use_graphics(
            false,
            &SessionClass::Greeter,
            &seamless_wayland
        ));
        assert!(should_use_graphics(
            true,
            &SessionClass::User,
            &seamless_wayland
        ));
        assert!(!should_use_graphics(
            true,
            &SessionClass::User,
            &plain_wayland
        ));
        assert!(!should_use_graphics(true, &SessionClass::User, &x11));
        assert!(!should_use_graphics(true, &SessionClass::User, &empty));
        assert!(!should_use_graphics(true, &SessionClass::User, &tty));
        assert!(!should_use_graphics(
            false,
            &SessionClass::User,
            &seamless_wayland
        ));
    }

    struct MockRollback {
        switched_to_graphics: bool,
        events: Vec<&'static str>,
    }

    impl SessionRollback for MockRollback {
        fn restore_text_mode(&mut self) {
            if self.switched_to_graphics {
                self.switched_to_graphics = false;
                self.events.push("kd_text");
            }
        }

        fn close_and_end_pam(&mut self) {
            self.events.push("pam_close_and_end");
        }
    }

    #[test]
    fn rollback_restores_kd_text_and_closes_pam_on_vt_setactivate_failure() {
        let mut rb = MockRollback {
            switched_to_graphics: false,
            events: vec![],
        };
        let res: Result<(), Error> = run_with_session_rollback(&mut rb, |rb| {
            rb.switched_to_graphics = true;
            Err("terminal: unable to setactivate: EBUSY".into())
        });
        assert!(res.is_err());
        assert_eq!(rb.events, vec!["kd_text", "pam_close_and_end"]);
    }

    #[test]
    fn rollback_restores_kd_text_and_closes_pam_on_fork_failure() {
        let mut rb = MockRollback {
            switched_to_graphics: true,
            events: vec![],
        };
        let res: Result<(), Error> =
            run_with_session_rollback(&mut rb, |_rb| Err("unable to fork: EAGAIN".into()));
        assert!(res.is_err());
        assert_eq!(rb.events, vec!["kd_text", "pam_close_and_end"]);
    }

    #[test]
    fn rollback_only_closes_pam_when_kd_graphics_not_entered() {
        let mut rb = MockRollback {
            switched_to_graphics: false,
            events: vec![],
        };
        let res: Result<(), Error> = run_with_session_rollback(&mut rb, |_rb| {
            Err("terminal: unable to set kernel display mode: EINVAL".into())
        });
        assert!(res.is_err());
        assert_eq!(rb.events, vec!["pam_close_and_end"]);
    }

    #[test]
    fn rollback_does_not_run_on_success() {
        let mut rb = MockRollback {
            switched_to_graphics: true,
            events: vec![],
        };
        let res = run_with_session_rollback(&mut rb, |_rb| Ok(42));
        assert_eq!(res.unwrap(), 42);
        assert!(rb.events.is_empty());
    }

    #[test]
    fn seqpacket_socketpair_delivers_eof_on_peer_drop() {
        let (parent, child) = create_worker_socketpair().expect("socketpair");
        drop(parent);
        let mut buf = [0u8; 10240];
        let err = ParentToSessionChild::recv(&child, &mut buf).unwrap_err();
        assert!(
            err.to_string().contains("closed connection"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn build_sh_argv_preserves_spaces_and_metacharacters() {
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf '%s|%s' \"$1\" \"$2\"".to_string(),
            "_".to_string(),
            "hello world; $(id)".to_string(),
            "a'b\"c $HOME".to_string(),
        ];
        let argv = build_sh_argv(&cmd, false).expect("argv");
        let strs: Vec<&str> = argv.iter().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(
            strs,
            vec![
                "/bin/sh",
                "-c",
                "exec \"$@\"",
                "--",
                "/bin/sh",
                "-c",
                "printf '%s|%s' \"$1\" \"$2\"",
                "_",
                "hello world; $(id)",
                "a'b\"c $HOME",
            ]
        );
        let out = std::process::Command::new(strs[0])
            .args(&strs[1..])
            .output()
            .expect("run sh");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "hello world; $(id)|a'b\"c $HOME"
        );

        let profile_argv = build_sh_argv(&cmd, true).expect("profile argv");
        assert!(profile_argv[2].to_str().unwrap().ends_with("exec \"$@\""));
        assert_eq!(profile_argv[3].to_str().unwrap(), "--");

        let single_shell = build_sh_argv(&["agreety --cmd /bin/sh".into()], false).expect("shell");
        assert_eq!(
            single_shell
                .iter()
                .map(|s| s.to_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["/bin/sh", "-c", "exec agreety --cmd /bin/sh"]
        );

        let dir = std::env::temp_dir().join(format!("greetd-exec-space-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spaced_bin = dir.join("my session");
        std::fs::write(&spaced_bin, "#!/bin/sh\nexit 0\n").unwrap();
        let single_file = build_sh_argv(&[spaced_bin.to_string_lossy().into_owned()], false)
            .expect("spaced file");
        assert_eq!(single_file[2].to_str().unwrap(), "exec \"$@\"");
        assert_eq!(single_file[3].to_str().unwrap(), "--");
        assert_eq!(
            single_file[4].to_str().unwrap(),
            spaced_bin.to_str().unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);

        assert!(build_sh_argv(&[], false).is_err());
    }
}
