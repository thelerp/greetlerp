use std::{
    fs::File,
    os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::Path,
    rc::Rc,
    time::{Duration, Instant},
};

use nix::{
    fcntl::{fcntl, FcntlArg, OFlag},
    sys::wait::{waitpid, WaitPidFlag, WaitStatus},
    unistd::{alarm, Pid},
};
use tokio::{
    io::{unix::AsyncFd, Interest},
    sync::RwLock,
    task::JoinHandle,
    time::sleep,
};

use crate::{
    error::Error,
    scrambler::Scrambler,
    session::{
        interface::{Session, SessionChild, SessionState},
        worker::{
            is_graphical_env, AuthMessageType as SessAuthMessageType, SessionClass, TerminalMode,
        },
    },
    terminal::Terminal,
};
use greetd_ipc::AuthMessageType;

const SEAMLESS_READY_FALLBACK_TIMEOUT: Duration = Duration::from_secs(5);
const RETIRE_TERM_INTERVAL: Duration = Duration::from_secs(1);
const RETIRE_KILL_AFTER: Duration = Duration::from_secs(5);

struct SessionChildSet {
    child: SessionChild,
    time: Instant,
    is_greeter: bool,
}

struct RetiringGreeter {
    child: SessionChild,
    retire_task: Option<JoinHandle<()>>,
}

impl Drop for RetiringGreeter {
    fn drop(&mut self) {
        if let Some(handle) = self.retire_task.take() {
            handle.abort();
        }
    }
}

struct SessionSet {
    session: Session,
    time: Instant,
}

struct ContextInner {
    current: Option<SessionChildSet>,
    retiring_greeter: Option<RetiringGreeter>,
    scheduled: Option<SessionSet>,
    configuring: Option<SessionSet>,
    handover_in_progress: bool,
}

/// Create a `CLOEXEC` pipe for the seamless Frame-1 readiness handshake.
/// The read end is set non-blocking for `tokio::io::unix::AsyncFd`; the write
/// end is sent via `SCM_RIGHTS` to the session worker and cleared of
/// `FD_CLOEXEC` only in the user session child.
fn create_readiness_pipe() -> Result<(OwnedFd, OwnedFd), Error> {
    let mut fds = [0 as RawFd; 2];
    let res = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if res != 0 {
        return Err(format!(
            "unable to create seamless readiness pipe: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    let flags = OFlag::from_bits_retain(fcntl(read_fd.as_raw_fd(), FcntlArg::F_GETFL)?);
    fcntl(
        read_fd.as_raw_fd(),
        FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK),
    )?;

    Ok((read_fd, write_fd))
}

/// Wait asynchronously until the user compositor writes a Frame-1 readiness
/// byte or closes its write end of the readiness pipe.
async fn wait_for_ready_pipe(read_fd: OwnedFd) {
    let async_fd = match AsyncFd::with_interest(read_fd, Interest::READABLE) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("greetd: unable to monitor seamless readiness pipe: {e}");
            return;
        }
    };
    let mut buf = [0u8; 64];
    loop {
        let mut guard = match async_fd.readable().await {
            Ok(g) => g,
            Err(_) => return,
        };
        match guard.try_io(|inner| {
            let n = unsafe {
                libc::read(
                    inner.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(_)) => return, // Readiness byte received (n > 0) or write end closed (EOF, n == 0)
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Err(_)) => return,
            Err(_would_block) => continue,
        }
    }
}

/// Context keeps track of running sessions and start new ones.
pub struct Context {
    inner: RwLock<ContextInner>,
    greeter_bin: String,
    greeter_user: String,
    greeter_service: String,
    pam_service: String,
    term_mode: TerminalMode,
    seamless: bool,
    source_profile: bool,
    runfile: String,
    listener_path: String,
}

impl Context {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        greeter_bin: String,
        greeter_user: String,
        greeter_service: String,
        pam_service: String,
        term_mode: TerminalMode,
        seamless: bool,
        source_profile: bool,
        runfile: String,
        listener_path: String,
    ) -> Context {
        Context {
            inner: RwLock::new(ContextInner {
                current: None,
                retiring_greeter: None,
                scheduled: None,
                configuring: None,
                handover_in_progress: false,
            }),
            greeter_bin,
            greeter_user,
            greeter_service,
            pam_service,
            term_mode,
            seamless,
            source_profile,
            runfile,
            listener_path,
        }
    }

    fn seamless_vt_enabled(&self) -> bool {
        self.seamless && matches!(self.term_mode, TerminalMode::Terminal { .. })
    }

    fn allocate_user_tty(&self) -> (TerminalMode, bool) {
        if !self.seamless_vt_enabled() {
            return (self.term_mode.clone(), false);
        }
        match &self.term_mode {
            TerminalMode::Terminal { vt: greeter_vt, .. } => {
                let sys_term = match Terminal::open("/dev/tty0") {
                    Ok(term) => term,
                    Err(e) => {
                        eprintln!(
                            "greetd: seamless VT allocation unavailable (cannot open /dev/tty0: {e}); falling back to single-VT handover"
                        );
                        return (self.term_mode.clone(), false);
                    }
                };
                let next_vt = match sys_term.vt_get_next() {
                    Ok(vt) => vt,
                    Err(e) => {
                        eprintln!(
                            "greetd: seamless VT allocation unavailable (VT_OPENQRY failed: {e}); falling back to single-VT handover"
                        );
                        return (self.term_mode.clone(), false);
                    }
                };
                // Only use 2-VT seamless handover if the kernel gave us a valid,
                // genuinely free VT distinct from the greeter VT. Never guess a VT
                // number that might belong to another active session.
                if next_vt == 0 || next_vt > 63 || next_vt == *greeter_vt {
                    eprintln!(
                        "greetd: seamless VT allocation returned unusable VT {next_vt} (greeter on VT {greeter_vt}); falling back to single-VT handover"
                    );
                    return (self.term_mode.clone(), false);
                }
                (
                    TerminalMode::Terminal {
                        path: format!("/dev/tty{next_vt}"),
                        vt: next_vt,
                        switch: true,
                        graphics: true,
                    },
                    true,
                )
            }
            TerminalMode::Stdin => (TerminalMode::Stdin, false),
        }
    }

    fn spawn_retire_greeter_task(
        self: &Rc<Context>,
        greeter_pid: Pid,
        ready_read_fd: Option<OwnedFd>,
        fallback_timeout: Duration,
        term_interval: Duration,
        kill_after: Duration,
    ) -> JoinHandle<()> {
        let ctx = Rc::clone(self);
        tokio::task::spawn_local(async move {
            match ready_read_fd {
                Some(read_fd) => {
                    tokio::select! {
                        _ = wait_for_ready_pipe(read_fd) => {}
                        _ = sleep(fallback_timeout) => {}
                    }
                }
                None => {
                    sleep(fallback_timeout).await;
                }
            }

            let retire_started = Instant::now();
            loop {
                let alive = {
                    let inner = ctx.inner.read().await;
                    match &inner.retiring_greeter {
                        Some(g) if g.child.owns_pid(greeter_pid) => {
                            if retire_started.elapsed() >= kill_after {
                                g.child.kill();
                            } else {
                                g.child.term();
                            }
                            true
                        }
                        _ => false,
                    }
                };
                if !alive {
                    break;
                }
                sleep(term_interval).await;
            }
        })
    }

    fn reactivate_greeter_vt(&self) {
        if let TerminalMode::Terminal { path, vt, .. } = &self.term_mode {
            if let Ok(term) = Terminal::open(path) {
                let _ = term.vt_setactivate(*vt);
            }
        }
    }

    /// Directly start an unauthenticated session, bypassing the normal
    /// scheduling. This function does not take the inner lock, and can thus
    /// be used while it is held.
    async fn start_unauthenticated_session(
        &self,
        class: SessionClass,
        user: &str,
        service: &str,
        cmd: Vec<String>,
    ) -> Result<SessionChild, Error> {
        let term_mode = match (&class, &self.term_mode) {
            (
                SessionClass::Greeter,
                TerminalMode::Terminal {
                    path,
                    vt,
                    graphics: true,
                    ..
                },
            ) => TerminalMode::Terminal {
                path: path.clone(),
                vt: *vt,
                switch: true,
                graphics: true,
            },
            _ => self.term_mode.clone(),
        };
        let mut scheduled_session = Session::new_external()?;
        scheduled_session
            .initiate(
                service,
                class,
                user,
                false,
                &term_mode,
                self.source_profile,
                &self.listener_path,
            )
            .await?;
        loop {
            match scheduled_session.get_state().await {
                Ok(SessionState::Ready) => break,
                Ok(SessionState::Question(_, _)) => scheduled_session.post_response(None).await?,
                Err(err) => return Err(format!("session start failed: {err}").into()),
            }
        }

        scheduled_session.send_args(cmd, vec![]).await?;
        scheduled_session.start().await
    }

    /// Directly start a greeter session, bypassing the normal scheduling. This
    /// function does not take the inner lock, and can thus be used while it is
    /// held.
    async fn start_greeter(&self) -> Result<SessionChild, Error> {
        self.start_unauthenticated_session(
            SessionClass::Greeter,
            &self.greeter_user,
            &self.greeter_service,
            vec![self.greeter_bin.to_string()],
        )
        .await
    }

    /// Directly start a greeter session, bypassing the normal scheduling.
    pub async fn greet(&self) -> Result<(), Error> {
        {
            let inner = self.inner.read().await;
            if inner.current.is_some() {
                return Err("session already active".into());
            }
        }

        let mut inner = self.inner.write().await;
        inner.current = Some(SessionChildSet {
            child: self.start_greeter().await?,
            time: Instant::now(),
            is_greeter: true,
        });
        Ok(())
    }

    /// Check if this is the first time greetd starts since boot, or if it restarted for any reason
    pub fn is_first_run(&self) -> bool {
        !Path::new(&self.runfile).exists()
    }

    /// Create runfile used to check if greetd was already started since boot
    pub fn create_runfile(&self) {
        if let Err(err) = File::create(&self.runfile) {
            eprintln!("could not create runfile: {err}");
        }
    }

    /// Directly start an initial session, bypassing the normal scheduling.
    pub async fn start_user_session(
        &self,
        user: &str,
        service: &str,
        cmd: Vec<String>,
    ) -> Result<(), Error> {
        {
            let inner = self.inner.read().await;
            if inner.current.is_some() {
                return Err("session already active".into());
            }
        }

        let mut inner = self.inner.write().await;
        inner.current = Some(SessionChildSet {
            child: self
                .start_unauthenticated_session(SessionClass::User, user, service, cmd)
                .await?,
            time: Instant::now(),
            is_greeter: false,
        });
        Ok(())
    }

    /// Create a new session for configuration.
    pub async fn create_session(&self, username: String) -> Result<(), Error> {
        {
            let inner = self.inner.read().await;
            match &inner.current {
                None => return Err("session not active".into()),
                Some(c) if !c.is_greeter => return Err("session already active".into()),
                _ => {}
            }
            if inner.handover_in_progress {
                return Err("a session handover is already in progress".into());
            }
            if inner.configuring.is_some() {
                return Err("a session is already being configured".into());
            }
            if inner.scheduled.is_some() {
                return Err("a session is already scheduled".into());
            }
        }

        let mut session_set = SessionSet {
            session: Session::new_external()?,
            time: Instant::now(),
        };
        session_set
            .session
            .initiate(
                &self.pam_service,
                SessionClass::User,
                &username,
                true,
                &self.term_mode,
                self.source_profile,
                &self.listener_path,
            )
            .await?;

        let mut session = Some(session_set);
        let mut inner = self.inner.write().await;
        if inner.handover_in_progress
            || inner.scheduled.is_some()
            || !matches!(&inner.current, Some(c) if c.is_greeter)
        {
            drop(inner);
            if let Some(mut s) = session {
                let _ = s.session.cancel().await;
            }
            return Err("session already active".into());
        }
        std::mem::swap(&mut session, &mut inner.configuring);
        drop(inner);

        // If there was a session under configuration, cancel it.
        if let Some(mut s) = session {
            s.session.cancel().await?;
        }

        Ok(())
    }

    /// Cancel the session being configured.
    pub async fn cancel(&self) -> Result<(), Error> {
        let mut inner = self.inner.write().await;
        if let Some(mut s) = inner.configuring.take() {
            s.session.cancel().await?;
        }
        Ok(())
    }

    /// Retrieve a question from the session under configuration.
    pub async fn get_question(&self) -> Result<Option<(AuthMessageType, String)>, Error> {
        let mut inner = self.inner.write().await;
        match &mut inner.configuring {
            Some(s) => match s.session.get_state().await? {
                SessionState::Ready => Ok(None),
                SessionState::Question(style, string) => Ok(Some((
                    match style {
                        SessAuthMessageType::Visible => AuthMessageType::Visible,
                        SessAuthMessageType::Secret => AuthMessageType::Secret,
                        SessAuthMessageType::Info => AuthMessageType::Info,
                        SessAuthMessageType::Error => AuthMessageType::Error,
                    },
                    string,
                ))),
            },
            None => Err("no session under configuration".into()),
        }
    }

    /// Answer a question to the session under configuration.
    pub async fn post_response(&self, answer: Option<String>) -> Result<(), Error> {
        let mut inner = self.inner.write().await;
        match &mut inner.configuring {
            Some(s) => match s.session.get_state().await? {
                SessionState::Ready => Err("session has no pending questions".into()),
                _ => s.session.post_response(answer).await,
            },
            None => {
                if let Some(mut answer) = answer {
                    answer.scramble();
                }
                Err("no session under configuration".into())
            }
        }
    }

    /// Schedule the session under configuration with the provided arguments.
    pub async fn start(self: &Rc<Context>, cmd: Vec<String>, env: Vec<String>) -> Result<(), Error> {
        let mut session = {
            let mut inner = self.inner.write().await;
            if inner.handover_in_progress {
                return Err("a session handover is already in progress".into());
            }
            match &inner.current {
                Some(c) if c.is_greeter => inner.configuring.take(),
                _ => return Err("no greeter session active".into()),
            }
        };

        match &mut session {
            Some(s) => match s.session.get_state().await? {
                SessionState::Ready => {
                    let want_seamless = self.seamless_vt_enabled() && is_graphical_env(&env);

                    // Send our arguments to the session.
                    s.session.send_args(cmd, env).await?;

                    // Allocate the user VT here (just before launching) rather
                    // than during CreateSession to close the VT_OPENQRY TOCTOU
                    // window while PAM is prompting for credentials. Falls back
                    // cleanly to single-VT handover if no free VT is available.
                    let (user_tty, do_seamless) = if want_seamless {
                        self.allocate_user_tty()
                    } else {
                        (self.term_mode.clone(), false)
                    };

                    if do_seamless {
                        // Seamless 2-VT KD_GRAPHICS handover: start the user session on its
                        // dedicated VT while the greeter stays alive on the greeter VT. Once
                        // VT_ACTIVATE switches VTs, logind pauses the greeter (so its compositor
                        // won't disable the CRTC on exit). We pass a Frame-1 readiness pipe to
                        // the user session and retire the greeter immediately upon readiness or
                        // after the fallback timeout.
                        let (ready_read_fd, ready_write_fd) = create_readiness_pipe()?;
                        self.inner.write().await.handover_in_progress = true;

                        let user_child = match s
                            .session
                            .start_with(Some(user_tty), Some(ready_write_fd))
                            .await
                        {
                            Ok(child) => child,
                            Err(e) => {
                                drop(ready_read_fd);
                                let greeter_gone = {
                                    let mut inner = self.inner.write().await;
                                    inner.handover_in_progress = false;
                                    inner.current.is_none()
                                };
                                let _ = s.session.cancel().await;
                                if greeter_gone {
                                    if let Ok(child) = self.start_greeter().await {
                                        let mut inner = self.inner.write().await;
                                        if inner.current.is_none() {
                                            inner.current = Some(SessionChildSet {
                                                child,
                                                time: Instant::now(),
                                                is_greeter: true,
                                            });
                                        }
                                    }
                                    return Err(format!(
                                        "session start failed after greeter exited: {e}"
                                    )
                                    .into());
                                }
                                self.reactivate_greeter_vt();
                                return Err(format!("session start failed: {e}").into());
                            }
                        };

                        let mut inner = self.inner.write().await;
                        inner.handover_in_progress = false;
                        if let Some(old_retiring) = inner.retiring_greeter.take() {
                            old_retiring.child.kill();
                        }
                        if let Some(old_greeter) = inner.current.take() {
                            let greeter_pid = old_greeter.child.task;
                            let retire_task = self.spawn_retire_greeter_task(
                                greeter_pid,
                                Some(ready_read_fd),
                                SEAMLESS_READY_FALLBACK_TIMEOUT,
                                RETIRE_TERM_INTERVAL,
                                RETIRE_KILL_AFTER,
                            );
                            inner.retiring_greeter = Some(RetiringGreeter {
                                child: old_greeter.child,
                                retire_task: Some(retire_task),
                            });
                        }
                        inner.current = Some(SessionChildSet {
                            child: user_child,
                            time: Instant::now(),
                            is_greeter: false,
                        });
                        drop(inner);

                        return Ok(());
                    }

                    let mut inner = self.inner.write().await;
                    std::mem::swap(&mut session, &mut inner.scheduled);
                    drop(inner);

                    // If there was a scheduled session, cancel it.
                    if let Some(mut p) = session {
                        p.session.cancel().await?;
                    }

                    // We give the greeter 5 seconds to prove itself well-behaved before
                    // we lose patience and shoot it in the back repeatedly. This is all
                    // handled by our alarm handler.
                    alarm::set(5);

                    Ok(())
                }
                SessionState::Question(..) => Err("session is not ready".into()),
            },
            None => Err("no session active".into()),
        }
    }

    /// Notify the Context of an alarm (used exclusively by non-seamless
    /// `scheduled` sessions; `retiring_greeter` runs on its own Tokio task so
    /// the two timers never clobber each other).
    pub async fn alarm(&self) -> Result<(), Error> {
        let mut inner = self.inner.write().await;

        // Keep trying to terminate the greeter until it gives up (non-seamless path).
        if let Some(mut p) = inner.scheduled.take() {
            if let Some(g) = inner.current.take() {
                if p.time.elapsed() > Duration::from_secs(10) {
                    // We're out of patience.
                    g.child.kill();
                } else {
                    // Let's try to give it a gentle nudge.
                    g.child.term();
                }
                inner.current = Some(g);
                inner.scheduled = Some(p);
                alarm::set(1);
                return Ok(());
            }
            drop(inner);
            let s = match p.session.start().await {
                Ok(s) => s,
                Err(e) => return Err(format!("session start failed: {e}").into()),
            };
            let mut inner = self.inner.write().await;
            inner.current = Some(SessionChildSet {
                child: s,
                time: Instant::now(),
                is_greeter: false,
            });
        }

        Ok(())
    }

    /// Notify the Context that it needs to check its children for termination.
    /// This should be called on SIGCHLD.
    pub async fn check_children(&self) -> Result<(), Error> {
        loop {
            match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
                // No scheduled exits.
                Ok(WaitStatus::StillAlive) => break Ok(()),

                // We got an exit, see if it's something we need to clean up.
                Ok(WaitStatus::Exited(pid, ..)) | Ok(WaitStatus::Signaled(pid, ..)) => {
                    let mut inner = self.inner.write().await;
                    if let Some(g) = &inner.retiring_greeter {
                        if g.child.owns_pid(pid) {
                            inner.retiring_greeter = None;
                            continue;
                        }
                    }

                    let (was_greeter, sesion_length) = match &inner.current {
                        Some(s) if s.child.owns_pid(pid) => {
                            let res = (s.is_greeter, s.time.elapsed());
                            inner.current = None;
                            res
                        }
                        _ => continue,
                    };

                    match inner.scheduled.take() {
                        Some(mut scheduled) => {
                            // Our greeter finally bit the dust so we can
                            // start our scheduled session.
                            alarm::cancel();
                            drop(inner);
                            let s = match scheduled.session.start().await {
                                Ok(s) => s,
                                Err(e) => return Err(format!("session start failed: {e}").into()),
                            };
                            let mut inner = self.inner.write().await;
                            inner.current = Some(SessionChildSet {
                                child: s,
                                time: Instant::now(),
                                is_greeter: false,
                            });
                        }
                        None => {
                            if was_greeter {
                                if inner.handover_in_progress {
                                    continue;
                                }
                                return Err("greeter exited without creating a session".into());
                            }
                            if let Some(old_greeter) = inner.retiring_greeter.take() {
                                old_greeter.child.kill();
                            }
                            if sesion_length < Duration::from_secs(1) {
                                sleep(Duration::from_secs(1)).await;
                            }
                            inner.current = Some(SessionChildSet {
                                child: self.start_greeter().await?,
                                time: Instant::now(),
                                is_greeter: true,
                            });
                        }
                    }
                }

                // Useless status.
                Ok(_) => continue,

                // Interrupted.
                Err(nix::errno::Errno::EINTR) => continue,

                // We do not have any children right now.
                Err(nix::errno::Errno::ECHILD) => break Ok(()),

                // Uh, what?
                Err(e) => panic!("waitpid returned an unexpected error: {}", e),
            }
        }
    }

    /// Notify the Context that we want to terminate. This should be called on
    /// SIGTERM.
    pub async fn terminate(&self) -> Result<(), Error> {
        let mut inner = self.inner.write().await;
        if let Some(mut sess) = inner.configuring.take() {
            let _ = sess.session.cancel().await;
        }
        if let Some(mut sess) = inner.scheduled.take() {
            alarm::cancel();
            let _ = sess.session.cancel().await;
        }
        if let Some(sess) = inner.retiring_greeter.take() {
            sess.child.term();
        }
        if let Some(sess) = inner.current.take() {
            sess.child.term();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tokio::task::LocalSet;

    fn make_test_context(seamless: bool) -> Rc<Context> {
        Rc::new(Context::new(
            "/bin/true".into(),
            "greeter".into(),
            "greetd".into(),
            "greetd".into(),
            TerminalMode::Stdin,
            seamless,
            false,
            String::new(),
            "/tmp/nonexistent-greetd.sock".into(),
        ))
    }

    fn spawn_sleep_child(ignore_sigterm: bool) -> (std::process::Child, Pid) {
        let script = if ignore_sigterm {
            "trap '' TERM; while :; do sleep 0.05; done"
        } else {
            "exec sleep 30"
        };
        let child = Command::new("/bin/sh")
            .args(["-c", script])
            .spawn()
            .expect("spawn dummy child");
        let pid = Pid::from_raw(child.id() as i32);
        (child, pid)
    }

    async fn wait_child_exit(child: &mut std::process::Child, max_wait: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < max_wait {
            if child.try_wait().expect("try_wait").is_some() {
                return true;
            }
            sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn rejects_ipc_during_and_after_handover() {
        let ctx = make_test_context(true);

        // No active session at all -> create_session & start rejected.
        assert!(ctx.create_session("alice".into()).await.is_err());
        assert!(ctx.start(vec!["/bin/true".into()], vec![]).await.is_err());

        // Active greeter, but handover_in_progress = true -> reject concurrent create/start.
        {
            let mut inner = ctx.inner.write().await;
            inner.current = Some(SessionChildSet {
                child: SessionChild {
                    task: Pid::from_raw(999_999),
                    sub_task: Pid::from_raw(999_998),
                },
                time: Instant::now(),
                is_greeter: true,
            });
            inner.handover_in_progress = true;
        }
        assert!(ctx.create_session("alice".into()).await.is_err());
        assert!(ctx.start(vec!["/bin/true".into()], vec![]).await.is_err());

        // Handover finished: current is now a user session (retiring_greeter still alive).
        // Compromised retiring greeter must NOT be able to create or start another session.
        {
            let mut inner = ctx.inner.write().await;
            inner.handover_in_progress = false;
            let old = inner.current.take().unwrap();
            inner.retiring_greeter = Some(RetiringGreeter {
                child: old.child,
                retire_task: None,
            });
            inner.current = Some(SessionChildSet {
                child: SessionChild {
                    task: Pid::from_raw(999_997),
                    sub_task: Pid::from_raw(999_996),
                },
                time: Instant::now(),
                is_greeter: false,
            });
        }
        assert!(ctx.create_session("root".into()).await.is_err());
        assert!(ctx.start(vec!["/bin/sh".into()], vec![]).await.is_err());
        assert!(ctx.post_response(Some("pw".into())).await.is_err());
        // cancel() must be a harmless no-op that never disrupts the running user session.
        let _ = ctx.cancel().await;
        let inner = ctx.inner.read().await;
        assert!(matches!(inner.current, Some(ref c) if !c.is_greeter));
        assert!(inner.retiring_greeter.is_some());
    }

    #[tokio::test]
    async fn readiness_byte_immediately_retires_greeter() {
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (read_fd, write_fd) = create_readiness_pipe().expect("pipe");
                let (mut proc, pid) = spawn_sleep_child(false);

                {
                    let mut inner = ctx.inner.write().await;
                    let handle = ctx.spawn_retire_greeter_task(
                        pid,
                        Some(read_fd),
                        Duration::from_secs(10),
                        Duration::from_millis(50),
                        Duration::from_secs(5),
                    );
                    inner.retiring_greeter = Some(RetiringGreeter {
                        child: SessionChild {
                            task: pid,
                            sub_task: pid,
                        },
                        retire_task: Some(handle),
                    });
                }

                // Still alive before readiness signal.
                sleep(Duration::from_millis(50)).await;
                assert!(proc.try_wait().unwrap().is_none());

                // Signal Frame-1 readiness by writing a byte.
                let byte = b"1";
                let n = unsafe {
                    libc::write(write_fd.as_raw_fd(), byte.as_ptr().cast(), byte.len())
                };
                assert_eq!(n, 1);

                // Must retire immediately (well before the 10s fallback).
                assert!(
                    wait_child_exit(&mut proc, Duration::from_secs(2)).await,
                    "retiring greeter did not exit promptly after readiness byte"
                );
                drop(write_fd);
                ctx.inner.write().await.retiring_greeter = None;
            })
            .await;
    }

    #[tokio::test]
    async fn readiness_eof_immediately_retires_greeter() {
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (read_fd, write_fd) = create_readiness_pipe().expect("pipe");
                let (mut proc, pid) = spawn_sleep_child(false);

                {
                    let mut inner = ctx.inner.write().await;
                    let handle = ctx.spawn_retire_greeter_task(
                        pid,
                        Some(read_fd),
                        Duration::from_secs(10),
                        Duration::from_millis(50),
                        Duration::from_secs(5),
                    );
                    inner.retiring_greeter = Some(RetiringGreeter {
                        child: SessionChild {
                            task: pid,
                            sub_task: pid,
                        },
                        retire_task: Some(handle),
                    });
                }

                sleep(Duration::from_millis(50)).await;
                assert!(proc.try_wait().unwrap().is_none());

                // Close write end without writing any bytes (EOF).
                drop(write_fd);

                assert!(
                    wait_child_exit(&mut proc, Duration::from_secs(2)).await,
                    "retiring greeter did not exit promptly after readiness pipe EOF"
                );
                ctx.inner.write().await.retiring_greeter = None;
            })
            .await;
    }

    #[tokio::test]
    async fn fallback_timeout_retires_greeter_and_escalates_to_sigkill() {
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (read_fd, _write_fd_held_open) = create_readiness_pipe().expect("pipe");
                let (mut proc, pid) = spawn_sleep_child(true);

                // Give the shell a brief moment to install `trap '' TERM`.
                sleep(Duration::from_millis(80)).await;

                {
                    let mut inner = ctx.inner.write().await;
                    let handle = ctx.spawn_retire_greeter_task(
                        pid,
                        Some(read_fd),
                        Duration::from_millis(120),
                        Duration::from_millis(40),
                        Duration::from_millis(200),
                    );
                    inner.retiring_greeter = Some(RetiringGreeter {
                        child: SessionChild {
                            task: pid,
                            sub_task: pid,
                        },
                        retire_task: Some(handle),
                    });
                }

                // Fallback timer fires at ~120ms (sends SIGTERM, ignored by trap),
                // then escalates to SIGKILL ~200ms later.
                assert!(
                    wait_child_exit(&mut proc, Duration::from_secs(2)).await,
                    "stubborn retiring greeter was not killed via fallback + SIGKILL escalation"
                );
                ctx.inner.write().await.retiring_greeter = None;
            })
            .await;
    }

    #[test]
    fn allocate_user_tty_falls_back_cleanly_when_not_terminal() {
        let ctx = make_test_context(true);
        let (mode, seamless) = ctx.allocate_user_tty();
        assert!(!seamless);
        assert!(matches!(mode, TerminalMode::Stdin));
    }

    #[tokio::test]
    async fn alarm_does_not_clobber_or_signal_retiring_greeter() {
        let ctx = make_test_context(true);
        let (mut proc, pid) = spawn_sleep_child(false);

        {
            let mut inner = ctx.inner.write().await;
            inner.retiring_greeter = Some(RetiringGreeter {
                child: SessionChild {
                    task: pid,
                    sub_task: pid,
                },
                retire_task: None,
            });
        }

        // Triggering SIGALRM handler (which belongs exclusively to `scheduled`)
        // must NOT send SIGTERM/SIGKILL to `retiring_greeter` or re-arm alarm().
        ctx.alarm().await.expect("alarm ok");
        sleep(Duration::from_millis(50)).await;
        assert!(
            proc.try_wait().unwrap().is_none(),
            "alarm() unexpectedly terminated retiring_greeter"
        );
        // Ensure no POSIX alarm was left armed by alarm().
        assert_eq!(alarm::cancel(), None);

        let _ = proc.kill();
        let _ = proc.wait();
        ctx.inner.write().await.retiring_greeter = None;
    }
}
