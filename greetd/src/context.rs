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
    sync::{Notify, RwLock},
    task::JoinHandle,
    time::sleep,
};

use crate::{
    error::Error,
    scrambler::Scrambler,
    session::{
        interface::{Session, SessionChild, SessionState},
        worker::{
            is_seamless_handover_env, AuthMessageType as SessAuthMessageType, SessionClass,
            TerminalMode,
        },
    },
    terminal::Terminal,
};
use greetd_ipc::AuthMessageType;

const SEAMLESS_READY_FALLBACK_TIMEOUT: Duration = Duration::from_secs(5);
const HANDOVER_START_TIMEOUT: Duration = Duration::from_secs(30);
const RETIRE_ACK_GRACE: Duration = Duration::from_secs(2);
const RETIRE_TERM_INTERVAL: Duration = Duration::from_secs(1);
const RETIRE_KILL_AFTER: Duration = Duration::from_secs(5);
const RETIRE_QUICK_LOGOUT_GRACE: Duration = Duration::from_secs(2);
const SEAMLESS_LOGOUT_REQUEST_BYTE: u8 = b'L';
const SEAMLESS_LOGOUT_ACK_BYTE: u8 = b'G';

struct AbortOnDrop(Option<JoinHandle<()>>);

impl AbortOnDrop {
    fn new(handle: JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    fn detach(mut self) {
        let _ = self.0.take();
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct SessionChildSet {
    child: SessionChild,
    time: Instant,
    is_greeter: bool,
    vt: Option<usize>,
    vt_path: Option<String>,
    logout_watch: Option<AbortOnDrop>,
}

impl SessionChildSet {
    fn greeter(child: SessionChild, vt: Option<usize>, vt_path: Option<String>) -> Self {
        Self {
            child,
            time: Instant::now(),
            is_greeter: true,
            vt,
            vt_path,
            logout_watch: None,
        }
    }

    fn user(
        child: SessionChild,
        vt: Option<usize>,
        vt_path: Option<String>,
        logout_watch: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            child,
            time: Instant::now(),
            is_greeter: false,
            vt,
            vt_path,
            logout_watch: logout_watch.map(AbortOnDrop::new),
        }
    }
}

#[cfg(test)]
thread_local! {
    static RECORDED_VT_RESTORES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn restore_vt_text_mode(path: Option<&str>) {
    #[cfg(test)]
    if let Some(p) = path {
        RECORDED_VT_RESTORES.with(|v| v.borrow_mut().push(p.to_string()));
    }
    if let Some(term) = path.and_then(|p| Terminal::open(p).ok()) {
        let _ = term.kd_setmode(crate::terminal::KdMode::Text);
    }
}

struct RetiringSession {
    child: SessionChild,
    is_greeter: bool,
    vt: Option<usize>,
    vt_path: Option<String>,
    retire_task: Option<JoinHandle<()>>,
}

impl Drop for RetiringSession {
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

struct HandoverGuard<'a> {
    ctx: &'a Context,
    disarmed: bool,
}

impl<'a> HandoverGuard<'a> {
    fn new(ctx: &'a Context) -> Self {
        Self {
            ctx,
            disarmed: false,
        }
    }

    fn disarm(mut self) {
        self.disarmed = true;
    }
}

impl Drop for HandoverGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            if let Ok(mut inner) = self.ctx.inner.try_write() {
                inner.finish_handover();
            }
        }
    }
}

fn vt_info(mode: &TerminalMode) -> (Option<usize>, Option<String>) {
    match mode {
        TerminalMode::Terminal { vt, path, .. } => (Some(*vt), Some(path.clone())),
        TerminalMode::Stdin => (None, None),
    }
}

struct ContextInner {
    current: Option<SessionChildSet>,
    retiring_session: Option<RetiringSession>,
    scheduled: Option<SessionSet>,
    configuring: Option<SessionSet>,
    handover_in_progress: bool,
    handover_pid: Option<Pid>,
    handover_exited: bool,
    handover_vt_path: Option<String>,
    terminating: bool,
}

impl ContextInner {
    fn finish_handover(&mut self) -> bool {
        self.handover_in_progress = false;
        self.handover_pid = None;
        self.handover_vt_path = None;
        std::mem::take(&mut self.handover_exited)
    }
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

/// Create a `CLOEXEC` `SOCK_SEQPACKET` socketpair for reverse seamless logout
/// handover. The parent end is non-blocking for `AsyncFd`; the child end is
/// sent via `SCM_RIGHTS` to the user session worker and cleared of `FD_CLOEXEC`
/// only in the user session child.
fn create_logout_socketpair() -> Result<(OwnedFd, OwnedFd), Error> {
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
            "unable to create seamless logout socketpair: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    let parent_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let child_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    let flags = OFlag::from_bits_retain(fcntl(parent_fd.as_raw_fd(), FcntlArg::F_GETFL)?);
    fcntl(
        parent_fd.as_raw_fd(),
        FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK),
    )?;

    Ok((parent_fd, child_fd))
}

/// Wait asynchronously until the user compositor requests a seamless logout
/// (`'L'` datagram) on its logout handover socket. Returns `None` on EOF
/// (normal exit, crash, or non-participating compositor) or error.
async fn wait_for_logout_request(parent_fd: OwnedFd) -> Option<OwnedFd> {
    // SAFETY: `parent_fd` is an exclusively owned, non-blocking socketpair fd
    // owned by `AsyncFd` for the duration of the wait.
    let async_fd = match unsafe { AsyncFd::register_with_interest(parent_fd, Interest::READABLE) } {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("greetd: unable to monitor seamless logout socket: {e}");
            return None;
        }
    };
    let mut buf = [0u8; 64];
    loop {
        let mut guard = match async_fd.readable().await {
            Ok(g) => g,
            Err(_) => return None,
        };
        match guard.try_io(|inner| {
            let n = unsafe {
                libc::recv(
                    inner.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(0)) => return None,
            Ok(Ok(n)) if n > 0 && buf[0] == SEAMLESS_LOGOUT_REQUEST_BYTE => {
                return Some(async_fd.into_inner());
            }
            Ok(Ok(_)) => return None,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Err(_)) => return None,
            Err(_would_block) => continue,
        }
    }
}

/// Notify the paused user compositor that the greeter has taken over scanout
/// (or that handover aborted) so it may exit cleanly, then close the socket.
fn send_logout_ack(sock: OwnedFd) {
    let ack = [SEAMLESS_LOGOUT_ACK_BYTE];
    let _ = unsafe {
        libc::send(
            sock.as_raw_fd(),
            ack.as_ptr().cast::<libc::c_void>(),
            ack.len(),
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        )
    };
    drop(sock);
}

/// Wait asynchronously until the user compositor writes a Frame-1 readiness
/// byte or closes its write end of the readiness pipe.
async fn wait_for_ready_pipe(read_fd: OwnedFd) {
    // SAFETY: `read_fd` is an exclusively owned, non-blocking pipe file descriptor
    // owned by `AsyncFd` for its entire lifetime.
    let async_fd = match unsafe { AsyncFd::register_with_interest(read_fd, Interest::READABLE) } {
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
    handover_notify: Notify,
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
                retiring_session: None,
                scheduled: None,
                configuring: None,
                handover_in_progress: false,
                handover_pid: None,
                handover_exited: false,
                handover_vt_path: None,
                terminating: false,
            }),
            handover_notify: Notify::new(),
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

    fn configured_vt(&self) -> Option<(usize, String)> {
        match &self.term_mode {
            TerminalMode::Terminal { vt, path, .. } => Some((*vt, path.clone())),
            TerminalMode::Stdin => None,
        }
    }

    fn allocate_handover_tty(
        &self,
        exclude_vt: Option<usize>,
        prefer_configured: bool,
    ) -> (TerminalMode, bool) {
        if !self.seamless_vt_enabled() {
            return (self.term_mode.clone(), false);
        }
        if prefer_configured {
            if let Some((vt, path)) = self.configured_vt() {
                if Some(vt) != exclude_vt {
                    return (
                        TerminalMode::Terminal {
                            path,
                            vt,
                            switch: true,
                            graphics: true,
                        },
                        true,
                    );
                }
            }
        }
        match &self.term_mode {
            TerminalMode::Terminal { vt: default_vt, .. } => {
                let avoid_vt = exclude_vt.unwrap_or(*default_vt);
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
                // genuinely free VT distinct from the active session VT. Never
                // guess a VT number that might belong to another active session.
                if next_vt == 0 || next_vt > 63 || next_vt == avoid_vt {
                    eprintln!(
                        "greetd: seamless VT allocation returned unusable VT {next_vt} (active VT {avoid_vt}); falling back to single-VT handover"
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

    fn allocate_user_tty(&self, current_greeter_vt: Option<usize>) -> (TerminalMode, bool) {
        let prefer_configured = current_greeter_vt.is_some()
            && current_greeter_vt != self.configured_vt().map(|(v, _)| v);
        self.allocate_handover_tty(current_greeter_vt, prefer_configured)
    }

    fn cleanup_retired_vt(&self, is_greeter: bool, vt: Option<usize>, vt_path: Option<&str>) {
        if !is_greeter {
            restore_vt_text_mode(vt_path);
        }
        if let Some(v) = vt {
            if Some(v) != self.configured_vt().map(|(cv, _)| cv) {
                if let Ok(sys_term) = Terminal::open("/dev/tty0") {
                    let _ = sys_term.vt_disallocate(v);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_retire_session_task(
        self: &Rc<Context>,
        session_pid: Pid,
        ready_read_fd: Option<OwnedFd>,
        logout_ack_sock: Option<OwnedFd>,
        fallback_timeout: Duration,
        ack_grace: Duration,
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

            if let Some(ack_sock) = logout_ack_sock {
                send_logout_ack(ack_sock);
                let ack_started = Instant::now();
                while ack_started.elapsed() < ack_grace {
                    let alive = {
                        let inner = ctx.inner.read().await;
                        matches!(&inner.retiring_session, Some(s) if s.child.owns_pid(session_pid))
                    };
                    if !alive {
                        return;
                    }
                    sleep(
                        Duration::from_millis(25)
                            .min(ack_grace.saturating_sub(ack_started.elapsed())),
                    )
                    .await;
                }
            }

            let retire_started = Instant::now();
            loop {
                let alive = {
                    let inner = ctx.inner.read().await;
                    match &inner.retiring_session {
                        Some(s) if s.child.owns_pid(session_pid) => {
                            if retire_started.elapsed() >= kill_after {
                                s.child.kill();
                            } else {
                                s.child.term();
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

    fn spawn_logout_watcher_task(
        self: &Rc<Context>,
        user_pid: Pid,
        logout_parent_fd: OwnedFd,
    ) -> JoinHandle<()> {
        let ctx = Rc::clone(self);
        tokio::task::spawn_local(async move {
            if let Some(logout_sock) = wait_for_logout_request(logout_parent_fd).await {
                ctx.handle_seamless_logout(user_pid, logout_sock).await;
            }
        })
    }

    fn reactivate_vt(&self, vt: Option<usize>, vt_path: Option<&str>) {
        if let (Some(v), Some(p)) = (vt, vt_path) {
            if let Ok(term) = Terminal::open(p) {
                let _ = term.vt_setactivate(v);
                return;
            }
        }
        if let TerminalMode::Terminal { path, vt, .. } = &self.term_mode {
            if let Ok(term) = Terminal::open(path) {
                let _ = term.vt_setactivate(*vt);
            }
        }
    }

    fn unauthenticated_session_env(&self, class: &SessionClass) -> Vec<String> {
        if matches!(class, SessionClass::User) && self.seamless_vt_enabled() {
            vec![
                "XDG_SESSION_TYPE=wayland".to_string(),
                "GREETD_SEAMLESS_HANDOVER=1".to_string(),
            ]
        } else {
            vec![]
        }
    }

    async fn retire_existing_session(
        &self,
        mut old_session: RetiringSession,
        grace_period: Duration,
    ) {
        if let Some(handle) = old_session.retire_task.take() {
            handle.abort();
        }
        old_session.child.terminate_gracefully(grace_period).await;
        self.cleanup_retired_vt(
            old_session.is_greeter,
            old_session.vt,
            old_session.vt_path.as_deref(),
        );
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
        logout_fd: Option<OwnedFd>,
    ) -> Result<SessionChild, Error> {
        let env = self.unauthenticated_session_env(&class);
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

        scheduled_session.send_args(cmd, env).await?;
        scheduled_session.start_with(None, None, logout_fd).await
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
            None,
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

        let (vt, vt_path) = vt_info(&self.term_mode);
        let mut inner = self.inner.write().await;
        inner.current = Some(SessionChildSet::greeter(
            self.start_greeter().await?,
            vt,
            vt_path,
        ));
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
        self: &Rc<Context>,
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

        let (logout_parent, logout_child) = if self.seamless_vt_enabled() {
            match create_logout_socketpair() {
                Ok((p, c)) => (Some(p), Some(c)),
                Err(e) => {
                    eprintln!("greetd: seamless logout socket unavailable: {e}");
                    (None, None)
                }
            }
        } else {
            (None, None)
        };

        let (vt, vt_path) = vt_info(&self.term_mode);
        let mut inner = self.inner.write().await;
        let child = self
            .start_unauthenticated_session(SessionClass::User, user, service, cmd, logout_child)
            .await?;
        let logout_watch = logout_parent.map(|fd| self.spawn_logout_watcher_task(child.task, fd));
        inner.current = Some(SessionChildSet::user(child, vt, vt_path, logout_watch));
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
    pub async fn start(
        self: &Rc<Context>,
        cmd: Vec<String>,
        env: Vec<String>,
    ) -> Result<(), Error> {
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
                    let want_seamless =
                        self.seamless_vt_enabled() && is_seamless_handover_env(&env);

                    // Send our arguments to the session.
                    s.session.send_args(cmd, env).await?;

                    // Retire any leftover session (e.g. a user session still
                    // finishing PAM teardown from a quick logout) before
                    // allocating the new user VT.
                    let (old_retiring, current_greeter_vt, current_greeter_vt_path) = {
                        let mut inner = self.inner.write().await;
                        let retiring = want_seamless
                            .then(|| inner.retiring_session.take())
                            .flatten();
                        let (vt, vt_path) = inner
                            .current
                            .as_ref()
                            .map(|c| (c.vt, c.vt_path.clone()))
                            .unwrap_or((None, None));
                        (retiring, vt, vt_path)
                    };
                    if let Some(old_retiring) = old_retiring {
                        self.retire_existing_session(old_retiring, RETIRE_QUICK_LOGOUT_GRACE)
                            .await;
                    }

                    // Allocate the user VT here (just before launching) rather
                    // than during CreateSession to close the VT_OPENQRY TOCTOU
                    // window while PAM is prompting for credentials. Falls back
                    // cleanly to single-VT handover if no free VT is available.
                    let (user_tty, do_seamless) = if want_seamless {
                        self.allocate_user_tty(current_greeter_vt)
                    } else {
                        (self.term_mode.clone(), false)
                    };

                    if do_seamless {
                        // Start the user session on a free VT while the greeter stays paused on
                        // its VT in KD_GRAPHICS, then retire the greeter once Frame 1 lands.
                        let (user_vt, user_vt_path) = vt_info(&user_tty);
                        let (ready_read_fd, ready_write_fd) = create_readiness_pipe()?;
                        let (logout_parent_fd, logout_child_fd) = create_logout_socketpair()?;
                        let handover_pid = s.session.pid();
                        {
                            let mut inner = self.inner.write().await;
                            if inner.terminating {
                                return Err("greetd is terminating".into());
                            }
                            inner.handover_in_progress = true;
                            inner.handover_pid = Some(handover_pid);
                            inner.handover_exited = false;
                            inner.handover_vt_path = user_vt_path.clone();
                        }
                        let handover_guard = HandoverGuard::new(self);

                        let user_child = match self
                            .await_handover_start(
                                &mut s.session,
                                user_tty,
                                Some(ready_write_fd),
                                Some(logout_child_fd),
                                HANDOVER_START_TIMEOUT,
                            )
                            .await
                        {
                            Ok(child) => {
                                handover_guard.disarm();
                                child
                            }
                            Err((e, timed_out)) => {
                                drop(ready_read_fd);
                                drop(logout_parent_fd);
                                let (greeter_gone, already_exited) = {
                                    let mut inner = self.inner.write().await;
                                    let exited = inner.finish_handover();
                                    (inner.current.is_none(), exited)
                                };
                                handover_guard.disarm();
                                if !already_exited {
                                    let _ = s.session.cancel().await;
                                    if timed_out {
                                        let _ = nix::sys::signal::kill(
                                            handover_pid,
                                            nix::sys::signal::Signal::SIGTERM,
                                        );
                                    }
                                }
                                self.recover_aborted_handover(
                                    user_vt,
                                    user_vt_path.as_deref(),
                                    greeter_gone,
                                    current_greeter_vt,
                                    current_greeter_vt_path.as_deref(),
                                )
                                .await;
                                let msg = if greeter_gone {
                                    format!("session start failed after greeter exited: {e}")
                                } else {
                                    format!("session start failed: {e}")
                                };
                                return Err(msg.into());
                            }
                        };

                        return self
                            .complete_seamless_handover(
                                user_child,
                                user_vt,
                                user_vt_path,
                                ready_read_fd,
                                Some(logout_parent_fd),
                            )
                            .await;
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
    /// `scheduled` sessions; `retiring_session` runs on its own Tokio task so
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
            inner.current = Some(SessionChildSet::user(s, None, None, None));
        }

        Ok(())
    }

    async fn await_handover_start(
        &self,
        session: &mut Session,
        target_tty: TerminalMode,
        ready_write_fd: Option<OwnedFd>,
        logout_child_fd: Option<OwnedFd>,
        timeout: Duration,
    ) -> Result<SessionChild, (Error, bool)> {
        let exited_wait = async {
            loop {
                let notified = self.handover_notify.notified();
                if self.inner.read().await.handover_exited {
                    break;
                }
                notified.await;
                if self.inner.read().await.handover_exited {
                    break;
                }
            }
        };
        tokio::select! {
            res = session.start_with(Some(target_tty), ready_write_fd, logout_child_fd) => {
                res.map_err(|e| (e, false))
            }
            _ = exited_wait => {
                Err(("session worker exited during handover".into(), false))
            }
            _ = sleep(timeout) => {
                Err(("timed out waiting for session worker during handover".into(), true))
            }
        }
    }

    async fn recover_aborted_handover(
        &self,
        failed_vt: Option<usize>,
        failed_vt_path: Option<&str>,
        current_gone: bool,
        restore_vt: Option<usize>,
        restore_vt_path: Option<&str>,
    ) {
        self.cleanup_retired_vt(false, failed_vt, failed_vt_path);
        if current_gone {
            if self.inner.read().await.terminating {
                return;
            }
            if let Ok(child) = self.start_greeter().await {
                let (vt, vt_path) = vt_info(&self.term_mode);
                let mut inner = self.inner.write().await;
                if inner.current.is_none() && !inner.terminating {
                    inner.current = Some(SessionChildSet::greeter(child, vt, vt_path));
                } else {
                    child.kill();
                }
            }
        } else {
            self.reactivate_vt(restore_vt, restore_vt_path);
        }
    }

    async fn complete_seamless_handover(
        self: &Rc<Context>,
        user_child: SessionChild,
        user_vt: Option<usize>,
        user_vt_path: Option<String>,
        ready_read_fd: OwnedFd,
        logout_parent_fd: Option<OwnedFd>,
    ) -> Result<(), Error> {
        let mut inner = self.inner.write().await;
        let mut user_exited = inner.finish_handover();
        if !user_exited {
            match waitpid(user_child.task, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(..))
                | Ok(WaitStatus::Signaled(..))
                | Err(nix::errno::Errno::ECHILD) => {
                    user_exited = true;
                }
                _ => {}
            }
        }

        if user_exited {
            let greeter_gone = inner.current.is_none();
            let (greeter_vt, greeter_vt_path) = inner
                .current
                .as_ref()
                .map(|c| (c.vt, c.vt_path.clone()))
                .unwrap_or((None, None));
            drop(inner);
            drop(ready_read_fd);
            drop(logout_parent_fd);
            self.recover_aborted_handover(
                user_vt,
                user_vt_path.as_deref(),
                greeter_gone,
                greeter_vt,
                greeter_vt_path.as_deref(),
            )
            .await;
            let msg = if greeter_gone {
                "session exited during handover after greeter exited"
            } else {
                "session exited during handover"
            };
            return Err(msg.into());
        }

        if let Some(old_retiring) = inner.retiring_session.take() {
            old_retiring.child.kill();
            self.cleanup_retired_vt(
                old_retiring.is_greeter,
                old_retiring.vt,
                old_retiring.vt_path.as_deref(),
            );
        }
        if let Some(old_greeter) = inner.current.take() {
            let greeter_pid = old_greeter.child.task;
            let retire_task = self.spawn_retire_session_task(
                greeter_pid,
                Some(ready_read_fd),
                None,
                SEAMLESS_READY_FALLBACK_TIMEOUT,
                Duration::ZERO,
                RETIRE_TERM_INTERVAL,
                RETIRE_KILL_AFTER,
            );
            inner.retiring_session = Some(RetiringSession {
                child: old_greeter.child,
                is_greeter: true,
                vt: old_greeter.vt,
                vt_path: old_greeter.vt_path.clone(),
                retire_task: Some(retire_task),
            });
        }
        let logout_watch =
            logout_parent_fd.map(|fd| self.spawn_logout_watcher_task(user_child.task, fd));
        inner.current = Some(SessionChildSet::user(
            user_child,
            user_vt,
            user_vt_path,
            logout_watch,
        ));
        drop(inner);

        Ok(())
    }

    async fn abort_logout_handover(
        &self,
        greeter_vt: Option<usize>,
        greeter_vt_path: Option<&str>,
        logout_sock: OwnedFd,
    ) {
        let (user_gone, terminating) = {
            let mut inner = self.inner.write().await;
            inner.finish_handover();
            (inner.current.is_none(), inner.terminating)
        };
        if terminating {
            self.cleanup_retired_vt(false, greeter_vt, greeter_vt_path);
            send_logout_ack(logout_sock);
            return;
        }
        if user_gone {
            drop(logout_sock);
            self.recover_aborted_handover(greeter_vt, greeter_vt_path, true, None, None)
                .await;
        } else {
            self.cleanup_retired_vt(false, greeter_vt, greeter_vt_path);
            send_logout_ack(logout_sock);
        }
    }

    /// Reverse 2-VT seamless logout: start the greeter on a distinct
    /// `KD_GRAPHICS` VT while the user compositor stays paused on its VT, then
    /// ACK the user compositor once the greeter signals Frame-1 readiness.
    async fn handle_seamless_logout(self: &Rc<Context>, user_pid: Pid, logout_sock: OwnedFd) {
        let (old_retiring, current_user_vt) = {
            let mut inner = self.inner.write().await;
            if inner.terminating || inner.handover_in_progress || inner.scheduled.is_some() {
                drop(inner);
                send_logout_ack(logout_sock);
                return;
            }
            let current = match inner.current.as_mut() {
                Some(c) if !c.is_greeter && c.child.owns_pid(user_pid) => c,
                _ => {
                    drop(inner);
                    send_logout_ack(logout_sock);
                    return;
                }
            };
            // Detach our own JoinHandle so swapping `inner.current` below does
            // not abort the currently executing logout handover task.
            if let Some(watch) = current.logout_watch.take() {
                watch.detach();
            }
            let user_vt = current.vt;
            let retiring = inner.retiring_session.take();
            inner.handover_in_progress = true;
            inner.handover_pid = None;
            inner.handover_exited = false;
            inner.handover_vt_path = None;
            (retiring, user_vt)
        };

        let guard = HandoverGuard::new(self);

        if let Some(old_retiring) = old_retiring {
            self.retire_existing_session(old_retiring, RETIRE_QUICK_LOGOUT_GRACE)
                .await;
        }

        let (greeter_tty, do_seamless) = self.allocate_handover_tty(current_user_vt, true);
        if !do_seamless {
            guard.disarm();
            self.abort_logout_handover(None, None, logout_sock).await;
            return;
        }

        let (greeter_vt, greeter_vt_path) = vt_info(&greeter_tty);

        let (ready_read_fd, ready_write_fd) = match create_readiness_pipe() {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("greetd: seamless logout readiness pipe failed: {e}");
                guard.disarm();
                self.abort_logout_handover(None, None, logout_sock).await;
                return;
            }
        };

        let mut greeter_session = match self.prepare_greeter_session(&greeter_tty).await {
            Ok(sess) => sess,
            Err(e) => {
                eprintln!("greetd: seamless logout greeter setup failed: {e}");
                drop(ready_read_fd);
                drop(ready_write_fd);
                guard.disarm();
                self.abort_logout_handover(greeter_vt, greeter_vt_path.as_deref(), logout_sock)
                    .await;
                return;
            }
        };

        let handover_pid = greeter_session.pid();
        {
            let mut inner = self.inner.write().await;
            if inner.terminating {
                drop(inner);
                drop(ready_read_fd);
                drop(ready_write_fd);
                let _ = greeter_session.cancel().await;
                guard.disarm();
                self.abort_logout_handover(greeter_vt, greeter_vt_path.as_deref(), logout_sock)
                    .await;
                return;
            }
            inner.handover_pid = Some(handover_pid);
            inner.handover_exited = false;
            inner.handover_vt_path = greeter_vt_path.clone();
        }

        let greeter_child = match self
            .await_handover_start(
                &mut greeter_session,
                greeter_tty,
                Some(ready_write_fd),
                None,
                HANDOVER_START_TIMEOUT,
            )
            .await
        {
            Ok(child) => {
                guard.disarm();
                child
            }
            Err((e, timed_out)) => {
                eprintln!("greetd: seamless logout greeter start failed: {e}");
                drop(ready_read_fd);
                let already_exited = self.inner.read().await.handover_exited;
                guard.disarm();
                if !already_exited {
                    let _ = greeter_session.cancel().await;
                    if timed_out {
                        let _ =
                            nix::sys::signal::kill(handover_pid, nix::sys::signal::Signal::SIGTERM);
                    }
                }
                self.abort_logout_handover(greeter_vt, greeter_vt_path.as_deref(), logout_sock)
                    .await;
                return;
            }
        };

        self.complete_logout_handover(
            greeter_child,
            greeter_vt,
            greeter_vt_path,
            ready_read_fd,
            logout_sock,
        )
        .await;
    }

    async fn prepare_greeter_session(&self, term_mode: &TerminalMode) -> Result<Session, Error> {
        let mut sess = Session::new_external()?;
        sess.initiate(
            &self.greeter_service,
            SessionClass::Greeter,
            &self.greeter_user,
            false,
            term_mode,
            self.source_profile,
            &self.listener_path,
        )
        .await?;
        loop {
            match sess.get_state().await {
                Ok(SessionState::Ready) => break,
                Ok(SessionState::Question(_, _)) => sess.post_response(None).await?,
                Err(err) => return Err(format!("greeter start failed: {err}").into()),
            }
        }
        sess.send_args(vec![self.greeter_bin.clone()], vec![])
            .await?;
        Ok(sess)
    }

    async fn complete_logout_handover(
        self: &Rc<Context>,
        greeter_child: SessionChild,
        greeter_vt: Option<usize>,
        greeter_vt_path: Option<String>,
        ready_read_fd: OwnedFd,
        logout_sock: OwnedFd,
    ) {
        let mut inner = self.inner.write().await;
        if inner.terminating {
            inner.finish_handover();
            drop(inner);
            drop(ready_read_fd);
            greeter_child.kill();
            self.cleanup_retired_vt(false, greeter_vt, greeter_vt_path.as_deref());
            send_logout_ack(logout_sock);
            return;
        }
        let mut greeter_exited = inner.finish_handover();
        if !greeter_exited {
            match waitpid(greeter_child.task, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(..))
                | Ok(WaitStatus::Signaled(..))
                | Err(nix::errno::Errno::ECHILD) => {
                    greeter_exited = true;
                }
                _ => {}
            }
        }

        if greeter_exited {
            drop(inner);
            drop(ready_read_fd);
            self.abort_logout_handover(greeter_vt, greeter_vt_path.as_deref(), logout_sock)
                .await;
            return;
        }

        if let Some(old_retiring) = inner.retiring_session.take() {
            old_retiring.child.kill();
            self.cleanup_retired_vt(
                old_retiring.is_greeter,
                old_retiring.vt,
                old_retiring.vt_path.as_deref(),
            );
        }
        if let Some(old_user) = inner.current.take() {
            let old_user_pid = old_user.child.task;
            let retire_task = self.spawn_retire_session_task(
                old_user_pid,
                Some(ready_read_fd),
                Some(logout_sock),
                SEAMLESS_READY_FALLBACK_TIMEOUT,
                RETIRE_ACK_GRACE,
                RETIRE_TERM_INTERVAL,
                RETIRE_KILL_AFTER,
            );
            inner.retiring_session = Some(RetiringSession {
                child: old_user.child,
                is_greeter: false,
                vt: old_user.vt,
                vt_path: old_user.vt_path.clone(),
                retire_task: Some(retire_task),
            });
        } else {
            drop(ready_read_fd);
            drop(logout_sock);
        }
        inner.current = Some(SessionChildSet::greeter(
            greeter_child,
            greeter_vt,
            greeter_vt_path,
        ));
        drop(inner);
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
                    if inner.handover_pid == Some(pid) {
                        inner.handover_exited = true;
                        self.handover_notify.notify_waiters();
                        continue;
                    }
                    if let Some(r) = &inner.retiring_session {
                        if r.child.owns_pid(pid) {
                            let retired = inner.retiring_session.take();
                            drop(inner);
                            if let Some(retired) = retired {
                                self.cleanup_retired_vt(
                                    retired.is_greeter,
                                    retired.vt,
                                    retired.vt_path.as_deref(),
                                );
                            }
                            continue;
                        }
                    }

                    let (was_greeter, sesion_length, session_vt, session_vt_path) =
                        match inner.current.take() {
                            Some(s) if s.child.owns_pid(pid) => {
                                (s.is_greeter, s.time.elapsed(), s.vt, s.vt_path.clone())
                            }
                            other => {
                                inner.current = other;
                                continue;
                            }
                        };

                    match inner.scheduled.take() {
                        Some(mut scheduled) => {
                            // Our greeter finally bit the dust so we can
                            // start our scheduled session.
                            alarm::cancel();
                            drop(inner);
                            self.cleanup_retired_vt(
                                was_greeter,
                                session_vt,
                                session_vt_path.as_deref(),
                            );
                            let s = match scheduled.session.start().await {
                                Ok(s) => s,
                                Err(e) => return Err(format!("session start failed: {e}").into()),
                            };
                            let mut inner = self.inner.write().await;
                            inner.current = Some(SessionChildSet::user(s, None, None, None));
                        }
                        None => {
                            if inner.handover_in_progress {
                                drop(inner);
                                if !was_greeter {
                                    self.cleanup_retired_vt(
                                        false,
                                        session_vt,
                                        session_vt_path.as_deref(),
                                    );
                                }
                                continue;
                            }
                            if was_greeter {
                                return Err("greeter exited without creating a session".into());
                            }
                            let old_retiring = inner.retiring_session.take();
                            drop(inner);

                            self.cleanup_retired_vt(false, session_vt, session_vt_path.as_deref());

                            let teardown_start = Instant::now();
                            if let Some(old_retiring) = old_retiring {
                                self.retire_existing_session(
                                    old_retiring,
                                    RETIRE_QUICK_LOGOUT_GRACE,
                                )
                                .await;
                            }
                            if sesion_length < Duration::from_secs(1) {
                                let remaining =
                                    Duration::from_secs(1).saturating_sub(teardown_start.elapsed());
                                if !remaining.is_zero() {
                                    sleep(remaining).await;
                                }
                            }
                            let child = self.start_greeter().await?;
                            let (vt, vt_path) = vt_info(&self.term_mode);
                            let mut inner = self.inner.write().await;
                            inner.current = Some(SessionChildSet::greeter(child, vt, vt_path));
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
        let (retiring, current, handover_pid, active_user_vt) = {
            let mut inner = self.inner.write().await;
            inner.terminating = true;
            if let Some(mut sess) = inner.configuring.take() {
                let _ = sess.session.cancel().await;
            }
            if let Some(mut sess) = inner.scheduled.take() {
                alarm::cancel();
                let _ = sess.session.cancel().await;
            }
            let retiring = inner.retiring_session.take();
            let current = inner.current.take();
            let handover_pid = inner.handover_pid.take();
            inner.handover_in_progress = false;
            inner.handover_exited = false;
            let active_user_vt = inner.handover_vt_path.take().or_else(|| {
                current
                    .as_ref()
                    .filter(|c| !c.is_greeter)
                    .and_then(|c| c.vt_path.clone())
            });
            (retiring, current, handover_pid, active_user_vt)
        };

        if let Some(pid) = handover_pid {
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
        }
        if let Some(old_retiring) = retiring {
            self.retire_existing_session(old_retiring, RETIRE_QUICK_LOGOUT_GRACE)
                .await;
        }
        if let Some(sess) = current {
            sess.child
                .terminate_gracefully(RETIRE_QUICK_LOGOUT_GRACE)
                .await;
        }
        restore_vt_text_mode(active_user_vt.as_deref());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tokio::task::LocalSet;

    static CHILD_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn drain_test_children() {
        while let Ok(WaitStatus::Exited(..)) | Ok(WaitStatus::Signaled(..)) =
            waitpid(None, Some(WaitPidFlag::WNOHANG))
        {}
    }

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
            inner.current = Some(SessionChildSet::greeter(
                SessionChild {
                    task: Pid::from_raw(999_999),
                    sub_task: Pid::from_raw(999_998),
                },
                None,
                None,
            ));
            inner.handover_in_progress = true;
        }
        assert!(ctx.create_session("alice".into()).await.is_err());
        assert!(ctx.start(vec!["/bin/true".into()], vec![]).await.is_err());

        // Handover finished: current is now a user session (retiring_session still alive).
        // Compromised retiring greeter must NOT be able to create or start another session.
        {
            let mut inner = ctx.inner.write().await;
            inner.handover_in_progress = false;
            let old = inner.current.take().unwrap();
            inner.retiring_session = Some(RetiringSession {
                child: old.child,
                is_greeter: true,
                vt: None,
                vt_path: None,
                retire_task: None,
            });
            inner.current = Some(SessionChildSet::user(
                SessionChild {
                    task: Pid::from_raw(999_997),
                    sub_task: Pid::from_raw(999_996),
                },
                None,
                None,
                None,
            ));
        }
        assert!(ctx.create_session("root".into()).await.is_err());
        assert!(ctx.start(vec!["/bin/sh".into()], vec![]).await.is_err());
        assert!(ctx.post_response(Some("pw".into())).await.is_err());
        // cancel() must be a harmless no-op that never disrupts the running user session.
        let _ = ctx.cancel().await;
        let inner = ctx.inner.read().await;
        assert!(matches!(inner.current, Some(ref c) if !c.is_greeter));
        assert!(inner.retiring_session.is_some());
    }

    #[tokio::test]
    async fn readiness_byte_immediately_retires_greeter() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (read_fd, write_fd) = create_readiness_pipe().expect("pipe");
                let (mut proc, pid) = spawn_sleep_child(false);

                {
                    let mut inner = ctx.inner.write().await;
                    let handle = ctx.spawn_retire_session_task(
                        pid,
                        Some(read_fd),
                        None,
                        Duration::from_secs(10),
                        Duration::ZERO,
                        Duration::from_millis(50),
                        Duration::from_secs(5),
                    );
                    inner.retiring_session = Some(RetiringSession {
                        child: SessionChild {
                            task: pid,
                            sub_task: pid,
                        },
                        is_greeter: true,
                        vt: None,
                        vt_path: None,
                        retire_task: Some(handle),
                    });
                }

                // Still alive before readiness signal.
                sleep(Duration::from_millis(50)).await;
                assert!(proc.try_wait().unwrap().is_none());

                // Signal Frame-1 readiness by writing a byte.
                let byte = b"1";
                let n =
                    unsafe { libc::write(write_fd.as_raw_fd(), byte.as_ptr().cast(), byte.len()) };
                assert_eq!(n, 1);

                // Must retire immediately (well before the 10s fallback).
                assert!(
                    wait_child_exit(&mut proc, Duration::from_secs(2)).await,
                    "retiring greeter did not exit promptly after readiness byte"
                );
                drop(write_fd);
                ctx.inner.write().await.retiring_session = None;
            })
            .await;
    }

    #[tokio::test]
    async fn readiness_eof_immediately_retires_greeter() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (read_fd, write_fd) = create_readiness_pipe().expect("pipe");
                let (mut proc, pid) = spawn_sleep_child(false);

                {
                    let mut inner = ctx.inner.write().await;
                    let handle = ctx.spawn_retire_session_task(
                        pid,
                        Some(read_fd),
                        None,
                        Duration::from_secs(10),
                        Duration::ZERO,
                        Duration::from_millis(50),
                        Duration::from_secs(5),
                    );
                    inner.retiring_session = Some(RetiringSession {
                        child: SessionChild {
                            task: pid,
                            sub_task: pid,
                        },
                        is_greeter: true,
                        vt: None,
                        vt_path: None,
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
                ctx.inner.write().await.retiring_session = None;
            })
            .await;
    }

    #[tokio::test]
    async fn fallback_timeout_retires_greeter_and_escalates_to_sigkill() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (read_fd, _write_fd_held_open) = create_readiness_pipe().expect("pipe");
                let (mut proc, pid) = spawn_sleep_child(true);

                // Give the shell a brief moment to install `trap '' TERM`.
                sleep(Duration::from_millis(80)).await;

                {
                    let mut inner = ctx.inner.write().await;
                    let handle = ctx.spawn_retire_session_task(
                        pid,
                        Some(read_fd),
                        None,
                        Duration::from_millis(120),
                        Duration::ZERO,
                        Duration::from_millis(40),
                        Duration::from_millis(200),
                    );
                    inner.retiring_session = Some(RetiringSession {
                        child: SessionChild {
                            task: pid,
                            sub_task: pid,
                        },
                        is_greeter: true,
                        vt: None,
                        vt_path: None,
                        retire_task: Some(handle),
                    });
                }

                // Fallback timer fires at ~120ms (sends SIGTERM, ignored by trap),
                // then escalates to SIGKILL ~200ms later.
                assert!(
                    wait_child_exit(&mut proc, Duration::from_secs(2)).await,
                    "stubborn retiring greeter was not killed via fallback + SIGKILL escalation"
                );
                ctx.inner.write().await.retiring_session = None;
            })
            .await;
    }

    #[test]
    fn allocate_user_tty_falls_back_cleanly_when_not_terminal() {
        let ctx = make_test_context(true);
        let (mode, seamless) = ctx.allocate_user_tty(None);
        assert!(!seamless);
        assert!(matches!(mode, TerminalMode::Stdin));
    }

    #[test]
    fn allocate_handover_tty_prefers_configured_vt_when_distinct() {
        let ctx = Context::new(
            "/bin/true".into(),
            "greeter".into(),
            "greetd".into(),
            "greetd".into(),
            TerminalMode::Terminal {
                path: "/dev/tty1".into(),
                vt: 1,
                switch: true,
                graphics: true,
            },
            true,
            false,
            String::new(),
            "/tmp/nonexistent-greetd.sock".into(),
        );
        // Logout from user on VT 2 reuses configured greeter VT 1 directly.
        let (mode, seamless) = ctx.allocate_handover_tty(Some(2), true);
        assert!(seamless);
        match mode {
            TerminalMode::Terminal {
                path,
                vt,
                switch,
                graphics,
            } => {
                assert_eq!(path, "/dev/tty1");
                assert_eq!(vt, 1);
                assert!(switch);
                assert!(graphics);
            }
            TerminalMode::Stdin => panic!("expected terminal mode"),
        }
        // Login from greeter on VT 2 (after initial_session logout) reuses VT 1.
        let (user_mode, user_seamless) = ctx.allocate_user_tty(Some(2));
        assert!(user_seamless);
        assert!(matches!(
            user_mode,
            TerminalMode::Terminal {
                vt: 1,
                switch: true,
                graphics: true,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn alarm_does_not_clobber_or_signal_retiring_greeter() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        let ctx = make_test_context(true);
        let (mut proc, pid) = spawn_sleep_child(false);

        {
            let mut inner = ctx.inner.write().await;
            inner.retiring_session = Some(RetiringSession {
                child: SessionChild {
                    task: pid,
                    sub_task: pid,
                },
                is_greeter: true,
                vt: None,
                vt_path: None,
                retire_task: None,
            });
        }

        // Triggering SIGALRM handler (which belongs exclusively to `scheduled`)
        // must NOT send SIGTERM/SIGKILL to `retiring_session` or re-arm alarm().
        ctx.alarm().await.expect("alarm ok");
        sleep(Duration::from_millis(50)).await;
        assert!(
            proc.try_wait().unwrap().is_none(),
            "alarm() unexpectedly terminated retiring_session"
        );
        // Ensure no POSIX alarm was left armed by alarm().
        assert_eq!(alarm::cancel(), None);

        let _ = proc.kill();
        let _ = proc.wait();
        ctx.inner.write().await.retiring_session = None;
    }

    #[test]
    fn initial_session_env_preserves_graphical_handover_when_seamless() {
        let make_term_ctx = |seamless: bool| {
            Context::new(
                "/bin/true".into(),
                "greeter".into(),
                "greetd".into(),
                "greetd".into(),
                TerminalMode::Terminal {
                    path: "/dev/tty1".into(),
                    vt: 1,
                    switch: true,
                    graphics: seamless,
                },
                seamless,
                false,
                String::new(),
                "/tmp/nonexistent-greetd.sock".into(),
            )
        };

        let seamless_ctx = make_term_ctx(true);
        let initial_env = seamless_ctx.unauthenticated_session_env(&SessionClass::User);
        assert_eq!(
            initial_env,
            vec![
                "XDG_SESSION_TYPE=wayland".to_string(),
                "GREETD_SEAMLESS_HANDOVER=1".to_string()
            ]
        );
        assert!(is_seamless_handover_env(&initial_env));
        assert!(crate::session::worker::should_use_graphics(
            true,
            &SessionClass::User,
            &initial_env
        ));
        assert!(seamless_ctx
            .unauthenticated_session_env(&SessionClass::Greeter)
            .is_empty());

        let non_seamless_ctx = make_term_ctx(false);
        let tty_env = non_seamless_ctx.unauthenticated_session_env(&SessionClass::User);
        assert!(tty_env.is_empty());
        assert!(!is_seamless_handover_env(&tty_env));
        assert!(!crate::session::worker::should_use_graphics(
            false,
            &SessionClass::User,
            &tty_env
        ));

        let stdin_ctx = make_test_context(true);
        assert!(stdin_ctx
            .unauthenticated_session_env(&SessionClass::User)
            .is_empty());
    }

    #[tokio::test]
    async fn retire_existing_greeter_gracefully_allows_pam_teardown_and_reaps() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        let ctx = make_test_context(true);
        let unique = format!(
            "greetd-retire-grace-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sub_pid_file = dir.join("sub.pid");
        let pam_closed_file = dir.join("pam.closed");

        // Simulate a session worker (`task`) waiting on an inner greeter (`sub_task`),
        // then performing PAM close_session after `sub_task` exits cleanly on SIGTERM.
        let worker_script = format!(
            "sleep 30 & sub=$!; echo $sub > '{}'; wait $sub; sleep 0.08; echo closed > '{}'",
            sub_pid_file.display(),
            pam_closed_file.display()
        );
        let worker_proc = Command::new("/bin/sh")
            .args(["-c", &worker_script])
            .spawn()
            .expect("spawn simulated session worker");
        let worker_pid = Pid::from_raw(worker_proc.id() as i32);

        // Wait until the worker publishes its sub_task PID.
        let mut sub_pid = None;
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&sub_pid_file) {
                if let Ok(raw) = text.trim().parse::<i32>() {
                    sub_pid = Some(Pid::from_raw(raw));
                    break;
                }
            }
            sleep(Duration::from_millis(10)).await;
        }
        let sub_pid = sub_pid.expect("sub_task pid written");

        let retiring = RetiringSession {
            child: SessionChild {
                task: worker_pid,
                sub_task: sub_pid,
            },
            is_greeter: true,
            vt: None,
            vt_path: None,
            retire_task: None,
        };

        // Ensure inner lock is not held during graceful retirement.
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let ctx_ref = Rc::clone(&ctx);
        LocalSet::new()
            .run_until(async move {
                let check_lock = tokio::task::spawn_local(async move {
                    sleep(Duration::from_millis(20)).await;
                    assert!(
                        ctx_ref.inner.try_read().is_ok(),
                        "inner lock must not be held during retiring_session teardown"
                    );
                    let _ = done_tx.send(());
                });
                ctx.retire_existing_session(retiring, Duration::from_secs(2))
                    .await;
                let _ = done_rx.await;
                let _ = check_lock.await;
            })
            .await;

        assert_eq!(
            std::fs::read_to_string(&pam_closed_file)
                .expect("worker must finish PAM teardown on SIGTERM")
                .trim(),
            "closed"
        );
        // Worker must already be reaped cleanly (no zombie).
        assert_eq!(
            waitpid(worker_pid, Some(WaitPidFlag::WNOHANG)),
            Err(nix::errno::Errno::ECHILD)
        );
        std::mem::forget(worker_proc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn retire_existing_greeter_escalates_to_sigkill_and_reaps_stubborn_child() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        let ctx = make_test_context(true);
        let (proc, pid) = spawn_sleep_child(true);
        sleep(Duration::from_millis(80)).await;

        let retiring = RetiringSession {
            child: SessionChild {
                task: pid,
                sub_task: pid,
            },
            is_greeter: true,
            vt: None,
            vt_path: None,
            retire_task: None,
        };

        let start = Instant::now();
        ctx.retire_existing_session(retiring, Duration::from_millis(180))
            .await;
        let elapsed = start.elapsed();

        assert!(
            elapsed >= Duration::from_millis(150) && elapsed < Duration::from_secs(2),
            "expected escalation right after grace period, elapsed={:?}",
            elapsed
        );
        assert_eq!(
            waitpid(pid, Some(WaitPidFlag::WNOHANG)),
            Err(nix::errno::Errno::ECHILD)
        );
        std::mem::forget(proc);
    }

    #[tokio::test]
    async fn fast_exiting_user_session_during_handover_keeps_greeter_and_aborts() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        let ctx = make_test_context(true);
        let (mut greeter_proc, greeter_pid) = spawn_sleep_child(false);

        // Spawn a user session worker that exits immediately during handover.
        let user_proc = Command::new("/bin/sh")
            .args(["-c", "exit 1"])
            .spawn()
            .expect("spawn fast-exiting user worker");
        let user_pid = Pid::from_raw(user_proc.id() as i32);

        {
            let mut inner = ctx.inner.write().await;
            inner.current = Some(SessionChildSet::greeter(
                SessionChild {
                    task: greeter_pid,
                    sub_task: greeter_pid,
                },
                None,
                None,
            ));
            inner.handover_in_progress = true;
            inner.handover_pid = Some(user_pid);
            inner.handover_exited = false;
        }

        // Wait until check_children() reaps the fast-exiting handover child.
        let start = Instant::now();
        loop {
            ctx.check_children().await.expect("check_children ok");
            if ctx.inner.read().await.handover_exited {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "timed out waiting for handover child to exit"
            );
            sleep(Duration::from_millis(10)).await;
        }
        std::mem::forget(user_proc);

        // Completing the handover must detect the early exit, abort cleanly,
        // keep the active greeter in `current`, and never populate `retiring_session`.
        let (read_fd, _write_fd) = create_readiness_pipe().expect("pipe");
        let res = ctx
            .complete_seamless_handover(
                SessionChild {
                    task: user_pid,
                    sub_task: user_pid,
                },
                None,
                None,
                read_fd,
                None,
            )
            .await;
        assert!(
            res.is_err(),
            "handover must abort when user session exited early"
        );

        {
            let inner = ctx.inner.read().await;
            assert!(!inner.handover_in_progress);
            assert_eq!(inner.handover_pid, None);
            assert!(!inner.handover_exited);
            assert!(inner.retiring_session.is_none());
            assert!(
                matches!(&inner.current, Some(c) if c.is_greeter && c.child.owns_pid(greeter_pid)),
                "active greeter must remain intact after aborted handover"
            );
        }

        let _ = greeter_proc.kill();
        let _ = greeter_proc.wait();
        ctx.inner.write().await.current = None;
    }

    #[tokio::test]
    async fn handover_unblocks_and_resets_lockout_when_worker_dies_or_times_out() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (mut greeter_proc, greeter_pid) = spawn_sleep_child(false);
                {
                    let mut inner = ctx.inner.write().await;
                    inner.current = Some(SessionChildSet::greeter(
                        SessionChild {
                            task: greeter_pid,
                            sub_task: greeter_pid,
                        },
                        None,
                        None,
                    ));
                }

                // 1. Worker closes socketpair (e.g. crash before FinalChildPid):
                // await_handover_start unblocks immediately without waiting for timeout.
                let (parent_sock, child_sock) =
                    crate::session::worker::create_worker_socketpair().expect("socketpair");
                parent_sock.set_nonblocking(true).expect("nonblocking");
                let mut session = Session::from_test_socket(
                    Pid::from_raw(999_991),
                    tokio::net::UnixDatagram::from_std(parent_sock).expect("tokio datagram"),
                );
                let (_read_fd, write_fd) = create_readiness_pipe().expect("pipe");
                {
                    let mut inner = ctx.inner.write().await;
                    inner.handover_in_progress = true;
                    inner.handover_pid = Some(session.pid());
                    inner.handover_exited = false;
                }
                let dropper = std::thread::spawn(move || {
                    let mut buf = [0u8; 10240];
                    let _ = crate::session::worker::ParentToSessionChild::recv_with_fds(
                        &child_sock,
                        &mut buf,
                    );
                    drop(child_sock);
                });
                let res = ctx
                    .await_handover_start(
                        &mut session,
                        TerminalMode::Stdin,
                        Some(write_fd),
                        None,
                        Duration::from_secs(5),
                    )
                    .await;
                dropper.join().expect("join");
                assert!(matches!(res, Err((_, false))));
                ctx.inner.write().await.finish_handover();
                assert!(!ctx.inner.read().await.handover_in_progress);
                // Login is no longer locked out (create_session succeeds instead of rejecting
                // with "a session handover is already in progress").
                ctx.create_session("alice".into())
                    .await
                    .expect("create_session must not be locked out after aborted handover");
                let _ = ctx.cancel().await;

                // 2. Worker reaped by check_children() while socket fd still open:
                // handover_notify wakes await_handover_start immediately.
                let (parent_sock2, _child_sock2_held_open) =
                    crate::session::worker::create_worker_socketpair().expect("socketpair2");
                parent_sock2.set_nonblocking(true).expect("nonblocking2");
                let worker_proc = Command::new("/bin/sh")
                    .args(["-c", "sleep 0.03; exit 1"])
                    .spawn()
                    .expect("spawn dying worker");
                let worker_pid = Pid::from_raw(worker_proc.id() as i32);
                let mut session2 = Session::from_test_socket(
                    worker_pid,
                    tokio::net::UnixDatagram::from_std(parent_sock2).expect("tokio datagram2"),
                );
                let (_read_fd2, write_fd2) = create_readiness_pipe().expect("pipe2");
                {
                    let mut inner = ctx.inner.write().await;
                    inner.handover_in_progress = true;
                    inner.handover_pid = Some(worker_pid);
                    inner.handover_exited = false;
                }
                let ctx_reap = Rc::clone(&ctx);
                let reaper = tokio::task::spawn_local(async move {
                    loop {
                        ctx_reap.check_children().await.expect("check_children");
                        if ctx_reap.inner.read().await.handover_exited {
                            break;
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                });
                let start = Instant::now();
                let res2 = ctx
                    .await_handover_start(
                        &mut session2,
                        TerminalMode::Stdin,
                        Some(write_fd2),
                        None,
                        Duration::from_secs(5),
                    )
                    .await;
                let _ = reaper.await;
                std::mem::forget(worker_proc);
                assert!(matches!(res2, Err((_, false))));
                assert!(start.elapsed() < Duration::from_secs(2));
                ctx.inner.write().await.finish_handover();

                // 3. Safety timeout aborts wedged worker handover.
                let (parent_sock3, _child_sock3_held_open) =
                    crate::session::worker::create_worker_socketpair().expect("socketpair3");
                parent_sock3.set_nonblocking(true).expect("nonblocking3");
                let mut session3 = Session::from_test_socket(
                    Pid::from_raw(999_992),
                    tokio::net::UnixDatagram::from_std(parent_sock3).expect("tokio datagram3"),
                );
                let (_read_fd3, write_fd3) = create_readiness_pipe().expect("pipe3");
                {
                    let mut inner = ctx.inner.write().await;
                    inner.handover_in_progress = true;
                    inner.handover_pid = Some(session3.pid());
                    inner.handover_exited = false;
                }
                let res3 = ctx
                    .await_handover_start(
                        &mut session3,
                        TerminalMode::Stdin,
                        Some(write_fd3),
                        None,
                        Duration::from_millis(40),
                    )
                    .await;
                assert!(matches!(res3, Err((_, true))));
                ctx.inner.write().await.finish_handover();

                let _ = greeter_proc.kill();
                let _ = greeter_proc.wait();
                ctx.inner.write().await.current = None;
                drain_test_children();
            })
            .await;
    }

    #[tokio::test]
    async fn check_children_restores_vt_text_mode_on_abnormal_user_exit() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        let ctx = make_test_context(true);
        let mut user_proc = Command::new("/bin/sh")
            .args(["-c", "exec sleep 30"])
            .spawn()
            .expect("spawn dummy user session");
        let user_pid = Pid::from_raw(user_proc.id() as i32);

        {
            let mut inner = ctx.inner.write().await;
            inner.current = Some(SessionChildSet::user(
                SessionChild {
                    task: user_pid,
                    sub_task: user_pid,
                },
                Some(99),
                Some("/dev/tty99-test".into()),
                None,
            ));
        }

        RECORDED_VT_RESTORES.with(|v| v.borrow_mut().clear());
        let _ = user_proc.kill();
        std::mem::forget(user_proc);

        // Give the kernel a brief moment to mark the SIGKILLed child as a zombie.
        for _ in 0..50 {
            let _ = ctx.check_children().await;
            if ctx.inner.read().await.current.is_none() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }

        assert!(ctx.inner.read().await.current.is_none());
        let restored = RECORDED_VT_RESTORES.with(|v| v.borrow().clone());
        assert_eq!(restored, vec!["/dev/tty99-test".to_string()]);
        drain_test_children();
    }

    #[tokio::test]
    async fn logout_handover_acks_user_after_greeter_ready_and_retires_cleanly() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (mut user_proc, user_pid) = spawn_sleep_child(false);
                let (mut greeter_proc, greeter_pid) = spawn_sleep_child(false);
                let (ready_read_fd, ready_write_fd) = create_readiness_pipe().expect("pipe");
                let (logout_parent, logout_child) =
                    create_logout_socketpair().expect("logout socketpair");

                {
                    let mut inner = ctx.inner.write().await;
                    inner.current = Some(SessionChildSet::user(
                        SessionChild {
                            task: user_pid,
                            sub_task: user_pid,
                        },
                        Some(2),
                        Some("/dev/tty98-test".into()),
                        None,
                    ));
                    inner.handover_in_progress = true;
                    inner.handover_pid = Some(greeter_pid);
                }

                // Complete reverse handover: greeter becomes `current`, user moves to `retiring_session`.
                ctx.complete_logout_handover(
                    SessionChild {
                        task: greeter_pid,
                        sub_task: greeter_pid,
                    },
                    Some(1),
                    Some("/dev/tty97-test".into()),
                    ready_read_fd,
                    logout_parent,
                )
                .await;

                {
                    let inner = ctx.inner.read().await;
                    assert!(matches!(&inner.current, Some(c) if c.is_greeter && c.child.owns_pid(greeter_pid)));
                    assert!(matches!(&inner.retiring_session, Some(r) if !r.is_greeter && r.child.owns_pid(user_pid)));
                }

                // Before greeter signals readiness, user must NOT receive logout ACK yet.
                sleep(Duration::from_millis(40)).await;
                let mut ack = [0u8; 4];
                let pre = unsafe {
                    libc::recv(
                        logout_child.as_raw_fd(),
                        ack.as_mut_ptr().cast(),
                        ack.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                assert_eq!(pre, -1);

                // Greeter flips Frame 1 and writes readiness byte.
                let ready = b"1";
                let written = unsafe {
                    libc::write(
                        ready_write_fd.as_raw_fd(),
                        ready.as_ptr().cast(),
                        ready.len(),
                    )
                };
                assert_eq!(written, 1);
                drop(ready_write_fd);

                // User receives 'G' ACK promptly without being SIGTERMed first.
                let mut got_ack = false;
                for _ in 0..80 {
                    let n = unsafe {
                        libc::recv(
                            logout_child.as_raw_fd(),
                            ack.as_mut_ptr().cast(),
                            ack.len(),
                            libc::MSG_DONTWAIT,
                        )
                    };
                    if n == 1 && ack[0] == SEAMLESS_LOGOUT_ACK_BYTE {
                        got_ack = true;
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
                assert!(got_ack, "user compositor must receive 'G' ACK after greeter Frame-1 readiness");

                // Simulate user exiting cleanly upon receiving ACK and being reaped.
                RECORDED_VT_RESTORES.with(|v| v.borrow_mut().clear());
                let _ = user_proc.kill();
                std::mem::forget(user_proc);
                for _ in 0..50 {
                    ctx.check_children().await.expect("check_children");
                    if ctx.inner.read().await.retiring_session.is_none() {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
                assert!(ctx.inner.read().await.retiring_session.is_none());
                let restored = RECORDED_VT_RESTORES.with(|v| v.borrow().clone());
                assert_eq!(restored, vec!["/dev/tty98-test".to_string()]);

                let _ = greeter_proc.kill();
                let _ = greeter_proc.wait();
                ctx.inner.write().await.current = None;
                drain_test_children();
            })
            .await;
    }

    #[tokio::test]
    async fn logout_request_aborts_cleanly_with_ack_when_seamless_vt_unavailable() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        LocalSet::new()
            .run_until(async {
                // Stdin terminal mode cannot allocate a second VT, so logout handover
                // must immediately send ACK so the user compositor exits without hanging.
                let ctx = make_test_context(true);
                let (mut user_proc, user_pid) = spawn_sleep_child(false);
                let (logout_parent, logout_child) =
                    create_logout_socketpair().expect("logout socketpair");

                {
                    let mut inner = ctx.inner.write().await;
                    let watch = ctx.spawn_logout_watcher_task(user_pid, logout_parent);
                    inner.current = Some(SessionChildSet::user(
                        SessionChild {
                            task: user_pid,
                            sub_task: user_pid,
                        },
                        None,
                        None,
                        Some(watch),
                    ));
                }

                // User sends logout request 'L'.
                let req = [SEAMLESS_LOGOUT_REQUEST_BYTE];
                let n = unsafe {
                    libc::send(logout_child.as_raw_fd(), req.as_ptr().cast(), req.len(), 0)
                };
                assert_eq!(n, 1);

                // Must promptly receive 'G' ACK fallback without getting stuck.
                let mut ack = [0u8; 4];
                let mut got_ack = false;
                for _ in 0..80 {
                    let r = unsafe {
                        libc::recv(
                            logout_child.as_raw_fd(),
                            ack.as_mut_ptr().cast(),
                            ack.len(),
                            libc::MSG_DONTWAIT,
                        )
                    };
                    if r == 1 && ack[0] == SEAMLESS_LOGOUT_ACK_BYTE {
                        got_ack = true;
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
                assert!(
                    got_ack,
                    "fallback must ACK user when 2-VT allocation is unavailable"
                );
                assert!(!ctx.inner.read().await.handover_in_progress);

                let _ = user_proc.kill();
                let _ = user_proc.wait();
                ctx.inner.write().await.current = None;
                drain_test_children();
            })
            .await;
    }

    #[tokio::test]
    async fn logout_eof_without_request_does_not_trigger_handover() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        LocalSet::new()
            .run_until(async {
                let (logout_parent, logout_child) =
                    create_logout_socketpair().expect("logout socketpair");
                drop(logout_child);
                let res = wait_for_logout_request(logout_parent).await;
                assert!(
                    res.is_none(),
                    "EOF without 'L' must not trigger seamless logout"
                );
            })
            .await;
    }

    #[tokio::test]
    async fn logout_retire_escalates_if_user_ignores_ack_and_sigterm() {
        let _guard = CHILD_TEST_LOCK.lock().await;
        LocalSet::new()
            .run_until(async {
                let ctx = make_test_context(true);
                let (ready_read_fd, ready_write_fd) = create_readiness_pipe().expect("pipe");
                let (logout_parent, logout_child) =
                    create_logout_socketpair().expect("logout socketpair");
                let (mut proc, pid) = spawn_sleep_child(true);
                sleep(Duration::from_millis(80)).await;

                {
                    let mut inner = ctx.inner.write().await;
                    let handle = ctx.spawn_retire_session_task(
                        pid,
                        Some(ready_read_fd),
                        Some(logout_parent),
                        Duration::from_secs(10),
                        Duration::from_millis(60),
                        Duration::from_millis(40),
                        Duration::from_millis(160),
                    );
                    inner.retiring_session = Some(RetiringSession {
                        child: SessionChild {
                            task: pid,
                            sub_task: pid,
                        },
                        is_greeter: false,
                        vt: None,
                        vt_path: None,
                        retire_task: Some(handle),
                    });
                }

                // Signal greeter readiness; user ignores 'G' ACK and SIGTERM trap,
                // so retire task must escalate to SIGKILL after ack_grace + kill_after.
                let ready = b"1";
                assert_eq!(
                    unsafe {
                        libc::write(
                            ready_write_fd.as_raw_fd(),
                            ready.as_ptr().cast(),
                            ready.len(),
                        )
                    },
                    1
                );
                drop(ready_write_fd);

                assert!(
                    wait_child_exit(&mut proc, Duration::from_secs(2)).await,
                    "wedged user session was not terminated after ACK grace + SIGKILL escalation"
                );
                let mut ack = [0u8; 4];
                let r = unsafe {
                    libc::recv(
                        logout_child.as_raw_fd(),
                        ack.as_mut_ptr().cast(),
                        ack.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                assert_eq!(r, 1);
                assert_eq!(ack[0], SEAMLESS_LOGOUT_ACK_BYTE);
                ctx.inner.write().await.retiring_session = None;
            })
            .await;
    }
}
