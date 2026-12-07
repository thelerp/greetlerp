use std::{
    fs::File,
    path::Path,
    time::{Duration, Instant},
};

use nix::{
    sys::wait::{waitpid, WaitPidFlag, WaitStatus},
    unistd::alarm,
};
use tokio::{sync::RwLock, time::sleep};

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

struct SessionChildSet {
    child: SessionChild,
    time: Instant,
    is_greeter: bool,
}

struct SessionSet {
    session: Session,
    time: Instant,
    seamless_vt: bool,
}

struct ContextInner {
    current: Option<SessionChildSet>,
    retiring_greeter: Option<SessionChildSet>,
    scheduled: Option<SessionSet>,
    configuring: Option<SessionSet>,
    handover_in_progress: bool,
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

    fn allocate_user_tty(&self) -> Result<(TerminalMode, bool), Error> {
        if !self.seamless_vt_enabled() {
            return Ok((self.term_mode.clone(), false));
        }
        match &self.term_mode {
            TerminalMode::Terminal { vt: greeter_vt, .. } => {
                let sys_term = Terminal::open("/dev/tty0")
                    .map_err(|e| format!("unable to open terminal: {e}"))?;
                let next_vt = sys_term
                    .vt_get_next()
                    .map_err(|e| format!("unable to get next VT: {e}"))?;
                // Only use 2-VT seamless handover if the kernel gave us a valid,
                // genuinely free VT distinct from the greeter VT. Never guess a VT
                // number that might belong to another active session.
                if next_vt == 0 || next_vt > 63 || next_vt == *greeter_vt {
                    return Ok((self.term_mode.clone(), false));
                }
                Ok((
                    TerminalMode::Terminal {
                        path: format!("/dev/tty{next_vt}"),
                        vt: next_vt,
                        switch: true,
                        graphics: true,
                    },
                    true,
                ))
            }
            TerminalMode::Stdin => Ok((TerminalMode::Stdin, false)),
        }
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

        let (user_tty, seamless_vt) = self.allocate_user_tty()?;

        let mut session_set = SessionSet {
            session: Session::new_external()?,
            time: Instant::now(),
            seamless_vt,
        };
        session_set
            .session
            .initiate(
                &self.pam_service,
                SessionClass::User,
                &username,
                true,
                &user_tty,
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
    pub async fn start(&self, cmd: Vec<String>, env: Vec<String>) -> Result<(), Error> {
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
                    let do_seamless = s.seamless_vt && is_graphical_env(&env);

                    // Send our arguments to the session.
                    s.session.send_args(cmd, env).await?;

                    if do_seamless {
                        // Seamless 2-VT KD_GRAPHICS handover: start the user session on its
                        // dedicated VT while the greeter stays alive on the greeter VT. Once
                        // VT_ACTIVATE switches VTs, logind pauses the greeter (so its compositor
                        // won't disable the CRTC on exit) and we retire the greeter shortly after.
                        self.inner.write().await.handover_in_progress = true;

                        let user_child = match s.session.start().await {
                            Ok(child) => child,
                            Err(e) => {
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
                        if let Some(mut old_greeter) = inner.current.take() {
                            old_greeter.time = Instant::now();
                            inner.retiring_greeter = Some(old_greeter);
                        }
                        inner.current = Some(SessionChildSet {
                            child: user_child,
                            time: Instant::now(),
                            is_greeter: false,
                        });
                        drop(inner);

                        // Give logind a moment to deliver PauseDevice to the now-inactive
                        // greeter VT before sending SIGTERM via alarm().
                        alarm::set(1);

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

    /// Notify the Context of an alarm.
    pub async fn alarm(&self) -> Result<(), Error> {
        let mut inner = self.inner.write().await;

        if let Some(g) = inner.retiring_greeter.as_ref() {
            if g.time.elapsed() > Duration::from_secs(5) {
                g.child.kill();
            } else {
                g.child.term();
            }
            alarm::set(1);
        }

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
                            if inner.scheduled.is_none() {
                                alarm::cancel();
                            }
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
    use nix::unistd::Pid;

    fn make_test_context(seamless: bool) -> Context {
        Context::new(
            "/bin/true".into(),
            "greeter".into(),
            "greetd".into(),
            "greetd".into(),
            TerminalMode::Stdin,
            seamless,
            false,
            String::new(),
            "/tmp/nonexistent-greetd.sock".into(),
        )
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
            inner.retiring_greeter = inner.current.take();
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
}
