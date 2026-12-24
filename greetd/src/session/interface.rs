use std::{
    ffi::CString,
    os::unix::io::{AsRawFd, OwnedFd},
    time::{Duration, Instant},
};

use nix::{
    fcntl::{fcntl, FcntlArg, FdFlag},
    sys::{
        signal::Signal,
        wait::{waitpid, WaitPidFlag, WaitStatus},
    },
    unistd::{execv, fork, ForkResult, Pid},
};

use async_trait::async_trait;

use tokio::{io::Interest, net::UnixDatagram as TokioUnixDatagram, time::sleep};

use super::worker::{
    create_worker_socketpair, send_msg_with_fds, AuthMessageType, ParentToSessionChild,
    SessionChildToParent, SessionClass, TerminalMode,
};
use crate::{error::Error, scrambler::Scrambler};

#[async_trait]
trait AsyncRecv<T: Sized> {
    async fn recv(sock: &mut TokioUnixDatagram) -> Result<T, Error>;
}

#[async_trait]
trait AsyncSend {
    async fn send(&self, sock: &mut TokioUnixDatagram) -> Result<(), Error>;
}

#[async_trait]
impl AsyncSend for ParentToSessionChild<'_> {
    async fn send(&self, sock: &mut TokioUnixDatagram) -> Result<(), Error> {
        let mut out =
            serde_json::to_vec(self).map_err(|e| format!("unable to serialize message: {e}"))?;
        sock.send(&out)
            .await
            .map_err(|e| format!("unable to send message: {e}"))?;
        out.scramble();
        Ok(())
    }
}

#[async_trait]
impl AsyncRecv<SessionChildToParent> for SessionChildToParent {
    async fn recv(sock: &mut TokioUnixDatagram) -> Result<SessionChildToParent, Error> {
        let mut data = [0; 10240];
        let len = sock
            .recv(&mut data[..])
            .await
            .map_err(|e| format!("unable to recieve message: {e}"))?;
        if len == 0 {
            return Err("session worker closed connection unexpectedly".into());
        }
        let msg = serde_json::from_slice(&data[..len])
            .map_err(|e| format!("unable to deserialize message: {e}"))?;
        Ok(msg)
    }
}

/// Tracks the processes spawned by a session
pub struct SessionChild {
    pub task: Pid,
    pub sub_task: Pid,
}

impl SessionChild {
    /// Check if this session has this pid.
    pub fn owns_pid(&self, pid: Pid) -> bool {
        self.task == pid
    }

    /// Send SIGTERM to the session child.
    pub fn term(&self) {
        let _ = nix::sys::signal::kill(self.sub_task, Signal::SIGTERM);
    }

    /// Send SIGKILL to the session child.
    pub fn kill(&self) {
        let _ = nix::sys::signal::kill(self.sub_task, Signal::SIGKILL);
        let _ = nix::sys::signal::kill(self.task, Signal::SIGKILL);
    }

    /// Send SIGTERM and wait up to `grace_period` for PAM teardown before escalating to SIGKILL.
    pub async fn terminate_gracefully(&self, grace_period: Duration) {
        self.term();
        if wait_for_exit(self.task, grace_period, Duration::from_millis(25)).await {
            return;
        }
        self.kill();
        wait_for_exit(
            self.task,
            Duration::from_millis(500),
            Duration::from_millis(10),
        )
        .await;
    }
}

async fn wait_for_exit(pid: Pid, timeout: Duration, poll_interval: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(..))
            | Ok(WaitStatus::Signaled(..))
            | Err(nix::errno::Errno::ECHILD) => return true,
            Err(nix::errno::Errno::EINTR) => continue,
            _ => {}
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        sleep(poll_interval.min(deadline - now)).await;
    }
}

#[derive(Debug)]
pub enum SessionState {
    Question(AuthMessageType, String),
    Ready,
}

/// A device to initiate a logged in PAM session.
pub struct Session {
    task: Pid,
    sock: TokioUnixDatagram,
    last_msg: Option<SessionChildToParent>,
}

fn wrap_parent_socket(
    parentfd: std::os::unix::net::UnixDatagram,
) -> Result<TokioUnixDatagram, Error> {
    // TokioUnixDatagram::from_std requires the socket to be non-blocking;
    // otherwise recv().await blocks the Tokio runtime thread and defeats
    // handover timeouts and SIGCHLD handling.
    parentfd
        .set_nonblocking(true)
        .map_err(|e| format!("unable to set session socket non-blocking: {e}"))?;
    Ok(TokioUnixDatagram::from_std(parentfd)?)
}

impl Session {
    /// Create a session started as an external process.
    pub fn new_external() -> Result<Session, Error> {
        // SOCK_SEQPACKET preserves message boundaries and delivers EOF on peer death.
        let (parentfd, childfd) = create_worker_socketpair()?;

        let raw_child = childfd.as_raw_fd();
        let mut cur_flags = FdFlag::from_bits_retain(fcntl(raw_child, FcntlArg::F_GETFD)?);
        cur_flags.remove(FdFlag::FD_CLOEXEC);
        fcntl(raw_child, FcntlArg::F_SETFD(cur_flags))?;

        // On Linux, /proc/self/exe is a reference to the original file, which remains valid
        // in spite of unlink or rename similar to an already open fd. It is, however, not very
        // portable. On FreeBSD, we would likely need to open our own process file early and rely
        // on fexecve, using the KERN_PROC_PATHNAME sysctl to get the path.
        #[allow(unreachable_code)]
        let child = match unsafe { fork() }.map_err(|e| format!("unable to fork: {e}"))? {
            ForkResult::Parent { child, .. } => child,
            ForkResult::Child => {
                execv(
                    &CString::new("/proc/self/exe").unwrap(),
                    &[
                        &CString::new("greetd").unwrap(),
                        &CString::new("--session-worker").unwrap(),
                        &CString::new(format!("{}", raw_child as usize)).unwrap(),
                    ],
                )
                .expect("unable to exec");

                unreachable!("after exec");
            }
        };

        Ok(Session {
            task: child,
            sock: wrap_parent_socket(parentfd)?,
            last_msg: None,
        })
    }

    /// Return the PID of the session worker process.
    pub fn pid(&self) -> Pid {
        self.task
    }

    #[cfg(test)]
    pub(crate) fn from_test_socket(task: Pid, sock: TokioUnixDatagram) -> Self {
        Self {
            task,
            sock,
            last_msg: None,
        }
    }

    /// Initiates the session, which will cause authentication to begin.
    #[allow(clippy::too_many_arguments)]
    pub async fn initiate(
        &mut self,
        service: &str,
        class: SessionClass,
        user: &str,
        authenticate: bool,
        term_mode: &TerminalMode,
        source_profile: bool,
        listener_path: &str,
    ) -> Result<(), Error> {
        let msg = ParentToSessionChild::InitiateLogin {
            service,
            class,
            user,
            authenticate,
            tty: term_mode.clone(),
            source_profile,
            listener_path,
        };
        msg.send(&mut self.sock).await?;
        Ok(())
    }

    /// Return the current state of this session.
    pub async fn get_state(&mut self) -> Result<SessionState, Error> {
        let msg = match self.last_msg.take() {
            Some(msg) => msg,
            None => SessionChildToParent::recv(&mut self.sock).await?,
        };

        self.last_msg = Some(msg.clone());

        match msg {
            SessionChildToParent::PamMessage { style, msg } => {
                Ok(SessionState::Question(style, msg))
            }
            SessionChildToParent::Success => Ok(SessionState::Ready),
            SessionChildToParent::Error(e) => Err(e),
            msg => panic!(
                "expected PamMessage, Success or Error from session worker, got: {:?}",
                msg
            ),
        }
    }

    /// Cancel the session.
    pub async fn cancel(&mut self) -> Result<(), Error> {
        self.last_msg = None;
        ParentToSessionChild::Cancel.send(&mut self.sock).await?;
        Ok(())
    }

    /// Send a response to an authentication question, or None to cancel the
    /// authentication attempt.
    pub async fn post_response(&mut self, answer: Option<String>) -> Result<(), Error> {
        self.last_msg = None;
        let r = ParentToSessionChild::PamResponse { resp: answer };
        r.send(&mut self.sock).await?;
        if let ParentToSessionChild::PamResponse {
            resp: Some(mut resp),
        } = r
        {
            resp.scramble();
        }
        Ok(())
    }

    ///
    /// Send the arguments that will be used to start the session.
    ///
    pub async fn send_args(&mut self, cmd: Vec<String>, env: Vec<String>) -> Result<(), Error> {
        let msg = ParentToSessionChild::Args { env, cmd };
        msg.send(&mut self.sock).await?;

        let msg = SessionChildToParent::recv(&mut self.sock).await?;

        self.last_msg = Some(msg.clone());

        match msg {
            SessionChildToParent::Success => Ok(()),
            SessionChildToParent::Error(e) => Err(e),
            msg => panic!(
                "expected Success or Error from session worker, got: {:?}",
                msg
            ),
        }
    }

    ///
    /// Start the session using the terminal configured during initiate.
    ///
    pub async fn start(&mut self) -> Result<SessionChild, Error> {
        self.start_with(None, None, None).await
    }

    ///
    /// Start the session, optionally overriding its target terminal and passing
    /// inheritable Frame-1 readiness and seamless logout FDs via `SCM_RIGHTS`.
    ///
    pub async fn start_with(
        &mut self,
        tty: Option<TerminalMode>,
        ready_fd: Option<OwnedFd>,
        logout_fd: Option<OwnedFd>,
    ) -> Result<SessionChild, Error> {
        let msg = ParentToSessionChild::Start {
            tty,
            has_ready_fd: ready_fd.is_some(),
            has_logout_fd: logout_fd.is_some(),
        };
        let mut raw_fds = Vec::with_capacity(2);
        if let Some(ref fd) = ready_fd {
            raw_fds.push(fd.as_raw_fd());
        }
        if let Some(ref fd) = logout_fd {
            raw_fds.push(fd.as_raw_fd());
        }
        if !raw_fds.is_empty() {
            let out = serde_json::to_vec(&msg)
                .map_err(|e| format!("unable to serialize message: {e}"))?;
            loop {
                self.sock
                    .writable()
                    .await
                    .map_err(|e| format!("unable to wait for session socket: {e}"))?;
                match self.sock.try_io(Interest::WRITABLE, || {
                    send_msg_with_fds(self.sock.as_raw_fd(), &out, &raw_fds)
                }) {
                    Ok(_) => break,
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        continue;
                    }
                    Err(e) => return Err(format!("unable to send start message: {e}").into()),
                }
            }
            // Close the child ends in greetd parent immediately after handing
            // them off to the session worker.
            drop(ready_fd);
            drop(logout_fd);
        } else {
            msg.send(&mut self.sock).await?;
        }

        let sub_task = loop {
            match SessionChildToParent::recv(&mut self.sock).await? {
                SessionChildToParent::Error(e) => return Err(e),
                SessionChildToParent::FinalChildPid(raw_pid) => {
                    break Pid::from_raw(raw_pid as i32)
                }
                SessionChildToParent::PamMessage { .. } => {
                    // pam_conv after start, ignore
                    ParentToSessionChild::PamResponse { resp: None }
                        .send(&mut self.sock)
                        .await?;
                    continue;
                }
                msg => panic!(
                    "expected Error or FinalChildPid from session worker, got: {:?}",
                    msg
                ),
            };
        };

        let _ = self.sock.shutdown(std::net::Shutdown::Both);

        Ok(SessionChild {
            task: self.task,
            sub_task,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn start_with_returns_error_when_worker_dies_and_closes_socket() {
        let (parent, child) = create_worker_socketpair().expect("socketpair");
        parent.set_nonblocking(true).expect("nonblocking");
        let sock = TokioUnixDatagram::from_std(parent).expect("tokio datagram");
        let mut session = Session::from_test_socket(Pid::from_raw(999_999), sock);

        // Simulate worker crashing right after receiving Start.
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 10240];
            let _ = ParentToSessionChild::recv(&child, &mut buf);
            drop(child);
        });

        let res =
            tokio::time::timeout(Duration::from_secs(2), session.start_with(None, None, None))
                .await
                .expect("start_with must not hang when worker closes socket");
        assert!(res.is_err(), "start_with must fail when worker exits");
        handle.join().expect("join");
    }

    #[tokio::test]
    async fn wrap_parent_socket_is_nonblocking_so_timeout_fires_when_worker_wedges() {
        let (parent, _child) = create_worker_socketpair().expect("socketpair");
        let sock = wrap_parent_socket(parent).expect("wrap_parent_socket");
        let mut session = Session::from_test_socket(Pid::from_raw(999_998), sock);

        // Worker holds its end open without responding (e.g. wedged in VT_WAITACTIVE):
        // start_with must yield to Tokio so the handover timeout actually fires.
        let timed_out = tokio::time::timeout(
            Duration::from_millis(100),
            session.start_with(None, None, None),
        )
        .await;
        assert!(
            timed_out.is_err(),
            "start_with must yield asynchronously instead of blocking Tokio runtime"
        );
    }
}
