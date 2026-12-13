use std::{os::unix::fs::PermissionsExt, path::Path, rc::Rc};

use nix::{
    sys::stat::{umask, Mode},
    unistd::{chown, getpid, Gid, Uid},
};
use tokio::{
    net::{UnixListener, UnixStream},
    signal::unix::{signal, SignalKind},
    task,
};

use crate::{
    config::{Config, VtSelection},
    context::Context,
    error::Error,
    session::worker::TerminalMode,
    terminal::{self, Terminal},
};
use greetd_ipc::{
    codec::{Error as CodecError, TokioCodec},
    ErrorType, Request, Response,
};

fn reset_vt(term_mode: &TerminalMode) -> Result<(), Error> {
    match term_mode {
        TerminalMode::Terminal { path, vt, .. } => {
            let term = Terminal::open(path)?;
            term.kd_setmode(terminal::KdMode::Text)?;
            term.vt_setactivate(*vt)?;
        }
        TerminalMode::Stdin => (),
    }
    Ok(())
}

fn wait_vt(term_mode: &TerminalMode) -> Result<(), Error> {
    match term_mode {
        TerminalMode::Terminal { path, vt, .. } => {
            let term = Terminal::open(path)?;
            term.vt_waitactive(*vt)?;
        }
        TerminalMode::Stdin => (),
    }
    Ok(())
}

fn wrap_result<T>(res: Result<T, Error>) -> Response {
    match res {
        Ok(_) => Response::Success,
        Err(Error::Auth(msg)) => Response::Error {
            error_type: ErrorType::AuthError,
            description: msg,
        },
        Err(e) => Response::Error {
            error_type: ErrorType::Error,
            description: e.to_string(),
        },
    }
}

async fn client_get_question(ctx: &Context) -> Response {
    match ctx.get_question().await {
        Ok(Some((auth_message_type, auth_message))) => Response::AuthMessage {
            auth_message_type,
            auth_message,
        },
        res => wrap_result(res),
    }
}

async fn client_handler(ctx: &Rc<Context>, mut s: UnixStream) -> Result<(), Error> {
    loop {
        let req = match Request::read_from(&mut s).await {
            Ok(req) => req,
            Err(CodecError::Eof) => return Ok(()),
            Err(e) => return Err(e.into()),
        };

        let resp = match req {
            Request::CreateSession { username } => match ctx.create_session(username).await {
                Ok(()) => client_get_question(ctx).await,
                res => wrap_result(res),
            },
            Request::PostAuthMessageResponse { response } => {
                match ctx.post_response(response).await {
                    Ok(()) => client_get_question(ctx).await,
                    res => wrap_result(res),
                }
            }
            Request::StartSession { cmd, env } => wrap_result(ctx.start(cmd, env).await),
            Request::CancelSession => wrap_result(ctx.cancel().await),
        };

        resp.write_to(&mut s).await?;
    }
}

// Return a TTY path and the TTY/VT number, based on the configured target.
//
// If the target is VtSelection::Current, return the path to the TTY
// referenced by stdin and the TTY number it is connected to if possible. If
// the referenced TTY is a PTY, fail. Otherwise, open tty0, get the current VT
// number, and return the path to that TTY and VT.
//
// If the target is VtSelection::Next, open tty0 and request the next VT
// number. Return the TTY and VT
//
// If the target is VtSelection::Specific, simply return the specified TTY and
// VT.
//
// If the target is VtSelection::None, return nothing.
fn get_tty(config: &Config) -> Result<TerminalMode, Error> {
    const TTY_PREFIX: &str = "/dev/tty";
    const PTS_PREFIX: &str = "/dev/pts";

    let graphics = config.file.terminal.seamless;

    let term = match config.file.terminal.vt {
        VtSelection::Current => {
            let term = Terminal::stdin();
            match term.ttyname() {
                // We have a usable terminal, so let's decipher and return that
                Ok(term_name)
                    if term_name.starts_with(TTY_PREFIX) && term_name.len() > TTY_PREFIX.len() =>
                {
                    let vt = term_name[TTY_PREFIX.len()..]
                        .parse()
                        .map_err(|e| Error::Other(format!("unable to parse tty number: {e}")))?;

                    TerminalMode::Terminal {
                        path: term_name,
                        vt,
                        switch: false,
                        graphics,
                    }
                }
                Ok(term_name) if term_name.starts_with(PTS_PREFIX) => {
                    return Err("cannot use current VT when started from a psuedo terminal".into())
                }
                // We don't have a usable terminal, so we have to jump through some hoops
                _ => {
                    let sys_term = Terminal::open("/dev/tty0")
                        .map_err(|e| format!("unable to open terminal: {e}"))?;
                    let vt = sys_term
                        .vt_get_current()
                        .map_err(|e| format!("unable to get current VT: {e}"))?;
                    TerminalMode::Terminal {
                        path: format!("/dev/tty{vt}"),
                        vt,
                        switch: false,
                        graphics,
                    }
                }
            }
        }
        VtSelection::Next => {
            let term =
                Terminal::open("/dev/tty0").map_err(|e| format!("unable to open terminal: {e}"))?;
            let vt = term
                .vt_get_next()
                .map_err(|e| format!("unable to get next VT: {e}"))?;
            TerminalMode::Terminal {
                path: format!("/dev/tty{vt}"),
                vt,
                switch: config.file.terminal.switch,
                graphics,
            }
        }
        VtSelection::None => TerminalMode::Stdin,
        VtSelection::Specific(vt) => TerminalMode::Terminal {
            path: format!("/dev/tty{vt}"),
            vt,
            switch: config.file.terminal.switch,
            graphics,
        },
    };
    Ok(term)
}

fn pam_service_exists(service: &str) -> bool {
    Path::new(&format!("/etc/pam.d/{}", service)).exists()
        || Path::new(&format!("/usr/lib/pam.d/{}", service)).exists()
}

struct UmaskGuard(Mode);

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        umask(self.0);
    }
}

// Listener is a convenience wrapper for creating the UnixListener we need, and
// for providing cleanup on Drop.
struct Listener(UnixListener);

impl Listener {
    fn create(uid: Uid, gid: Gid) -> Result<(String, Listener), Error> {
        let path = format!("/run/greetd-{}.sock", getpid().as_raw());
        let listener = Self::create_at(&path, uid, gid)?;
        Ok((path, listener))
    }

    fn create_at(path: &str, uid: Uid, gid: Gid) -> Result<Listener, Error> {
        let _ = std::fs::remove_file(path);
        let listener = {
            // Tighten umask before bind so the socket is never briefly world-connectable.
            let _umask_guard = UmaskGuard(umask(Mode::from_bits_truncate(0o077)));
            Listener(UnixListener::bind(path).map_err(|e| format!("unable to open listener: {e}"))?)
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("unable to chmod greetd socket at {path}: {e}"))?;
        chown(path, Some(uid), Some(gid))
            .map_err(|e| format!("unable to chown greetd socket at {path}: {e}"))?;
        Ok(listener)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let addr = match self.0.local_addr() {
            Ok(addr) => addr,
            Err(_) => return,
        };
        if let Some(path) = addr.as_pathname() {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub async fn main(config: Config) -> Result<(), Error> {
    let service = if pam_service_exists(&config.file.general.service) {
        &config.file.general.service
    } else {
        return Err(format!("PAM '{}' service missing", config.file.general.service).into());
    };

    let greeter_service = if pam_service_exists(&config.file.default_session.service) {
        &config.file.default_session.service
    } else {
        service
    };

    let u = nix::unistd::User::from_name(&config.file.default_session.user)?.ok_or(format!(
        "configured default session user '{}' not found",
        &config.file.default_session.user
    ))?;

    let (listener_path, listener) = Listener::create(u.uid, u.gid)?;

    let term_mode = get_tty(&config)?;

    if !config.file.terminal.switch {
        wait_vt(&term_mode).map_err(|e| format!("unable to wait VT: {e}"))?;
    }

    let ctx = Rc::new(Context::new(
        config.file.default_session.command,
        config.file.default_session.user,
        greeter_service.to_string(),
        service.to_string(),
        term_mode.clone(),
        config.file.terminal.seamless,
        config.file.general.source_profile,
        config.file.general.runfile,
        listener_path,
    ));

    if let (Some(s), true) = (config.file.initial_session, ctx.is_first_run()) {
        let initial_service = if pam_service_exists(&s.service) {
            &s.service
        } else {
            service
        };

        if let Err(e) = ctx
            .start_user_session(&s.user, initial_service, vec![s.command])
            .await
        {
            eprintln!("unable to start greeter: {e}");
            reset_vt(&term_mode).map_err(|e| format!("unable to reset VT: {e}"))?;

            std::process::exit(1);
        }
    } else if let Err(e) = ctx.greet().await {
        eprintln!("unable to start greeter: {e}");
        reset_vt(&term_mode).map_err(|e| format!("unable to reset VT: {e}"))?;

        std::process::exit(1);
    }

    ctx.create_runfile();

    let mut alarm = signal(SignalKind::alarm()).expect("unable to listen for SIGALRM");
    let mut child = signal(SignalKind::child()).expect("unable to listen for SIGCHLD");
    let mut term = signal(SignalKind::terminate()).expect("unable to listen for SIGTERM");
    let mut int = signal(SignalKind::interrupt()).expect("unable to listen for SIGINT");

    let loop_res: Result<(), Error> = loop {
        tokio::select! {
            _ = child.recv() => {
                if let Err(e) = ctx.check_children().await {
                    break Err(format!("check_children: {e}").into());
                }
            }
            _ = alarm.recv() => {
                if let Err(e) = ctx.alarm().await {
                    break Err(format!("alarm: {e}").into());
                }
            }
            _ = term.recv() => break ctx.terminate().await.map_err(|e| format!("terminate: {e}").into()),
            _ = int.recv() => break ctx.terminate().await.map_err(|e| format!("terminate: {e}").into()),
            stream = listener.0.accept() => match stream {
                Ok((stream, _)) => {
                    let client_ctx = ctx.clone();
                    task::spawn_local(async move {
                        if let Err(e) = client_handler(&client_ctx, stream).await {
                            if let Err(cancel_err) = client_ctx.cancel().await {
                                eprintln!(
                                    "unable to cancel session after client error: {cancel_err}"
                                );
                            }
                            eprintln!("client loop failed: {e}");
                        }
                    });
                },
                Err(err) => break Err(format!("accept: {err}").into()),
            }
        }
    };

    if loop_res.is_err() {
        let _ = ctx.terminate().await;
    }

    if matches!(term_mode, TerminalMode::Terminal { graphics: true, .. }) {
        if let Err(e) = reset_vt(&term_mode) {
            eprintln!("unable to reset VT: {e}");
        }
    }

    loop_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn listener_create_at_sets_0600_and_restores_umask() {
        let dir = std::env::temp_dir().join(format!("greetd-sock-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("greetd.sock");
        let sock_str = sock_path.to_str().unwrap();

        let prev = umask(Mode::from_bits_truncate(0o022));
        let uid = nix::unistd::getuid();
        let gid = nix::unistd::getgid();
        {
            let listener = Listener::create_at(sock_str, uid, gid).expect("create_at");
            let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let current_umask = umask(Mode::from_bits_truncate(0o022));
            assert_eq!(current_umask, Mode::from_bits_truncate(0o022));
            drop(listener);
        }
        assert!(!sock_path.exists());
        umask(prev);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
