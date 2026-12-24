# greetlerp

A [greetd](https://git.sr.ht/~kennylevinsen/greetd) fork built for the [Lerp](https://github.com/thelerp/lerp) desktop. Not affiliated with greetd or Kenny Levinsen.

It tracks upstream greetd releases and carries Lerp's seamless Wayland handover patches:

- Two-VT `KD_GRAPHICS` seamless handover (`[terminal] seamless = true`) for Wayland sessions that explicitly opt in via `GREETD_SEAMLESS_HANDOVER=1`, keeping the greeter VT alive until the user session's compositor takes over scanout
- Deferred `VT_ACTIVATE` until after `pam_open_session()` completes so PAM and keyring unlock never stall the active greeter framebuffer
- Readiness handoff pipe (`GREETD_SEAMLESS_READY_FD`) and clean fallback to `KD_MODE_TEXT` for non-Wayland or non-opt-in sessions
- Graceful greeter retirement with `retiring_greeter` tracking, wedged `VT_AUTO` + `KD_GRAPHICS` recovery, and fallback VT reactivation on session start failure
- `O_CLOEXEC` and `MSG_CMSG_CLOEXEC` FD hygiene

## Configuration

Enable seamless graphics handover in `/etc/greetd/config.toml`:

```toml
[terminal]
vt = "next"
seamless = true

[default_session]
command = "/usr/libexec/lerp/greeter-session"
user = "greeter"
```

| Key / Variable | Effect |
| --- | --- |
| `[terminal] seamless = true` | Enable two-VT `KD_GRAPHICS` handover for Wayland sessions that opt in via `GREETD_SEAMLESS_HANDOVER=1` (default `false`; X11 and TTY sessions use normal `KD_MODE_TEXT` switching) |
| `GREETD_SEAMLESS_HANDOVER=1` | Set by the Wayland session/greeter request to opt into seamless 2-VT graphics handover when `seamless = true` |
| `GREETD_SEAMLESS_READY_FD` | File descriptor passed by `greetd` to the incoming session worker (user on login, greeter on logout) to signal Frame-1 readiness before retiring the outgoing VT |
| `GREETD_SEAMLESS_LOGOUT_FD` | Bidirectional `SOCK_SEQPACKET` file descriptor passed by `greetd` to seamless user sessions; writing `'L'` starts the greeter on a distinct `KD_GRAPHICS` VT and waits for a `'G'` ACK after Frame-1 readiness before exiting |

## Build & Test

`greetlerp` builds drop-in compatible `greetd` and `agreety` binaries:

```sh
cargo test --locked
cargo build --release --locked --bin greetd
sudo install -m 755 target/release/greetd /usr/bin/greetd
```

For a full manual setup from scratch:

```sh
cargo build --release --locked
sudo install -m 755 target/release/{greetd,agreety} /usr/bin/
sudo install -m 644 greetd.service /etc/systemd/system/greetd.service
sudo install -d -m 755 /etc/greetd
sudo install -m 644 config.toml /etc/greetd/config.toml
sudo useradd -M -G video greeter
sudo systemctl enable --now greetd
```

## Related Repositories

- [`thelerp/lerp`](https://github.com/thelerp/lerp): Desktop engine (`Lerp.*` QML SDK, `SettingsCore`, `SysHelper`, greeter backend, `lerp-portal`, `lerp-up`, packaging, docs)
- [`thelerp/mac`](https://github.com/thelerp/mac): macOS-inspired Look implementing `look.toml`
- [`thelerp/hyprlerp`](https://github.com/thelerp/hyprlerp): Hyprland fork with in-tree titlebars, Liquid Glass, and seamless handover patches
- [`thelerp/quicklerp`](https://github.com/thelerp/quicklerp): Quickshell fork with Shared RHI and memory trimming patches

## License

Based on [greetd](https://git.sr.ht/~kennylevinsen/greetd) by Kenny Levinsen. `GPL-3.0-only`, see [`LICENSE`](LICENSE).
