# greetlerp

A [greetd](https://git.sr.ht/~kennylevinsen/greetd) fork built for the [Lerp](https://github.com/thelerp/lerp) desktop. Not affiliated with greetd or Kenny Levinsen.

It tracks upstream greetd releases and carries Lerp's seamless Wayland handover patches:

- Two-VT `KD_GRAPHICS` seamless handover (`[terminal] seamless = true`) keeping the greeter VT alive until the user session's compositor takes over scanout, avoiding console flash and CRTC teardown
- Deferred `VT_ACTIVATE` until after `pam_open_session()` completes so PAM and keyring unlock never stall the active greeter framebuffer
- Automatic `GREETD_SEAMLESS_HANDOVER=1` environment signaling to graphical greeters (and clean fallback to `KD_MODE_TEXT` for non-graphical sessions)
- Graceful greeter retirement with `retiring_greeter` tracking and fallback VT reactivation on session start failure
- `O_CLOEXEC` on opened VT file descriptors

## Configuration

Enable seamless graphics handover in `/etc/greetd/config.toml`:

```toml
[terminal]
vt = next
seamless = true

[default_session]
command = "/usr/local/bin/lerp-greeter-session"
user = "greeter"
```

| Key / Variable | Effect |
| --- | --- |
| `[terminal] seamless = true` | Use 2-VT `KD_GRAPHICS` handover for Wayland/X11 sessions (default `false`) |
| `GREETD_SEAMLESS_HANDOVER=1` | Exported to the greeter when `seamless = true` so the greeter can dissolve cleanly into the wallpaper |

## Build & Install

`greetlerp` builds drop-in compatible `greetd` and `agreety` binaries:

```sh
cargo test
cargo build --release --bin greetd
sudo install -m 755 target/release/greetd /usr/local/bin/greetd
```

For a full manual setup from scratch:

```sh
cargo build --release
sudo install -m 755 target/release/{greetd,agreety} /usr/local/bin/
sudo install -m 644 greetd.service /etc/systemd/system/greetd.service
sudo install -d -m 755 /etc/greetd
sudo install -m 644 config.toml /etc/greetd/config.toml
sudo useradd -M -G video greeter
sudo systemctl enable --now greetd
```

## Related repos

- [`lerp`](https://github.com/thelerp/lerp): Hyprland Lua config, themes, CLI helpers, installer, docs
- [`core`](https://github.com/thelerp/core): `LerpCore` QML services and C++ `SettingsCore` modules
- [`mac`](https://github.com/thelerp/mac): Quickshell desktop shell, Settings app, `LerpLock`, `LerpGreeter`
- [`greeter`](https://github.com/thelerp/greeter): Wayland greeter backend for `greetlerp` / `greetd`
- [`hyprlerp`](https://github.com/thelerp/hyprlerp): Hyprland fork with Liquid Glass and seamless handover patches
- [`quicklerp`](https://github.com/thelerp/quicklerp): Quickshell fork with Shared RHI and memory trimming patches
- [`hyprdecor`](https://github.com/thelerp/hyprdecor): C++ window decoration plugin

## License

Based on [greetd](https://git.sr.ht/~kennylevinsen/greetd) by Kenny Levinsen. `GPL-3.0-only`, see [`LICENSE`](LICENSE).
