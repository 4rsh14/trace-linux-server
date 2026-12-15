# Trace for Linux — server edition

[![License: MIT](https://img.shields.io/badge/license-MIT-5be59b)](LICENSE) [![Platform: Linux](https://img.shields.io/badge/platform-Linux-42ddf4)](#privileges) [![Language: Rust](https://img.shields.io/badge/language-Rust-ffc353)](https://www.rust-lang.org/) [![Project page](https://img.shields.io/badge/project_page-4rsh14.github.io-d795ff)](https://4rsh14.github.io/trace-linux-server/)

Headless edition of [trace-linux](https://github.com/4rsh14/trace-linux): the same Linux
activity collectors, with **no GUI**. Built for servers: run it over
SSH, under systemd, or in a container, and watch via a web dashboard
or a terminal UI.

Project page: https://4rsh14.github.io/trace-linux-server/ · Repo: https://github.com/4rsh14/trace-linux-server · GUI edition: https://4rsh14.github.io/trace-linux/

![Trace for Linux Server Edition web dashboard: CPU with per-core bars, memory, load/uptime, NVIDIA GPU and disk I/O cards above a process table listing PID, process, scope, %CPU, RSS, nice, state, PPID and UID](docs/assets/server-dashboard.webp)

Ported from Windows [sajjadmrx/Trace](https://github.com/sajjadmrx/Trace).
The JSONL event format is byte-compatible with the Windows and GUI
builds — logs captured here replay there and vice versa.

## What it monitors

- **Processes** — start/exit/child-started, from `/proc` diffing (750 ms)
- **Network** — established TCP connections (`/proc/net/tcp{,6}` + fd-owner scan)
- **DNS** — AF_PACKET sniff of UDP/53 with query↔response correlation
- **Files** — inotify watches on the followed process's open files
- **Transfers** — per-pid byte counters from `ss -tinp`
- **Firewall** — `nft` ruleset diffing (`nft -j list ruleset`)
- **System** — CPU (aggregate + per-core), RAM/swap, loadavg, uptime,
  disk I/O rate, per-filesystem usage
- **GPU** — NVIDIA (`nvidia-smi`), AMD/Intel (sysfs), ROCm
- **HTTP requests** — HAR files and JSONL feeds, secrets masked

Docs: [4rsh14.github.io/trace-linux-server](https://4rsh14.github.io/trace-linux-server/)

## Quick start

```sh
cargo build --release
./scripts/run.sh                    # web + TUI (TUI only on a TTY)
./scripts/run.sh --web-only         # headless: web dashboard only
./scripts/run.sh --root             # sudo: DNS sniff, nft diff, all sockets
```

Open <http://127.0.0.1:8787/> for the web dashboard. The TUI attaches
automatically when run in a terminal (`q` quits); with `--tui-only` it
runs without the web server.

One-shot modes (no server left running):

```sh
trace-linux-server --snapshot       # JSON state after ~2.5 s → stdout
trace-linux-server --export         # JSONL log → ~/.local/share/TraceDesk/
```

## Install as a command

```sh
cargo build --release
./packaging/install.sh              # or: cargo run --release -- install
trace                               # just run it (web + TUI, or web-only headless)
trace service status                # start|stop|restart|status|logs
trace uninstall
```

`install` drops a `trace` symlink (`~/.local/bin/trace` → the built
binary) and a systemd user unit (`--system` for `/usr/local` +
the system unit), then enables the web-only service if systemd is
there (failures just print a warning). `./packaging/install.sh` /
`uninstall.sh` are thin wrappers that build if needed and exec
`trace-linux-server install|uninstall`. The packaged units live in
[`packaging/`](packaging/) (`trace.service`, `trace-system.service`).

### Updating

```sh
trace update --check   # is there a newer release?
trace update           # download it, replace the binary, restart the service if active
```

Updates come from GitHub Releases (needs `curl`); checksums aren't
verified yet. Source builds: `git pull` + rebuild. AUR installs
update via `pacman`.

## Web API

| Endpoint | Description |
|---|---|
| `GET /` | Dashboard page (inline CSS/JS, no CDN assets) |
| `GET /api/state` | Full monitor snapshot JSON (poll ~1 s) |
| `GET /api/export` | JSONL of retained events (GUI-compatible) |
| `POST /api/select` | `{"pid": 1234}` follow a process; `0` clears |
| `GET /api/requests` | Parsed HAR/JSONL exchanges with rendered bodies |
| `GET /healthz` | `ok` |

No TLS or auth — bind to localhost or a trusted interface only
(`--addr 127.0.0.1:8787` is the default).

## TUI keys

| Key | Action |
|---|---|
| `1` / `2` / `3` | Processes / Events / System tabs |
| `j` `k` / arrows | Move selection |
| `Enter` | Follow highlighted pid (transfer + file tracing) |
| `f` | Filter to followed pid only |
| `q` / `Esc` | Quit |

## Flags

```
--addr <IP:PORT>   web bind address (default 127.0.0.1:8787)
--har <FILE>       preload a HAR file into /api/requests
--feed <FILE>      tail a JSONL requests feed
--tui-only         terminal UI only (no web server)
--web-only         web server only (no TUI)
--tui              force TUI even without a TTY (default: auto on a TTY)
--snapshot         collect ~2.5s, print JSON state, exit
--export           collect ~2.5s, write JSONL log, exit
-h, --help         this help
```

## Privileges

Unprivileged "basic mode" works anywhere (own processes/sockets/files).
Run as root — `./scripts/run.sh --root` — for DNS sniffing, nftables
diffing, and other users' sockets and files. On containers, grant
`CAP_NET_RAW` + `CAP_NET_ADMIN` instead.

Optional runtime tools (degrades gracefully without): `nft` (firewall
diffing), `ss` (per-pid transfer counters).

## systemd example

Packaged units live in [`packaging/trace.service`](packaging/trace.service)
(user, `WantedBy=default.target`) and
[`packaging/trace-system.service`](packaging/trace-system.service)
(system, `WantedBy=multi-user.target`, with the
`AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN` lines present but
commented out). `trace install` writes the right one for you; to do
it by hand, replace `__TRACE_BIN__` with the installed binary path:

```ini
[Unit]
Description=Trace Linux server monitor
After=network.target

[Service]
ExecStart=/opt/trace-linux-server/target/release/trace-linux-server --web-only --addr 127.0.0.1:8787
Restart=on-failure
# Add AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN for full tracing
# without running as root.

[Install]
WantedBy=multi-user.target
```

## Packaging (AUR)

An Arch package recipe lives in [`aur/PKGBUILD`](aur/PKGBUILD)
(pkgver 1.0.0, matching the `v1.0.0` tag). AUR submission is pending
the Arch incident — build from source meanwhile (see Quick start).

## Related projects & sites

- **This project's site:** [4rsh14.github.io/trace-linux-server](https://4rsh14.github.io/trace-linux-server/)
- **Linux GUI sibling** — the desktop build this headless edition shares collectors and JSONL format with:
  [repo](https://github.com/4rsh14/trace-linux) ·
  [site](https://4rsh14.github.io/trace-linux/)
- **macOS sibling** — same UI and JSONL format on macOS:
  [repo](https://github.com/4rsh14/trace-mac) ·
  [site](https://4rsh14.github.io/trace-mac/)
- **Main page:** [4rsh14.github.io](https://4rsh14.github.io/)

## License

MIT — see [LICENSE](LICENSE) and [UPSTREAM.md](UPSTREAM.md). Based on
[sajjadmrx/Trace](https://github.com/sajjadmrx/Trace) by sajjadmrx;
upstream code remains © its authors.

## Credits

Upstream: [sajjadmrx/Trace](https://github.com/sajjadmrx/Trace) (Windows, ETW).
Linux GUI: [trace-linux](https://github.com/4rsh14/trace-linux).
This server edition shares its collectors and JSONL format with both.
