//! trace-linux-server — headless Linux activity monitor.
//!
//! No GUI: serves a web dashboard and/or a terminal UI over the
//! same collectors as the `trace-linux` GUI build.
//!
//! Usage:
//!   trace-linux-server [--addr 127.0.0.1:8787] [--har file.har]
//!                      [--feed requests.jsonl] [--tui] [--tui-only]
//!                      [--snapshot] [--export]
//!   trace-linux-server install    [--user|--system] [--addr IP:PORT]
//!   trace-linux-server service    <start|stop|restart|status|logs> [--system]
//!   trace-linux-server uninstall  [--user|--system]
//!
//! Modes:
//!   (default)   web server + TUI together (TUI needs a TTY; without
//!               one, web-only). Ctrl-C / `q` in the TUI stops.
//!   --web-only  web server only (for systemd / nohup / SSH).
//!   --tui-only  TUI only, no web server.
//!   --tui       force TUI even without a TTY check (default: auto).
//!   --snapshot  collect ~2.5 s, print one JSON StateView, exit.
//!   --export    collect ~2.5 s, write JSONL log to the data dir, exit.
//!
//! Subcommands (parsed before flags): `install` puts a `trace`
//! launcher (symlink to this executable) plus a systemd unit on the
//! system, so afterwards just `trace` runs the monitor. Invoked as
//! `trace` via that symlink there is no special argv[0] handling —
//! the first argument drives everything, exactly as above.
//!
//! Privilege: unprivileged "basic mode" works anywhere. Run as root
//! (or with CAP_NET_RAW) for DNS sniffing, nftables diffing, and
//! other users' sockets/files — e.g. `sudo trace-linux-server`.

use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const HELP: &str = "\
trace-linux-server — headless Linux activity monitor

USAGE:
  trace-linux-server [OPTIONS]
  trace-linux-server install [--user|--system] [--addr IP:PORT]
  trace-linux-server service <start|stop|restart|status|logs> [--system]
  trace-linux-server uninstall [--user|--system]

SUBCOMMANDS:
  install              Install a `trace` launcher (symlink to this binary)
                       and a systemd unit, then print how to run it.
                       --user (default) ~/.local/bin/trace +
                       ~/.config/systemd/user/trace.service;
                       --system /usr/local/bin/trace +
                       /etc/systemd/system/trace.service (needs sudo).
                       --addr bakes a bind address into the unit.
  service <action>     start|stop|restart|status run systemctl on the
                       trace unit; logs tails journalctl -f.
                       User unit by default; --system for the system unit.
  uninstall            Remove the `trace` launcher + unit installed by
                       `install` (--user default, --system for system).

OPTIONS:
  --addr <IP:PORT>   web bind address (default 127.0.0.1:8787)
  --har <FILE>       preload a HAR file into /api/requests
  --feed <FILE>      tail a JSONL requests feed
  --tui-only         terminal UI only (no web server)
  --web-only         web server only (no TUI)
  --tui              force TUI even without a TTY (default: auto)
  --snapshot         collect ~2.5s, print JSON state, exit
  --export           collect ~2.5s, write JSONL log, exit
  -h, --help         this help

Run as root for DNS sniffing / nft diffing / other users' sockets.";

struct Args {
    addr: String,
    har: Option<String>,
    feed: Option<String>,
    tui_only: bool,
    web_only: bool,
    force_tui: bool,
    snapshot: bool,
    export: bool,
}

fn parse_args() -> Args {
    let mut args = Args {
        addr: "127.0.0.1:8787".to_string(),
        har: None,
        feed: None,
        tui_only: false,
        web_only: false,
        force_tui: false,
        snapshot: false,
        export: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--addr" => {
                if let Some(v) = it.next() {
                    args.addr = v;
                }
            }
            "--har" => args.har = it.next(),
            "--feed" => args.feed = it.next(),
            "--tui-only" => args.tui_only = true,
            "--web-only" => args.web_only = true,
            "--tui" => args.force_tui = true,
            "--snapshot" => args.snapshot = true,
            "--export" => args.export = true,
            "-h" | "--help" => {
                println!("{HELP}");
                std::process::exit(0);
            }
            other => eprintln!("trace-linux-server: unknown arg {other:?} (ignored)"),
        }
    }
    args
}

// ---------- subcommands: install / service / uninstall ----------

const USER_UNIT: &str = include_str!("../packaging/trace.service");
const SYSTEM_UNIT: &str = include_str!("../packaging/trace-system.service");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    User,
    System,
}

impl Scope {
    fn unit_name(&self) -> &'static str {
        match self {
            Scope::User => "trace.service",
            Scope::System => "trace.service",
        }
    }
    /// systemctl scope flags (empty for the system unit).
    fn systemctl_args(&self) -> Vec<&'static str> {
        match self {
            Scope::User => vec!["--user"],
            Scope::System => vec![],
        }
    }
    fn journalctl_args(&self) -> Vec<&'static str> {
        match self {
            Scope::User => vec!["--user"],
            Scope::System => vec![],
        }
    }
}

/// Where the launcher symlink and unit file go for a scope.
/// Home-relative paths resolve through $HOME so a temp HOME works
/// (used by the smoke test).
fn install_paths(scope: Scope) -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    match scope {
        Scope::User => {
            let home = std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or("$HOME is not set — use --system or set HOME")?;
            Ok((
                home.join(".local/bin/trace"),
                home.join(".config/systemd/user/trace.service"),
            ))
        }
        Scope::System => Ok((
            std::path::PathBuf::from("/usr/local/bin/trace"),
            std::path::PathBuf::from("/etc/systemd/system/trace.service"),
        )),
    }
}

/// Scope for `service`: --system wins; otherwise the system unit when
/// it exists on disk, else the user unit.
fn service_scope(system_flag: bool) -> Scope {
    if system_flag {
        return Scope::System;
    }
    if std::path::Path::new("/etc/systemd/system/trace.service").exists() {
        return Scope::System;
    }
    Scope::User
}

/// Run a command, inheriting stdio. Returns (ran_ok, status).
fn run_cmd(program: &str, args: &[&str]) -> (bool, Option<ExitStatus>) {
    match Command::new(program).args(args).status() {
        Ok(st) => (st.success(), Some(st)),
        Err(_) => (false, None),
    }
}

/// Best-effort systemctl invocation: a missing/failing systemctl (no
/// systemd session — containers, sandbox smoke test) is a warning,
/// never a fatal error.
fn systemctl_best_effort(scope: Scope, args: &[&str]) {
    let mut full: Vec<&str> = scope.systemctl_args();
    full.extend_from_slice(args);
    eprintln!("trace-linux-server: systemctl {}", full.join(" "));
    let (ok, _) = run_cmd("systemctl", &full);
    if !ok {
        eprintln!(
            "trace-linux-server: warning: `systemctl {}` failed (no systemd here?) — \
             run it manually once systemd is available",
            args.join(" ")
        );
    }
}

fn parse_scope_and_addr(rest: &[String]) -> (Scope, Option<String>) {
    let mut scope = Scope::User;
    let mut addr = None;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--user" => scope = Scope::User,
            "--system" => scope = Scope::System,
            "--addr" => addr = it.next().cloned(),
            other if other.starts_with("--addr=") => {
                addr = Some(other["--addr=".len()..].to_string());
            }
            _ => {}
        }
    }
    (scope, addr)
}

fn cmd_install(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (scope, addr) = parse_scope_and_addr(rest);
    let (link, unit_path) = install_paths(scope)?;

    let exe = std::env::current_exe()?;
    let exe_disp = exe.display();

    if let Some(parent) = link.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Symlink (not a copy): always tracks the running executable, so
    // rebuilding/replacing the binary updates `trace` for free.
    #[cfg(unix)]
    {
        if link.exists() || link.is_symlink() {
            let _ = std::fs::remove_file(&link);
        }
        std::os::unix::fs::symlink(&exe, &link)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::copy(&exe, &link)?;
    }
    println!("installed launcher: {} -> {}", link.display(), exe_disp);

    let template = match scope {
        Scope::User => USER_UNIT,
        Scope::System => SYSTEM_UNIT,
    };
    let mut unit = template.replace("__TRACE_BIN__", &link.display().to_string());
    if let Some(a) = &addr {
        unit = unit.replace("--web-only", &format!("--web-only --addr {a}"));
    }
    if let Some(parent) = unit_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&unit_path, unit)?;
    println!("installed unit:     {}", unit_path.display());

    // Register + start the service when systemd is actually there;
    // degrade to a printed command list otherwise. Never fatal.
    systemctl_best_effort(scope, &["daemon-reload"]);
    systemctl_best_effort(scope, &["enable", "--now", scope.unit_name()]);

    println!("\nNow just run:  trace");
    match scope {
        Scope::User => {
            println!("Service:     systemctl --user status trace");
            println!("Logs:        trace service logs");
            println!("Uninstall:   trace uninstall");
        }
        Scope::System => {
            println!("Service:     sudo systemctl status trace");
            println!("Logs:        trace service logs --system");
            println!("Uninstall:   sudo trace uninstall --system");
        }
    }
    Ok(())
}

fn cmd_uninstall(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (scope, _) = parse_scope_and_addr(rest);
    let (link, unit_path) = install_paths(scope)?;
    match scope {
        Scope::User => {
            systemctl_best_effort(scope, &["disable", "--now", scope.unit_name()]);
        }
        Scope::System => {
            eprintln!("trace-linux-server: --system uninstall removes the launcher + unit; \
                       disabling the service needs root — run under sudo if it is active.");
            systemctl_best_effort(scope, &["disable", "--now", scope.unit_name()]);
        }
    }

    match std::fs::remove_file(&link) {
        Ok(()) => println!("removed {}", link.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("no launcher at {} (already gone)", link.display())
        }
        Err(e) => return Err(Box::new(e)),
    }
    match std::fs::remove_file(&unit_path) {
        Ok(()) => println!("removed {}", unit_path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("no unit at {} (already gone)", unit_path.display())
        }
        Err(e) => return Err(Box::new(e)),
    }
    systemctl_best_effort(scope, &["daemon-reload"]);
    println!("trace-linux-server: uninstalled ({})", match scope {
        Scope::User => "--user",
        Scope::System => "--system",
    });
    Ok(())
}

fn cmd_service(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut it = rest.iter();
    let action = match it.next() {
        Some(a) => a.as_str(),
        None => {
            eprintln!(
                "trace-linux-server service: expected <start|stop|restart|status|logs> [--system]"
            );
            std::process::exit(2);
        }
    };
    let system_flag = rest.iter().any(|a| a == "--system");
    let scope = service_scope(system_flag);
    let unit = scope.unit_name();

    match action {
        "start" | "stop" | "restart" | "status" => {
            let mut full: Vec<&str> = scope.systemctl_args();
            full.push(action);
            full.push(unit);
            let (ok, status) = run_cmd("systemctl", &full);
            match status {
                Some(st) => std::process::exit(st.code().unwrap_or(if ok { 0 } else { 1 })),
                None => {
                    eprintln!("trace-linux-server: systemctl not found on PATH");
                    std::process::exit(1);
                }
            }
        }
        "logs" => {
            let mut full: Vec<&str> = scope.journalctl_args();
            full.push("-u");
            full.push(unit);
            full.push("-f");
            match Command::new("journalctl").args(&full).status() {
                Ok(st) => std::process::exit(st.code().unwrap_or(1)),
                Err(_) => {
                    eprintln!("trace-linux-server: journalctl not found on PATH");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!(
                "trace-linux-server service: unknown action {other:?} \
                 (expected start|stop|restart|status|logs)"
            );
            std::process::exit(2);
        }
    }
}

/// Parse a subcommand before flags. Returns Some(exit_code) when the
/// first argument was a subcommand (or an unknown subcommand-looking
/// word — error + help hint, exit 2); None means "run the monitor"
/// with the existing flag parsing.
fn run_subcommand_if_any() -> Option<i32> {
    let argv: Vec<String> = std::env::args().collect();
    let first = argv.get(1)?;
    if first.starts_with('-') {
        return None; // flags (incl. -h/--help) — existing behavior
    }
    let rest = &argv[2..];
    match first.as_str() {
        "install" => match cmd_install(rest) {
            Ok(()) => Some(0),
            Err(e) => {
                eprintln!("trace-linux-server install: {e}");
                Some(1)
            }
        },
        "uninstall" => match cmd_uninstall(rest) {
            Ok(()) => Some(0),
            Err(e) => {
                eprintln!("trace-linux-server uninstall: {e}");
                Some(1)
            }
        },
        // cmd_service exits the process itself on every path.
        "service" => {
            let _ = cmd_service(rest);
            Some(0)
        }
        other => {
            eprintln!("trace-linux-server: unknown subcommand {other:?}");
            eprintln!("Run `trace-linux-server --help` for usage, or just `trace` to start.");
            Some(2)
        }
    }
}

static RUNNING: AtomicBool = AtomicBool::new(true);

fn ctrlc_handler() {
    // Minimal SIGINT handling without a signal crate: flag + the
    // poll loops observe it within a tick.
    extern "C" fn handler(_sig: i32) {
        RUNNING.store(false, Ordering::Relaxed);
        // Re-raise default behavior is left to process exit paths;
        // loops check the flag every 250 ms.
    }
    unsafe {
        libc::signal(libc::SIGINT, handler as *const () as usize);
        libc::signal(libc::SIGTERM, handler as *const () as usize);
    }
}

fn is_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1 }
}

fn load_into_state(shared: &trace_linux_server::state::SharedState, args: &Args) {
    if let Some(har) = &args.har {
        match trace_linux_server::requests::data::load(std::path::Path::new(har)) {
            Ok(items) => {
                let n = items.len();
                if let Ok(mut s) = shared.write() {
                    s.push_exchanges(items);
                }
                eprintln!("trace-linux-server: loaded {n} exchanges from {har}");
            }
            Err(e) => eprintln!("trace-linux-server: --har failed: {e}"),
        }
    }
    if let Some(feed_path) = &args.feed {
        let shared = shared.clone();
        let path = feed_path.clone();
        std::thread::spawn(move || {
            let mut feed = match trace_linux_server::requests::data::Feed::open(
                std::path::Path::new(&path),
            ) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("trace-linux-server: --feed open failed: {e}");
                    return;
                }
            };
            loop {
                match feed.poll() {
                    Ok(batch) if !batch.is_empty() => {
                        if let Ok(mut s) = shared.write() {
                            s.push_exchanges(batch);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("trace-linux-server: --feed poll error: {e}"),
                }
                if !RUNNING.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        });
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(code) = run_subcommand_if_any() {
        std::process::exit(code);
    }
    let args = parse_args();
    ctrlc_handler();

    let shared = trace_linux_server::start_collectors();
    load_into_state(&shared, &args);

    if args.snapshot || args.export {
        std::thread::sleep(Duration::from_millis(2500));
        if args.snapshot {
            let view = shared.read().map(|s| s.view());
            match view {
                Ok(v) => println!(
                    "{}",
                    serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into())
                ),
                Err(_) => eprintln!("trace-linux-server: state poisoned"),
            }
        }
        if args.export {
            let dir = trace_linux_server::data_dir();
            let written = shared.read().map(|s| {
                let refs: Vec<&trace_linux_server::Entry> =
                    s.rows.iter().chain(s.fire.iter()).collect();
                trace_linux_server::save_jsonl(&refs, &dir)
            });
            match written {
                Ok(Ok(p)) => println!("wrote {}", p.display()),
                Ok(Err(e)) => eprintln!("export failed: {e}"),
                Err(_) => eprintln!("trace-linux-server: state poisoned"),
            }
        }
        return Ok(());
    }

    let want_tui = !args.web_only && (args.tui_only || args.force_tui || is_tty());
    let want_web = !args.tui_only;

    if want_web {
        let addr = args.addr.clone();
        let shared_web = shared.clone();
        std::thread::spawn(move || {
            if let Err(e) = trace_linux_server::web::serve(&addr, shared_web) {
                eprintln!("web server error: {e}");
                RUNNING.store(false, Ordering::Relaxed);
            }
        });
    }

    if want_tui {
        eprintln!("trace-linux-server: TUI attached (q to quit; web at http://{}/)", args.addr);
        let _ = trace_linux_server::tui::run(shared);
    } else {
        eprintln!("trace-linux-server: web-only mode — Ctrl-C to stop");
        while RUNNING.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    eprintln!("trace-linux-server: stopped");
    Ok(())
}
