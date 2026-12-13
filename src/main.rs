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
//!   trace-linux-server update     [--check]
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

use std::cmp::Ordering;
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Duration;

const HELP: &str = "\
trace-linux-server — headless Linux activity monitor

USAGE:
  trace-linux-server [OPTIONS]
  trace-linux-server install [--user|--system] [--addr IP:PORT]
  trace-linux-server service <start|stop|restart|status|logs> [--system]
  trace-linux-server uninstall [--user|--system]
  trace-linux-server update [--check]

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
  update [--check]     Check GitHub Releases for a newer version;
                       without --check, download the release tarball,
                       replace this binary, and restart the service
                       if the trace unit is active.

OPTIONS:
  --addr <IP:PORT>   web bind address (default 127.0.0.1:8787)
  --har <FILE>       preload a HAR file into /api/requests
  --feed <FILE>      tail a JSONL requests feed
  --tui-only         terminal UI only (no web server)
  --web-only         web server only (no TUI)
  --tui              force TUI even without a TTY (default: auto)
  --snapshot         collect ~2.5s, print JSON state, exit
  --export           collect ~2.5s, write JSONL log, exit
  -V, --version      print version and exit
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
            "-V" | "--version" => {
                println!("trace-linux-server {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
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

// ---------- subcommand: update ----------
//
// Self-update via GitHub Releases (4rsh14/trace-linux-server). There
// is no HTTP client dependency (and std has no TLS), so — like the
// nft/ss collectors — we shell out to `curl` and parse the JSON with
// serde_json. Checksums are NOT verified yet; downloads ride on HTTPS
// to GitHub only.

const GITHUB_REPO: &str = "4rsh14/trace-linux-server";
const LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/4rsh14/trace-linux-server/releases/latest";

/// Strip a leading `v` from a tag/version string ("v1.2.3" -> "1.2.3").
fn strip_v(s: &str) -> &str {
    s.strip_prefix('v').unwrap_or(s)
}

/// Parse a dotted numeric version into its components
/// ("1.2.3" -> Some([1, 2, 3])); None on any non-numeric component.
fn parse_version(s: &str) -> Option<Vec<u64>> {
    let s = strip_v(s.trim());
    if s.is_empty() {
        return None;
    }
    s.split('.').map(|p| p.parse::<u64>().ok()).collect()
}

/// Compare two version strings component-wise; missing trailing
/// components count as 0 ("1.2" == "1.2.0" < "1.2.1"). Unparseable
/// input falls back to plain string comparison so the result is
/// still deterministic.
fn compare_versions(a: &str, b: &str) -> Ordering {
    match (parse_version(a), parse_version(b)) {
        (Some(x), Some(y)) => {
            for i in 0..x.len().max(y.len()) {
                let ord = x.get(i).copied().unwrap_or(0).cmp(&y.get(i).copied().unwrap_or(0));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            Ordering::Equal
        }
        _ => strip_v(a.trim()).cmp(strip_v(b.trim())),
    }
}

/// Extract `tag_name` from a GitHub Releases API JSON body.
fn latest_tag_from_release_json(json: &str) -> Result<String, String> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("invalid JSON from GitHub API: {e}"))?;
    v.get("tag_name")
        .and_then(|t| t.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GitHub API response has no tag_name".to_string())
}

/// Run curl in capture mode; Err(msg) on missing binary, spawn
/// failure, or non-zero exit (with the curl status in the message).
fn curl_capture(args: &[&str]) -> Result<Vec<u8>, String> {
    match Command::new("curl").args(args).output() {
        Ok(out) if out.status.success() => Ok(out.stdout),
        Ok(out) => Err(format!(
            "curl failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err("curl not found on PATH (install curl to use `trace update`)".to_string())
        }
        Err(e) => Err(format!("failed to run curl: {e}")),
    }
}

/// Query the GitHub Releases API for the latest tag
/// ("v1.2.3", verbatim as published).
fn fetch_latest_tag() -> Result<String, String> {
    let body = curl_capture(&[
        "-fsSL",
        "-H",
        "Accept: application/vnd.github+json",
        LATEST_RELEASE_URL,
    ])?;
    let json = String::from_utf8(body).map_err(|e| format!("GitHub API response not UTF-8: {e}"))?;
    latest_tag_from_release_json(&json)
}

/// Is the trace systemd unit active? Err(_) = could not tell
/// (no systemd / systemctl missing) — callers treat that as "unknown".
fn unit_is_active(scope: Scope) -> Result<bool, String> {
    let mut full: Vec<&str> = scope.systemctl_args();
    full.extend_from_slice(&["is-active", "--quiet", scope.unit_name()]);
    match Command::new("systemctl").args(&full).status() {
        Ok(st) => Ok(st.success()),
        Err(e) => Err(format!("systemctl: {e}")),
    }
}

fn cmd_update(rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut check_only = false;
    for a in rest {
        match a.as_str() {
            "--check" => check_only = true,
            other => {
                eprintln!("trace-linux-server update: unknown flag {other:?}");
                eprintln!("usage: trace-linux-server update [--check]");
                std::process::exit(2);
            }
        }
    }

    let current = env!("CARGO_PKG_VERSION");
    let latest = match fetch_latest_tag() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("trace-linux-server update: check failed: {e}");
            eprintln!("trace-linux-server update: no changes made");
            std::process::exit(1);
        }
    };
    let latest_ver = strip_v(&latest);

    if compare_versions(latest_ver, current) != Ordering::Greater {
        if latest_ver == current {
            println!("up to date ({current})");
        } else {
            println!(
                "up to date ({current}; latest release {latest} is not newer — \
                 local build may be ahead)"
            );
        }
        return Ok(());
    }

    println!("update available: {current} -> {latest_ver}");
    if check_only {
        println!("run `trace update` to apply it");
        return Ok(());
    }

    // ---- apply ----
    eprintln!(
        "trace-linux-server update: warning: release checksums are not verified yet — \
         the download is fetched over HTTPS from GitHub only."
    );
    let asset = format!("trace-linux-server-{latest_ver}-linux-x86_64.tar.gz");
    let url = format!(
        "https://github.com/{GITHUB_REPO}/releases/download/v{latest_ver}/{asset}"
    );

    let tmp = std::path::PathBuf::from(format!(
        "/tmp/trace-update-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let tarball = tmp.join(&asset);
    println!("downloading {url}");
    if let Err(e) = curl_capture(&["-fL", "-o", tarball.to_str().unwrap_or(""), &url]) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(format!("download failed: {e} (no changes made)").into());
    }
    println!("extracting {asset}");
    let (ok, _) = run_cmd("tar", &["-xzf", tarball.to_str().unwrap_or(""), "-C", tmp.to_str().unwrap_or("")]);
    if !ok {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err("tar extraction failed (no changes made)".into());
    }
    // Release tarballs (see .github/workflows/release.yml) put the
    // binary at the archive root; also accept a top-level
    // trace-linux-server-<ver>-linux-x86_64/ directory.
    let candidates = [
        tmp.join("trace-linux-server"),
        tmp.join(format!("trace-linux-server-{latest_ver}-linux-x86_64/trace-linux-server")),
    ];
    let new_bin = match candidates.iter().find(|p| p.exists()) {
        Some(p) => p.clone(),
        None => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(
                format!("downloaded tarball has no trace-linux-server binary (no changes made)")
                    .into(),
            );
        }
    };

    // current_exe() resolves symlinks on Linux, so this is the real
    // binary file behind the `trace` launcher — replace that file.
    let exe = std::env::current_exe()?;
    let staged = exe.with_extension("update-new");
    match std::fs::copy(&new_bin, &staged) {
        Ok(_) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
            }
            // Same-directory rename: atomic swap of the binary file.
            // (Replacing a running binary is fine on Linux — the old
            // inode keeps running until the service restarts.)
            match std::fs::rename(&staged, &exe) {
                Ok(()) => println!("updated binary: {}", exe.display()),
                Err(e) => {
                    let _ = std::fs::remove_file(&staged);
                    let _ = std::fs::remove_dir_all(&tmp);
                    return Err(format!(
                        "could not replace {}: {e} — re-run with sudo, or install the new \
                         binary manually from {url}",
                        exe.display()
                    )
                    .into());
                }
            }
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(format!(
                "could not write next to {}: {e} — re-run with sudo, or install the new \
                 binary manually from {url}",
                exe.display()
            )
            .into());
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);

    // Restart the trace service if its unit is active (best-effort:
    // a missing systemd here is a warning, never fatal). The data dir
    // (~/.local/share/TraceDesk) is never touched.
    let scope = service_scope(false);
    match unit_is_active(scope) {
        Ok(true) => {
            println!("restarting trace service ({})", scope.unit_name());
            systemctl_best_effort(scope, &["restart", scope.unit_name()]);
        }
        Ok(false) => println!("trace service is not active — not restarting it"),
        Err(_) => println!("could not tell whether the trace service is active — not restarting it"),
    }

    println!("updated: {current} -> {latest_ver}");
    Ok(())
}

#[cfg(test)]
mod update_tests {
    use super::*;

    #[test]
    fn strip_v_handles_tags() {
        assert_eq!(strip_v("v1.2.3"), "1.2.3");
        assert_eq!(strip_v("1.2.3"), "1.2.3");
        assert_eq!(strip_v("v"), "");
    }

    #[test]
    fn compare_versions_numeric() {
        assert_eq!(compare_versions("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("v1.2.0", "1.10.0"), Ordering::Less);
        assert_eq!(compare_versions("1.10.0", "v1.2.9"), Ordering::Greater);
        assert_eq!(compare_versions("2.0", "1.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.2", "1.2.1"), Ordering::Less);
        assert_eq!(compare_versions("1.0.1", "1.0.0"), Ordering::Greater);
    }

    #[test]
    fn parse_version_rejects_junk() {
        assert_eq!(parse_version("1.2.3"), Some(vec![1, 2, 3]));
        assert_eq!(parse_version("v2.0"), Some(vec![2, 0]));
        assert_eq!(parse_version("1.x.3"), None);
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("beta"), None);
    }

    #[test]
    fn latest_tag_parsed_from_release_json() {
        let body = r#"{"tag_name":"v1.4.2","name":"trace-linux-server v1.4.2","draft":false}"#;
        assert_eq!(latest_tag_from_release_json(body).unwrap(), "v1.4.2");
        assert!(latest_tag_from_release_json(r#"{"name":"no tag"}"#).is_err());
        assert!(latest_tag_from_release_json("not json").is_err());
        assert!(latest_tag_from_release_json(r#"{"tag_name":""}"#).is_err());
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
        "update" => match cmd_update(rest) {
            Ok(()) => Some(0),
            Err(e) => {
                eprintln!("trace-linux-server update: {e}");
                Some(1)
            }
        },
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
        RUNNING.store(false, AtomicOrdering::Relaxed);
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
                if !RUNNING.load(AtomicOrdering::Relaxed) {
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
                RUNNING.store(false, AtomicOrdering::Relaxed);
            }
        });
    }

    if want_tui {
        eprintln!("trace-linux-server: TUI attached (q to quit; web at http://{}/)", args.addr);
        let _ = trace_linux_server::tui::run(shared);
    } else {
        eprintln!("trace-linux-server: web-only mode — Ctrl-C to stop");
        while RUNNING.load(AtomicOrdering::Relaxed) {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    eprintln!("trace-linux-server: stopped");
    Ok(())
}
