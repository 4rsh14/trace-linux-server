//! trace-linux-server — headless Linux activity monitor.
//!
//! No GUI: serves a web dashboard and/or a terminal UI over the
//! same collectors as the `trace-linux` GUI build.
//!
//! Usage:
//!   trace-linux-server [--addr 127.0.0.1:8787] [--har file.har]
//!                      [--feed requests.jsonl] [--tui] [--tui-only]
//!                      [--snapshot] [--export]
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
//! Privilege: unprivileged "basic mode" works anywhere. Run as root
//! (or with CAP_NET_RAW) for DNS sniffing, nftables diffing, and
//! other users' sockets/files — e.g. `sudo trace-linux-server`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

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
                println!(
                    "trace-linux-server — headless Linux activity monitor\n\n\
                     USAGE:\n  trace-linux-server [OPTIONS]\n\n\
                     OPTIONS:\n  \
                     --addr <IP:PORT>   web bind address (default 127.0.0.1:8787)\n  \
                     --har <FILE>       preload a HAR file into /api/requests\n  \
                     --feed <FILE>      tail a JSONL requests feed\n  \
                     --tui-only         terminal UI only (no web server)\n  \
                     --web-only         web server only (no TUI)\n  \
                     --snapshot         collect ~2.5s, print JSON state, exit\n  \
                     --export           collect ~2.5s, write JSONL log, exit\n  \
                     -h, --help         this help\n\n\
                     Run as root for DNS sniffing / nft diffing / other users' sockets."
                );
                std::process::exit(0);
            }
            other => eprintln!("trace-linux-server: unknown arg {other:?} (ignored)"),
        }
    }
    args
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
