//! Headless server edition of Trace for Linux.
//!
//! Same collectors as the `trace-linux` GUI build (process/socket
//! sampler, nftables diffing, AF_PACKET DNS sniffing, inotify file
//! watch, `ss` transfer counters, sysmetrics/procclass/gpu sensors,
//! HAR/JSONL requests parsing), with the egui presentation replaced by:
//!
//! * `state` — a single-owner in-memory store fed by the collector
//!   threads, producing a serializable `StateView` snapshot.
//! * `web` — a dependency-free HTTP server + dashboard page.
//! * `tui` — a ratatui terminal dashboard.
//!
//! The event model and JSONL export format are byte-compatible with
//! the Windows `sajjadmrx/Trace` and the `trace-linux` GUI: logs
//! captured here replay there and vice versa.

use chrono::Local;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::mpsc::{Receiver, Sender},
    thread,
    time::Duration,
};

pub mod firewall;
pub mod gpu;
pub mod platform;
pub mod procclass;
pub mod requests;
pub mod state;
pub mod sysmetrics;
pub mod tracing;
pub mod tui;
pub mod web;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub time: i64,
    pub kind: String,
    pub app: String,
    pub pid: u32,
    pub op: String,
    pub target: String,
    pub result: String,
    pub detail: String,
    #[serde(skip)]
    pub alert: bool,
}

impl Entry {
    pub fn new(kind: &str, app: &str, pid: u32, op: &str, target: String, result: &str) -> Self {
        Self {
            time: Local::now().timestamp_millis(),
            kind: kind.into(),
            app: app.into(),
            pid,
            op: op.into(),
            target,
            result: result.into(),
            detail: String::new(),
            alert: false,
        }
    }

    pub fn stamp(&self, full: bool) -> String {
        chrono::DateTime::from_timestamp_millis(self.time)
            .unwrap_or_default()
            .with_timezone(&Local)
            .format(if full {
                "%Y-%m-%d %H:%M:%S%.3f %:z"
            } else {
                "%H:%M:%S%.3f"
            })
            .to_string()
    }
}

pub type Processes = HashMap<u32, (String, u32)>;

#[derive(Clone, Debug)]
pub enum Msg {
    Warning(String),
    /// Collector event with `app` already filled (platform watcher
    /// snapshots resolve names before emission, so no fill-in needed).
    Event(Entry),
    /// (slot, text): 0 = firewall, 1 = process/TCP, 2 = selected pid,
    /// 3 = tracing/files. Slot texts are shown as live status badges.
    Status(usize, String),
    Snapshot(Processes),
    Gpu(Option<gpu::GpuInfo>),
    System(sysmetrics::Snapshot, HashMap<u32, procclass::ProcInfo>),
}

/// Spawn every collector thread and return the shared server state.
///
/// Thread topology mirrors the GUI's `Desk::new`:
/// * `platform::watch` (750 ms) → `Msg` channel
/// * `firewall::listen` (2 s diff) → `Msg` channel
/// * 1 s sysmetrics + procclass sampler → `Msg::System`
/// * 2 s GPU poll → `Msg::Gpu`
/// * `tracing::start` (DNS sniff, inotify, `ss` sampling) → sync
///   channel (8000); transfer counters are drained once per second.
///
/// A single consumer thread (`state::run_consumer`) owns the
/// `ServerState` and applies messages; everyone else reads through
/// `Arc<RwLock<ServerState>>` snapshots.
pub fn start_collectors() -> std::sync::Arc<std::sync::RwLock<state::ServerState>> {
    use std::sync::atomic::Ordering::Relaxed;

    let (tx, rx) = std::sync::mpsc::channel::<Msg>();
    let (fast_tx, fast_rx) = std::sync::mpsc::sync_channel::<Entry>(8000);

    {
        let tx = tx.clone();
        thread::spawn(move || platform::watch(tx));
    }
    {
        let tx = tx.clone();
        thread::spawn(move || firewall::listen(tx));
    }
    {
        let tx = tx.clone();
        thread::spawn(move || loop {
            let snap = sysmetrics::sample();
            let procs = procclass::scan_current();
            if tx.send(Msg::System(snap, procs)).is_err() {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        });
    }
    {
        let tx = tx.clone();
        thread::spawn(move || loop {
            let info = gpu::query();
            if tx.send(Msg::Gpu(info)).is_err() {
                break;
            }
            thread::sleep(Duration::from_secs(2));
        });
    }
    let _ = tracing::start(fast_tx);

    let server_state = std::sync::Arc::new(std::sync::RwLock::new(state::ServerState::new()));
    {
        let shared = std::sync::Arc::clone(&server_state);
        // Keep the original senders alive for the process lifetime so
        // collector threads never see a closed channel while the
        // consumer is running.
        let _keep_tx = tx.clone();
        thread::spawn(move || {
            let _ = _keep_tx;
            state::run_consumer(rx, fast_rx, shared);
        });
    }

    let _ = tracing::SELECTED.load(Relaxed); // silence unused warnings pre-link
    server_state
}

/// Directory under `TRACEDESK_HOME`, `$XDG_DATA_HOME/TraceDesk`, or
/// `~/.local/share/TraceDesk` where JSONL exports are written.
/// Identical to the GUI build so logs inter-operate.
pub fn data_dir() -> std::path::PathBuf {
    if let Ok(home) = std::env::var("TRACEDESK_HOME") {
        if !home.is_empty() {
            return std::path::PathBuf::from(home);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return std::path::PathBuf::from(xdg).join("TraceDesk");
        }
    }
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    home.join(".local/share/TraceDesk")
}

/// Write entries as JSONL (one `Entry` per line), creating the
/// export directory if needed. Returns the path written.
pub fn save_jsonl(entries: &[&Entry], dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir)?;
    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let path = dir.join(format!("Trace-{stamp}.jsonl"));
    let mut out = String::with_capacity(entries.len() * 160);
    for e in entries {
        out.push_str(
            &serde_json::to_string(e).unwrap_or_else(|_| "{}".to_string()),
        );
        out.push('\n');
    }
    std::fs::write(&path, out)?;
    Ok(path)
}

/// Load a JSONL log (lines are `Entry` JSON), tolerating a missing
/// final newline. Malformed lines are skipped. Sorted by time.
pub fn load_log(path: &std::path::Path) -> std::io::Result<Vec<Entry>> {
    let text = std::fs::read_to_string(path)?;
    let mut rows: Vec<Entry> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(e) = serde_json::from_str::<Entry>(line) {
            rows.push(e);
        }
    }
    rows.sort_by_key(|e| e.time);
    Ok(rows)
}

/// Human-readable byte count (`12.4 MiB`), matching the GUI's `fmt_bytes`.
pub fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Human-readable rate (`12.4 MiB/s`).
pub fn fmt_rate(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return "0 B/s".to_string();
    }
    format!("{}/s", fmt_bytes(bytes_per_sec as u64))
}

/// Convenience re-export used by the collector modules (`use crate::*`).
pub fn unused(_rx: &Receiver<Msg>, _rows: &VecDeque<Entry>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_jsonl_roundtrip() {
        let mut e = Entry::new(
            "Network",
            "curl",
            4242,
            "TCP opened",
            "93.184.216.34:80".into(),
            "Observed",
        );
        e.detail = "Local endpoint: 127.0.0.1:51234".into();
        let line = serde_json::to_string(&e).unwrap();
        let back: Entry = serde_json::from_str(&line).unwrap();
        assert_eq!(back.kind, "Network");
        assert_eq!(back.pid, 4242);
        assert_eq!(back.detail, e.detail);
        assert!(!back.alert);
    }

    #[test]
    fn fmt_bytes_scales() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(2048), "2.0 KiB");
        assert!(fmt_bytes(3 * 1024 * 1024).contains("MiB"));
        assert_eq!(fmt_rate(0.0), "0 B/s");
    }
}
