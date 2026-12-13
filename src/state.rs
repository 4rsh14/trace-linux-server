//! Central server state: the single-writer store fed by the
//! collector threads.
//!
//! One consumer thread owns the mutable [`ServerState`] and applies
//! messages from the collector bus; readers (web handlers, TUI)
//! clone a [`StateView`] snapshot under a read lock. This mirrors
//! the GUI's `Desk` ingest path (fill missing `app` from the name
//! table, split firewall events out, cap the ring buffers) without
//! any rendering coupling.

use crate::procclass::{ProcInfo, Scope};
use crate::sysmetrics::Snapshot;
use crate::{Entry, Msg, Processes};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// Max retained activity events (GUI used 20_000).
pub const MAX_ROWS: usize = 20_000;
/// Max retained firewall events (GUI used 2_000).
pub const MAX_FIRE: usize = 2_000;
/// Max retained GPU history samples (GUI kept 60 at 2 s).
pub const MAX_GPU_HISTORY: usize = 60;
/// Max retained HTTP exchanges.
pub const MAX_EXCHANGES: usize = 5_000;

pub type SharedState = Arc<RwLock<ServerState>>;

#[derive(Default)]
pub struct ServerState {
    /// Activity ring buffer, oldest → newest.
    pub rows: VecDeque<Entry>,
    /// Firewall events, split out like the GUI.
    pub fire: VecDeque<Entry>,
    /// pid → (comm, ppid) from the last /proc snapshot.
    pub names: Processes,
    /// Latest procclass scan (pid → ProcInfo).
    pub procs: HashMap<u32, ProcInfo>,
    /// Previous procclass scan, for %CPU deltas.
    pub procs_prev: HashMap<u32, ProcInfo>,
    /// Latest sysmetrics snapshot.
    pub sys: Option<Snapshot>,
    /// Previous sysmetrics snapshot, for cpu/disk rates.
    pub sys_prev: Option<Snapshot>,
    /// Timestamp of the last System sample (for elapsed deltas).
    pub sys_sampled_at: Option<Instant>,
    /// Previous procclass sample time (for %CPU deltas).
    pub procs_sampled_at: Option<Instant>,
    /// Latest GPU sample.
    pub gpu: Option<crate::gpu::GpuInfo>,
    /// GPU history, oldest → newest.
    pub gpu_history: VecDeque<crate::gpu::GpuInfo>,
    /// Live status badges by slot (0 firewall, 1 proc/tcp, ...).
    pub status: HashMap<usize, String>,
    /// Warnings surfaced by collectors.
    pub warnings: VecDeque<String>,
    /// Total events ingested.
    pub total_events: u64,
    /// Events dropped by the fast channel (`tracing::DROPPED`).
    pub dropped: u64,
    /// HTTP exchanges from HAR files / JSONL feeds.
    pub exchanges: VecDeque<crate::requests::Exchange>,
    /// Currently followed pid (mirrors `tracing::SELECTED`).
    pub selected_pid: u32,
}

impl ServerState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest one event: fill a missing `app` from the name table,
    /// split firewall events into their own ring, apply caps.
    /// Mirrors `Desk::ingest` in the GUI.
    pub fn ingest(&mut self, mut e: Entry) {
        if e.app.is_empty() {
            if let Some((name, _)) = self.names.get(&e.pid) {
                e.app = name.clone();
            }
        }
        self.total_events += 1;
        if e.kind == "Firewall" {
            self.fire.push_back(e);
            while self.fire.len() > MAX_FIRE {
                self.fire.pop_front();
            }
        } else {
            self.rows.push_back(e);
            while self.rows.len() > MAX_ROWS {
                self.rows.pop_front();
            }
        }
    }

    pub fn apply(&mut self, msg: Msg) {
        match msg {
            Msg::Warning(w) => {
                self.warnings.push_back(w);
                while self.warnings.len() > 100 {
                    self.warnings.pop_front();
                }
            }
            Msg::Event(e) => self.ingest(e),
            Msg::Status(slot, text) => {
                self.status.insert(slot, text);
            }
            Msg::Snapshot(names) => {
                self.names = names;
            }
            Msg::Gpu(info) => {
                self.gpu = info.clone();
                if let Some(g) = info {
                    self.gpu_history.push_back(g);
                    while self.gpu_history.len() > MAX_GPU_HISTORY {
                        self.gpu_history.pop_front();
                    }
                }
            }
            Msg::System(snap, procs) => {
                let now = Instant::now();
                self.sys_prev = self.sys.take();
                self.procs_prev = std::mem::replace(&mut self.procs, procs);
                self.sys_sampled_at = self.procs_sampled_at;
                self.procs_sampled_at = Some(now);
                self.sys = Some(snap);
            }
        }
    }

    /// Append parsed HTTP exchanges (from `--har` / `--feed`).
    pub fn push_exchanges(&mut self, batch: Vec<crate::requests::Exchange>) {
        for ex in batch {
            self.exchanges.push_back(ex);
        }
        while self.exchanges.len() > MAX_EXCHANGES {
            self.exchanges.pop_front();
        }
    }

    /// Follow a pid for transfer/file tracing (sets the global the
    /// tracing threads read). `0` clears the follow.
    pub fn select_pid(&mut self, pid: u32) {
        self.selected_pid = pid;
        crate::tracing::SELECTED.store(pid, std::sync::atomic::Ordering::Relaxed);
    }

    /// Serializable snapshot for the web API and `--snapshot`.
    pub fn view(&self) -> StateView {
        let mut processes: Vec<ProcessView> = Vec::with_capacity(self.procs.len());
        let elapsed = self
            .procs_sampled_at
            .zip(self.sys_sampled_at)
            .map(|(cur, prev)| cur.duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);
        for (pid, info) in &self.procs {
            let cpu = self
                .procs_prev
                .get(pid)
                .map(|prev| info.cpu_percent_since(prev, elapsed))
                .unwrap_or(0.0);
            processes.push(ProcessView {
                pid: *pid,
                comm: info.comm.clone(),
                ppid: info.ppid,
                uid: info.uid,
                scope: scope_label(info.scope),
                cpu_percent: cpu,
                rss_bytes: info.rss_bytes,
                nice: info.nice,
                state: info.state,
            });
        }
        processes.sort_by(|a, b| {
            b.cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.rss_bytes.cmp(&a.rss_bytes))
        });

        let (cpu_percent, per_core) = cpu_rates(&self.sys, &self.sys_prev);

        let (mem_used, mem_total, mem_frac, swap_used, swap_total, swap_frac) =
            match self.sys.as_ref().and_then(|s| s.mem.as_ref()) {
                Some(m) => (
                    m.used_bytes(),
                    m.total_bytes,
                    m.used_frac(),
                    m.swap_used_bytes(),
                    m.swap_total_bytes,
                    m.swap_used_frac(),
                ),
                None => (0, 0, 0.0, 0, 0, 0.0),
            };

        let disks: Vec<DiskView> = self
            .sys
            .as_ref()
            .map(|s| {
                s.disks
                    .iter()
                    .map(|d| DiskView {
                        path: d.path.to_string_lossy().into_owned(),
                        total_bytes: d.total_bytes,
                        used_bytes: d.used_bytes(),
                        avail_bytes: d.avail_bytes,
                        used_frac: d.used_frac,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let (disk_read_bps, disk_write_bps) = disk_rates(&self.sys, &self.sys_prev, elapsed);

        let loadavg = self.sys.as_ref().map(|s| s.loadavg).unwrap_or((0.0, 0.0, 0.0));
        let uptime_secs = self.sys.as_ref().map(|s| s.uptime_secs).unwrap_or(0.0);

        let gpu = self.gpu.as_ref().map(|g| GpuView {
            name: g.name.clone(),
            util_gpu: pct1(g.util_gpu),
            util_mem: pct1(g.util_mem),
            vram_used_mib: g.vram_used_mib,
            vram_total_mib: g.vram_total_mib,
            temp_c: g.temp_c,
            power_w: g.power_w,
            processes: g
                .processes
                .iter()
                .map(|(pid, name, mib)| GpuProcessView {
                    pid: *pid,
                    name: name.clone(),
                    vram_mib: *mib,
                })
                .collect(),
        });

        let events: Vec<EventView> = self
            .rows
            .iter()
            .rev()
            .take(500)
            .map(EventView::from_entry)
            .collect();
        let firewall: Vec<EventView> = self
            .fire
            .iter()
            .rev()
            .take(500)
            .map(EventView::from_entry)
            .collect();

        let mut status: Vec<String> = Vec::new();
        for slot in 0..4 {
            if let Some(s) = self.status.get(&slot) {
                status.push(s.clone());
            }
        }

        StateView {
            generated_at_ms: chrono::Local::now().timestamp_millis(),
            elevated: crate::platform::elevated(),
            selected_pid: self.selected_pid,
            total_events: self.total_events,
            dropped: self.dropped,
            rows_retained: self.rows.len(),
            fire_retained: self.fire.len(),
            status,
            warnings: self.warnings.iter().cloned().collect(),
            cpu_percent: cpu_percent.map(pct1),
            per_core_percent: per_core.iter().map(|v| v.map(pct1)).collect(),
            core_count: per_core.len(),
            mem_used_bytes: mem_used,
            mem_total_bytes: mem_total,
            mem_used_frac: pct1(mem_frac * 100.0),
            swap_used_bytes: swap_used,
            swap_total_bytes: swap_total,
            swap_used_frac: pct1(swap_frac * 100.0),
            loadavg_1m: round6(loadavg.0),
            loadavg_5m: round6(loadavg.1),
            loadavg_15m: round6(loadavg.2),
            uptime_secs: uptime_secs,
            disk_read_bps: round6f(disk_read_bps),
            disk_write_bps: round6f(disk_write_bps),
            disks,
            processes,
            gpu,
            gpu_history: self
                .gpu_history
                .iter()
                .map(|g| GpuSampleView {
                    util_gpu: pct1(g.util_gpu),
                    util_mem: pct1(g.util_mem),
                    vram_used_mib: g.vram_used_mib,
                    temp_c: g.temp_c,
                })
                .collect(),
            events,
            firewall,
            requests: self
                .exchanges
                .iter()
                .map(|ex| RequestView {
                    method: ex.method.clone(),
                    url: ex.url.clone(),
                    status: ex.status.clone(),
                    time: ex.time.clone(),
                    duration: ex.duration.clone(),
                })
                .collect(),
        }
    }
}

fn scope_label(scope: Scope) -> &'static str {
    match scope {
        Scope::User => "User",
        Scope::System => "System",
        Scope::Kernel => "Kernel",
    }
}

fn pct1(v: f32) -> f32 {
    (v * 10.0).round() / 10.0
}

fn round6(v: f32) -> f32 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

fn round6f(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

fn cpu_rates(
    cur: &Option<Snapshot>,
    prev: &Option<Snapshot>,
) -> (Option<f32>, Vec<Option<f32>>) {
    match (
        cur.as_ref().and_then(|s| s.cpu.as_ref()),
        prev.as_ref().and_then(|s| s.cpu.as_ref()),
    ) {
        (Some(c), Some(p)) => (
            c.usage_since(p),
            c.per_core_usage_since(p)
                .into_iter()
                .map(|v| v.map(|f| f * 100.0))
                .collect(),
        ),
        _ => (None, Vec::new()),
    }
}

fn disk_rates(cur: &Option<Snapshot>, prev: &Option<Snapshot>, elapsed: f64) -> (f64, f64) {
    if elapsed <= 0.0 {
        return (0.0, 0.0);
    }
    match (
        cur.as_ref().and_then(|s| s.disk_io),
        prev.as_ref().and_then(|s| s.disk_io),
    ) {
        (Some((r2, w2)), Some((r1, w1))) => (
            r2.saturating_sub(r1) as f64 / elapsed,
            w2.saturating_sub(w1) as f64 / elapsed,
        ),
        _ => (0.0, 0.0),
    }
}

/// Fully serializable monitor snapshot (web API + `--snapshot`).
#[derive(Clone, Debug, Serialize)]
pub struct StateView {
    pub generated_at_ms: i64,
    pub elevated: bool,
    pub selected_pid: u32,
    pub total_events: u64,
    pub dropped: u64,
    pub rows_retained: usize,
    pub fire_retained: usize,
    pub status: Vec<String>,
    pub warnings: Vec<String>,
    /// Aggregate CPU busy % (0–100), `null` until two samples exist.
    pub cpu_percent: Option<f32>,
    pub per_core_percent: Vec<Option<f32>>,
    pub core_count: usize,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    /// Used fraction as a percent (0–100).
    pub mem_used_frac: f32,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_frac: f32,
    pub loadavg_1m: f32,
    pub loadavg_5m: f32,
    pub loadavg_15m: f32,
    pub uptime_secs: f64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub disks: Vec<DiskView>,
    pub processes: Vec<ProcessView>,
    pub gpu: Option<GpuView>,
    pub gpu_history: Vec<GpuSampleView>,
    /// Latest activity events, newest first (capped at 500).
    pub events: Vec<EventView>,
    /// Latest firewall events, newest first (capped at 500).
    pub firewall: Vec<EventView>,
    pub requests: Vec<RequestView>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiskView {
    pub path: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub used_frac: f32,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessView {
    pub pid: u32,
    pub comm: String,
    pub ppid: u32,
    pub uid: Option<u32>,
    pub scope: &'static str,
    pub cpu_percent: f64,
    pub rss_bytes: u64,
    pub nice: i32,
    pub state: char,
}

#[derive(Clone, Debug, Serialize)]
pub struct GpuView {
    pub name: String,
    pub util_gpu: f32,
    pub util_mem: f32,
    pub vram_used_mib: f32,
    pub vram_total_mib: f32,
    pub temp_c: f32,
    pub power_w: f32,
    pub processes: Vec<GpuProcessView>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GpuProcessView {
    pub pid: u32,
    pub name: String,
    pub vram_mib: f32,
}

/// One wire-compatible event row (same fields as the JSONL export).
#[derive(Clone, Debug, Serialize)]
pub struct EventView {
    pub time: i64,
    pub stamp: String,
    pub kind: String,
    pub app: String,
    pub pid: u32,
    pub op: String,
    pub target: String,
    pub result: String,
    pub detail: String,
    pub alert: bool,
}

impl EventView {
    pub fn from_entry(e: &Entry) -> Self {
        Self {
            time: e.time,
            stamp: e.stamp(false),
            kind: e.kind.clone(),
            app: e.app.clone(),
            pid: e.pid,
            op: e.op.clone(),
            target: e.target.clone(),
            result: e.result.clone(),
            detail: e.detail.clone(),
            alert: e.alert,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct GpuSampleView {
    pub util_gpu: f32,
    pub util_mem: f32,
    pub vram_used_mib: f32,
    pub temp_c: f32,
}

#[derive(Clone, Debug, Serialize)]
pub struct RequestView {
    pub method: String,
    pub url: String,
    pub status: String,
    pub time: String,
    pub duration: String,
}

/// The consumer loop: owns the state, applies `Msg`s, drains the
/// tracing transfer counters once per second, and refreshes the
/// dropped counter. Runs until both channels close.
pub fn run_consumer(rx: Receiver<Msg>, fast_rx: Receiver<Entry>, shared: SharedState) {
    use std::sync::atomic::Ordering::Relaxed;

    let mut last_drain = Instant::now();
    loop {
        // Drain the fast (tracing) channel without blocking long.
        let mut got_any = false;
        while let Ok(e) = fast_rx.try_recv() {
            got_any = true;
            if let Ok(mut s) = shared.write() {
                s.ingest(e);
            }
        }
        // Then block briefly on the main bus.
        match rx.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(msg) => {
                got_any = true;
                if let Ok(mut s) = shared.write() {
                    s.apply(msg);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                if !got_any {
                    break;
                }
            }
        }
        if last_drain.elapsed() >= std::time::Duration::from_secs(1) {
            let drained = crate::tracing::drain();
            if let Ok(mut s) = shared.write() {
                s.dropped = crate::tracing::DROPPED.load(Relaxed);
                for e in drained {
                    s.ingest(e);
                }
            }
            last_drain = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Entry;

    fn sample_entry(kind: &str, pid: u32) -> Entry {
        Entry::new(kind, "", pid, "TCP opened", "127.0.0.1:443".into(), "Observed")
    }

    #[test]
    fn ingest_fills_app_and_splits_firewall() {
        let mut s = ServerState::new();
        s.names.insert(4242, ("curl".into(), 1));
        s.ingest(sample_entry("Network", 4242));
        assert_eq!(s.rows.back().unwrap().app, "curl");
        s.ingest(sample_entry("Firewall", 0));
        assert_eq!(s.fire.len(), 1);
        assert_eq!(s.rows.len(), 1);
    }

    #[test]
    fn rings_are_capped() {
        let mut s = ServerState::new();
        for _ in 0..(MAX_ROWS + 5) {
            s.ingest(sample_entry("Process", 1));
        }
        assert_eq!(s.rows.len(), MAX_ROWS);
    }

    #[test]
    fn view_is_serializable() {
        let mut s = ServerState::new();
        s.ingest(sample_entry("DNS", 7));
        let v = s.view();
        let json = serde_json::to_string(&v).unwrap();
        assert!(json.contains("\"events\""));
        assert!(json.contains("\"processes\""));
    }
}
