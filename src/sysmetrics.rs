//! Portable Linux system metrics: CPU, memory/swap, disks, load average
//! and uptime, read unprivileged straight from `/proc` (plus one
//! `statvfs(2)` call per queried path). No distro assumptions and no
//! root: every live entry point degrades to `None`/empty/`0.0` when its
//! source is unavailable, so a UI panel can simply hide itself — the
//! same graceful degradation as `gpu.rs`.
//!
//! The module is layered:
//!
//! * pure `parse_*(&str)` functions over `/proc` file contents —
//!   unit-testable with fixture strings, no host dependency;
//! * thin `sample_*()` readers that fetch the file and call the parser;
//! * rates are never stored: diff two samples (`usage_since`,
//!   `disk_rate`) with your own poll interval. The first sample after
//!   startup therefore has no rate to show yet.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Cumulative jiffies from one `/proc/stat` `cpu`/`cpuN` line
/// (columns: user nice system idle iowait irq softirq steal guest
/// guest_nice). Units are `USER_HZ` ticks (usually 100/s); only
/// differences between samples are meaningful.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
    /// Included in `user` by the kernel; kept for completeness.
    pub guest: u64,
    /// Included in `nice` by the kernel; kept for completeness.
    pub guest_nice: u64,
}

impl CpuTimes {
    /// Total ticks across the fields the kernel does not double-count:
    /// `guest`/`guest_nice` are already part of `user`/`nice`.
    pub fn total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    /// Idle ticks, `iowait` included (the core was idle, waiting on I/O).
    pub fn idle_all(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    /// Busy fraction in `[0.0, 1.0]` since `prev`, or `None` when no
    /// time elapsed or the counters went backwards (reset/hotplug).
    pub fn usage_since(&self, prev: &CpuTimes) -> Option<f32> {
        let total = self.total().checked_sub(prev.total())?;
        let idle = self.idle_all().checked_sub(prev.idle_all())?;
        if total == 0 {
            return None;
        }
        Some(total.saturating_sub(idle) as f32 / total as f32)
    }
}

/// One `/proc/stat` snapshot: the `cpu` aggregate plus per-core lines,
/// `cores[i]` being `cpu{i}` (sorted numerically, so `cpu2` precedes
/// `cpu10` even if the file — like ours — lists them out of order).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpuSample {
    pub total: CpuTimes,
    pub cores: Vec<CpuTimes>,
}

impl CpuSample {
    /// Number of per-core lines in this sample.
    pub fn core_count(&self) -> usize {
        self.cores.len()
    }

    /// Busy fraction since `prev`, from the aggregate line.
    pub fn usage_since(&self, prev: &CpuSample) -> Option<f32> {
        self.total.usage_since(&prev.total)
    }

    /// Per-core busy fractions since `prev`, aligned by core index and
    /// padded with `None` where `prev` had no counterpart (CPU hotplug).
    pub fn per_core_usage_since(&self, prev: &CpuSample) -> Vec<Option<f32>> {
        self.cores
            .iter()
            .enumerate()
            .map(|(i, core)| prev.cores.get(i).and_then(|p| core.usage_since(p)))
            .collect()
    }
}

/// `Some(None)` for the `cpu` aggregate label, `Some(Some(n))` for
/// `cpuN`, `None` for anything else.
fn cpu_label(label: &str) -> Option<Option<usize>> {
    if label == "cpu" {
        return Some(None);
    }
    let n = label.strip_prefix("cpu")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok().map(Some)
}

/// Parse one `/proc/stat` cpu line (`cpu ...` or `cpuN ...`). Missing
/// trailing fields (older kernels) read as zero; tokens beyond the
/// tenth counter are ignored. `None` for a non-cpu label or no counters.
pub fn parse_cpu_line(line: &str) -> Option<CpuTimes> {
    let mut it = line.split_whitespace();
    cpu_label(it.next()?)?;
    let fields: Vec<&str> = it.collect();
    if fields.is_empty() {
        return None;
    }
    let n = |i: usize| fields.get(i).and_then(|s| s.parse().ok()).unwrap_or(0);
    Some(CpuTimes {
        user: n(0),
        nice: n(1),
        system: n(2),
        idle: n(3),
        iowait: n(4),
        irq: n(5),
        softirq: n(6),
        steal: n(7),
        guest: n(8),
        guest_nice: n(9),
    })
}

/// Parse a whole `/proc/stat`. `None` when no `cpu` aggregate line is
/// present (every real kernel has one).
pub fn parse_stat(text: &str) -> Option<CpuSample> {
    let mut total = None;
    let mut cores: Vec<(usize, CpuTimes)> = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(kind) = it.next().and_then(cpu_label) else {
            continue;
        };
        let Some(times) = parse_cpu_line(line) else {
            continue;
        };
        match kind {
            None => total = Some(times),
            Some(i) => cores.push((i, times)),
        }
    }
    let total = total?;
    cores.sort_by_key(|(i, _)| *i);
    Some(CpuSample {
        total,
        cores: cores.into_iter().map(|(_, t)| t).collect(),
    })
}

/// Memory and swap, from `/proc/meminfo` (all values converted to bytes;
/// the file reports KiB).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemInfo {
    /// `MemTotal`.
    pub total_bytes: u64,
    /// `MemAvailable` — the kernel's estimate of memory available for
    /// new workloads without swapping. On pre-3.14 kernels without the
    /// field, approximated as `MemFree + Buffers + Cached +
    /// SReclaimable − Shmem`.
    pub available_bytes: u64,
    /// `MemFree` (not including caches).
    pub free_bytes: u64,
    /// `Cached` — page cache size.
    pub cached_bytes: u64,
    /// `SwapTotal`; `0` means no swap.
    pub swap_total_bytes: u64,
    /// `SwapFree`.
    pub swap_free_bytes: u64,
}

impl MemInfo {
    /// Bytes actually in use: `total − available` (cache counted free,
    /// unlike `total − free`).
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }

    /// Used fraction in `[0.0, 1.0]`; `0.0` when `total` is `0`.
    pub fn used_frac(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.used_bytes() as f32 / self.total_bytes as f32
        }
    }

    pub fn swap_used_bytes(&self) -> u64 {
        self.swap_total_bytes.saturating_sub(self.swap_free_bytes)
    }

    /// Swap used fraction in `[0.0, 1.0]`; `0.0` when there is no swap.
    pub fn swap_used_frac(&self) -> f32 {
        if self.swap_total_bytes == 0 {
            0.0
        } else {
            self.swap_used_bytes() as f32 / self.swap_total_bytes as f32
        }
    }

    pub fn swap_present(&self) -> bool {
        self.swap_total_bytes > 0
    }
}

/// Parse `/proc/meminfo`. `None` when `MemTotal` is missing or zero.
pub fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let mut total = None;
    let mut available = None;
    let mut free = None;
    let mut buffers = None;
    let mut cached = None;
    let mut sreclaimable = None;
    let mut shmem = None;
    let mut swap_total = None;
    let mut swap_free = None;
    for line in text.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let Some(kb) = val
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total = Some(kb),
            "MemAvailable" => available = Some(kb),
            "MemFree" => free = Some(kb),
            "Buffers" => buffers = Some(kb),
            "Cached" => cached = Some(kb),
            "SReclaimable" => sreclaimable = Some(kb),
            "Shmem" => shmem = Some(kb),
            "SwapTotal" => swap_total = Some(kb),
            "SwapFree" => swap_free = Some(kb),
            _ => {}
        }
    }
    // /proc/meminfo values are KiB despite the "kB" label.
    let to_bytes = |kb: u64| kb.saturating_mul(1024);
    let total_kb = total.filter(|&v| v > 0)?;
    let available_kb = available.unwrap_or_else(|| {
        free.unwrap_or(0)
            .saturating_add(buffers.unwrap_or(0))
            .saturating_add(cached.unwrap_or(0))
            .saturating_add(sreclaimable.unwrap_or(0))
            .saturating_sub(shmem.unwrap_or(0))
    });
    Some(MemInfo {
        total_bytes: to_bytes(total_kb),
        available_bytes: to_bytes(available_kb),
        free_bytes: to_bytes(free.unwrap_or(0)),
        cached_bytes: to_bytes(cached.unwrap_or(0)),
        swap_total_bytes: to_bytes(swap_total.unwrap_or(0)),
        swap_free_bytes: to_bytes(swap_free.unwrap_or(0)),
    })
}

/// Space on one filesystem, from `statvfs(2)` (see [`disk_at`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskInfo {
    /// Path that was queried (`"/"` or `$HOME` in [`disks`]).
    pub path: PathBuf,
    /// `f_blocks × f_frsize`.
    pub total_bytes: u64,
    /// `f_bavail × f_frsize` — usable by unprivileged processes, i.e.
    /// excluding the root-only reserve (typically 5%).
    pub avail_bytes: u64,
    /// `f_bfree × f_frsize` — includes the root reserve.
    pub free_bytes: u64,
    /// `(total − free) / total`, `df`-style, in `[0.0, 1.0]`.
    pub used_frac: f32,
}

impl DiskInfo {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }
}

fn disk_info(path: PathBuf, total: u64, free: u64, avail: u64) -> DiskInfo {
    let used_frac = if total == 0 {
        0.0
    } else {
        total.saturating_sub(free) as f32 / total as f32
    };
    DiskInfo {
        path,
        total_bytes: total,
        avail_bytes: avail,
        free_bytes: free,
        used_frac,
    }
}

/// Query one path with `statvfs(2)`; `None` if the path contains a NUL
/// byte or the syscall fails.
///
/// This is the module's only `unsafe` code, and it is confined to the
/// call below (marked SAFETY).
pub fn disk_at(path: &Path) -> Option<DiskInfo> {
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `cpath` is a valid NUL-terminated string for the duration
    // of the call, and `st` is a valid out-pointer that statvfs writes
    // to on success.
    if unsafe { libc::statvfs(cpath.as_ptr(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the successful call above has fully initialised `*st`.
    let st = unsafe { st.assume_init() };
    // `libc` types are u64 on LP64 Linux; the annotation keeps it so.
    let frsize: u64 = if st.f_frsize != 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    let mul = |n: u64| n.saturating_mul(frsize);
    Some(disk_info(
        path.to_path_buf(),
        mul(st.f_blocks),
        mul(st.f_bfree),
        mul(st.f_bavail),
    ))
}

/// The filesystems worth showing: `"/"` and `$HOME` (when `HOME` is set
/// and not `"/"` itself). When both live on the same filesystem their
/// `statvfs` numbers are identical and the duplicate is collapsed, so
/// the result has at most one entry per distinct (size, free) pair.
pub fn disks() -> Vec<DiskInfo> {
    let mut out: Vec<DiskInfo> = Vec::new();
    let mut seen: Vec<(u64, u64, u64)> = Vec::new();
    let mut add = |d: DiskInfo| {
        let key = (d.total_bytes, d.free_bytes, d.avail_bytes);
        if !seen.contains(&key) {
            seen.push(key);
            out.push(d);
        }
    };
    if let Some(root) = disk_at(Path::new("/")) {
        add(root);
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let home = PathBuf::from(home);
        if home.as_path() != Path::new("/") {
            if let Some(d) = disk_at(&home) {
                add(d);
            }
        }
    }
    out
}

/// `/proc/diskstats` counts in 512-byte sectors, always, whatever the
/// device's physical/logical block size.
const SECTOR_BYTES: u64 = 512;

/// Is `name` a whole disk (vs. a partition or a virtual aggregate)?
/// Counting partitions, `loop`/`dm-*`/`md*` alongside their underlying
/// disks would double-count traffic, so system totals use whole disks
/// only.
fn is_whole_disk(name: &str) -> bool {
    if name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
        || name.starts_with("dm-")
    {
        return false;
    }
    // Partitions spelled "<disk>p<N>": nvme0n1p1, mmcblk0p2.
    if let Some(p) = name.rfind('p') {
        let suf = &name[p + 1..];
        if !suf.is_empty()
            && suf.bytes().all(|b| b.is_ascii_digit())
            && name[..p].bytes().last().is_some_and(|b| b.is_ascii_digit())
        {
            return false;
        }
    }
    // Partitions spelled "<letters><N>": sda1, vda2, xvda3, md0.
    // Whole disks nvme0n1 / mmcblk0 also end in digits — spare them.
    if name.bytes().last().is_some_and(|b| b.is_ascii_digit()) {
        let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
        if base.bytes().last().is_some_and(|b| b.is_ascii_alphabetic())
            && !base.ends_with("blk")
            && !base.contains("nvme")
        {
            return false;
        }
    }
    true
}

/// Parse `/proc/diskstats` into cumulative `(read_bytes, write_bytes)`
/// summed over whole disks (see [`is_whole_disk`]). `None` when no
/// whole-disk line parses.
pub fn parse_diskstats(text: &str) -> Option<(u64, u64)> {
    let (mut read_sectors, mut write_sectors) = (0u64, 0u64);
    let mut any = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        // major minor name reads_completed reads_merged sectors_read
        // ms_reading writes_completed writes_merged sectors_written ...
        if f.len() < 10 || !is_whole_disk(f[2]) {
            continue;
        }
        let (Ok(rsec), Ok(wsec)) = (f[5].parse::<u64>(), f[9].parse::<u64>()) else {
            continue;
        };
        any = true;
        read_sectors = read_sectors.saturating_add(rsec);
        write_sectors = write_sectors.saturating_add(wsec);
    }
    any.then(|| {
        (
            read_sectors.saturating_mul(SECTOR_BYTES),
            write_sectors.saturating_mul(SECTOR_BYTES),
        )
    })
}

/// Bytes/sec between two [`disk_io`] samples. A direction whose counter
/// went backwards (reboot/reset) or a non-positive/NaN elapsed time
/// yields `0.0` rather than a spike.
pub fn disk_rate(prev: (u64, u64), cur: (u64, u64), elapsed_secs: f64) -> (f64, f64) {
    if !(elapsed_secs > 0.0) {
        return (0.0, 0.0);
    }
    let rate = |from: u64, to: u64| {
        to.checked_sub(from)
            .map(|d| d as f64 / elapsed_secs)
            .unwrap_or(0.0)
    };
    (rate(prev.0, cur.0), rate(prev.1, cur.1))
}

/// Parse `/proc/loadavg` (`load1 load5 load15 running/total last_pid`).
pub fn parse_loadavg(text: &str) -> Option<(f32, f32, f32)> {
    let mut it = text.split_whitespace();
    let one = it.next()?.parse().ok()?;
    let five = it.next()?.parse().ok()?;
    let fifteen = it.next()?.parse().ok()?;
    Some((one, five, fifteen))
}

/// Parse `/proc/uptime`: seconds since boot (suspend time included on
/// Linux), the sum over CPUs of idle time following.
pub fn parse_uptime(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok()
}

fn read_proc(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Sample `/proc/stat`; `None` if unreadable or unparseable.
pub fn sample_cpu() -> Option<CpuSample> {
    parse_stat(&read_proc("/proc/stat")?)
}

/// Sample `/proc/meminfo`; `None` if unreadable or unparseable.
pub fn sample_mem() -> Option<MemInfo> {
    parse_meminfo(&read_proc("/proc/meminfo")?)
}

/// Cumulative `(read_bytes, write_bytes)` over all whole disks,
/// from `/proc/diskstats`; `None` if unreadable or unparseable.
pub fn disk_io() -> Option<(u64, u64)> {
    parse_diskstats(&read_proc("/proc/diskstats")?)
}

/// 1/5/15-minute load averages from `/proc/loadavg`; `(0.0, 0.0, 0.0)`
/// when unavailable.
pub fn loadavg() -> (f32, f32, f32) {
    read_proc("/proc/loadavg")
        .and_then(|t| parse_loadavg(&t))
        .unwrap_or((0.0, 0.0, 0.0))
}

/// Seconds since boot from `/proc/uptime`; `0.0` when unavailable.
pub fn uptime_secs() -> f64 {
    read_proc("/proc/uptime")
        .and_then(|t| parse_uptime(&t))
        .unwrap_or(0.0)
}

/// Everything in one call, for a poller/UI tick. Rates still need two
/// snapshots plus their timestamps (see [`CpuSample::usage_since`] and
/// [`disk_rate`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub cpu: Option<CpuSample>,
    pub mem: Option<MemInfo>,
    pub disks: Vec<DiskInfo>,
    /// Cumulative `(read_bytes, write_bytes)` over whole disks.
    pub disk_io: Option<(u64, u64)>,
    pub loadavg: (f32, f32, f32),
    pub uptime_secs: f64,
}

/// Take a [`Snapshot`] of all metrics.
pub fn sample() -> Snapshot {
    Snapshot {
        cpu: sample_cpu(),
        mem: sample_mem(),
        disks: disks(),
        disk_io: disk_io(),
        loadavg: loadavg(),
        uptime_secs: uptime_secs(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Aggregate: total 1000 ticks, idle 700 + iowait 100.
    // Previous sample below: total 500, idle 350 + 50 → busy 100/500.
    const STAT: &str = "\
cpu  100 0 100 700 100 0 0 0 0 0
cpu0 50 0 50 350 50 0 0 0 0 0
cpu1 50 0 50 350 50 0 0 0 0 0
intr 12345 0 0
ctxt 67890
";

    const STAT_PREV: &str = "\
cpu  50 0 50 350 50 0 0 0 0 0
cpu0 25 0 25 175 25 0 0 0 0 0
cpu1 25 0 25 175 25 0 0 0 0 0
";

    #[test]
    fn cpu_usage_basic() {
        let cur = parse_stat(STAT).unwrap();
        let prev = parse_stat(STAT_PREV).unwrap();
        assert_eq!(cur.total.total(), 1000);
        assert_eq!(cur.total.idle_all(), 800);
        assert_eq!(cur.usage_since(&prev), Some(0.2));
    }

    #[test]
    fn cpu_usage_no_elapsed_is_none() {
        let cur = parse_stat(STAT).unwrap();
        assert_eq!(cur.usage_since(&cur), None);
    }

    #[test]
    fn cpu_usage_backwards_is_none() {
        let cur = parse_stat(STAT_PREV).unwrap();
        let prev = parse_stat(STAT).unwrap();
        assert_eq!(cur.usage_since(&prev), None);
    }

    #[test]
    fn cpu_per_core_usage() {
        let cur = parse_stat(STAT).unwrap();
        let prev = parse_stat(STAT_PREV).unwrap();
        assert_eq!(cur.core_count(), 2);
        assert_eq!(cur.per_core_usage_since(&prev), vec![Some(0.2), Some(0.2)]);
        // A prev sample with fewer cores pads with None (hotplug).
        let mut short_prev = parse_stat(STAT_PREV).unwrap();
        short_prev.cores.truncate(1);
        assert_eq!(cur.per_core_usage_since(&short_prev), vec![Some(0.2), None]);
    }

    #[test]
    fn parse_stat_sorts_cores() {
        // cpu10 listed before cpu2 in the file; indices must sort.
        let text = "\
cpu  10 0 10 80 0 0 0 0 0 0
cpu10 10 0 10 222 0 0 0 0 0 0
cpu2 10 0 10 111 0 0 0 0 0 0
";
        let s = parse_stat(text).unwrap();
        assert_eq!(s.cores.len(), 2);
        assert_eq!(s.cores[0].idle, 111); // cpu2 first
        assert_eq!(s.cores[1].idle, 222); // cpu10 second
    }

    #[test]
    fn parse_cpu_line_short_and_garbage() {
        // Older kernels print fewer than 10 counters; missing = 0.
        let t = parse_cpu_line("cpu 1 2").unwrap();
        assert_eq!((t.user, t.nice, t.system), (1, 2, 0));
        assert_eq!(t.total(), 3);
        assert_eq!(parse_cpu_line("cpu"), None);
        assert_eq!(parse_cpu_line("bogus 1 2 3 4"), None);
        assert_eq!(parse_cpu_line(""), None);
    }

    #[test]
    fn parse_stat_missing_aggregate_is_none() {
        assert_eq!(parse_stat("cpu0 1 2 3 4 5 6 7 8 9 10\n"), None);
        assert_eq!(parse_stat(""), None);
        assert_eq!(parse_stat("not a stat file\n"), None);
    }

    const MEMINFO: &str = "\
MemTotal:       16384000 kB
MemFree:         4096000 kB
MemAvailable:   12288000 kB
Buffers:          512000 kB
Cached:          2048000 kB
SReclaimable:    1024000 kB
Shmem:            256000 kB
SwapTotal:       2048000 kB
SwapFree:        1024000 kB
";

    #[test]
    fn meminfo_used_and_swap_fracs() {
        let m = parse_meminfo(MEMINFO).unwrap();
        assert_eq!(m.total_bytes, 16_384_000 * 1024);
        assert_eq!(m.available_bytes, 12_288_000 * 1024);
        assert_eq!(m.used_bytes(), 4_194_304_000);
        assert_eq!(m.used_frac(), 0.25);
        assert!(m.swap_present());
        assert_eq!(m.swap_used_bytes(), 1_024_000 * 1024);
        assert_eq!(m.swap_used_frac(), 0.5);
    }

    #[test]
    fn meminfo_available_fallback() {
        // Pre-3.14 kernels have no MemAvailable: Free+Buffers+Cached
        // +SReclaimable-Shmem = 4096000+512000+2048000+1024000-256000.
        let text = MEMINFO.replace("MemAvailable:   12288000 kB\n", "");
        let m = parse_meminfo(&text).unwrap();
        assert_eq!(m.available_bytes, 7_424_000 * 1024);
        assert_eq!(m.free_bytes, 4_096_000 * 1024);
    }

    #[test]
    fn meminfo_no_swap() {
        let text = MEMINFO
            .replace("SwapTotal:       2048000 kB", "SwapTotal:             0 kB")
            .replace("SwapFree:        1024000 kB", "SwapFree:              0 kB");
        let m = parse_meminfo(&text).unwrap();
        assert!(!m.swap_present());
        assert_eq!(m.swap_used_bytes(), 0);
        assert_eq!(m.swap_used_frac(), 0.0);
    }

    #[test]
    fn meminfo_missing_total_is_none() {
        assert_eq!(parse_meminfo("MemFree: 1024 kB\n"), None);
        assert_eq!(parse_meminfo("MemTotal: 0 kB\n"), None);
        assert_eq!(parse_meminfo(""), None);
        assert_eq!(parse_meminfo("garbage\n"), None);
    }

    // Whole disks only: sda (200000/400000 sectors) + nvme0n1
    // (100000/200000) + mmcblk0 (50000/60000). Partitions, loop0 and
    // dm-0 must not be counted.
    const DISKSTATS: &str = "\
   8       0 sda 1000 100 200000 5000 2000 200 400000 6000 0 11000 9000
   8       1 sda1 900 90 180000 4500 1800 180 360000 5400 0 9900 8100
 259       0 nvme0n1 500 50 100000 3000 1000 100 200000 4000 0 7000 6000
 259       1 nvme0n1p1 400 40 90000 2700 900 90 180000 3600 0 6300 5400
   7       0 loop0 10 0 1024 5 10 0 2048 5 0 10 10
 253       0 dm-0 700 0 140000 3500 1400 0 280000 4200 0 7700 6300
 179       0 mmcblk0 100 10 50000 1000 200 20 60000 1200 0 2200 1800
 179       1 mmcblk0p1 90 9 45000 900 180 18 54000 1080 0 1980 1620
";

    #[test]
    fn diskstats_sums_whole_disks_only() {
        // (200000+100000+50000)*512 read, (400000+200000+60000)*512 written.
        assert_eq!(parse_diskstats(DISKSTATS), Some((179_200_000, 337_920_000)));
    }

    #[test]
    fn diskstats_empty_and_garbage_is_none() {
        assert_eq!(parse_diskstats(""), None);
        assert_eq!(parse_diskstats("garbage\n"), None);
        // Partitions only → nothing whole to sum.
        assert_eq!(
            parse_diskstats("8 1 sda1 1 1 512 1 1 1 512 1 0 0 0\n"),
            None
        );
    }

    #[test]
    fn whole_disk_classification() {
        for (name, whole) in [
            ("sda", true),
            ("sda1", false),
            ("vda", true),
            ("xvdb2", false),
            ("hdc", true),
            ("nvme0n1", true),
            ("nvme0n1p3", false),
            ("nvme1n1", true),
            ("mmcblk0", true),
            ("mmcblk1p1", false),
            ("loop0", false),
            ("ram0", false),
            ("zram0", false),
            ("dm-0", false),
            ("md0", false),
            ("sr0", false),
        ] {
            assert_eq!(is_whole_disk(name), whole, "name={name}");
        }
    }

    #[test]
    fn disk_rate_basic_and_guards() {
        let (r, w) = disk_rate((0, 0), (179_200_000, 337_920_000), 2.0);
        assert_eq!((r, w), (89_600_000.0, 168_960_000.0));
        // Counter reset (reboot) reads as 0, not a huge spike.
        assert_eq!(disk_rate((1000, 1000), (10, 10), 1.0), (0.0, 0.0));
        // Zero / NaN elapsed time.
        assert_eq!(disk_rate((0, 0), (100, 100), 0.0), (0.0, 0.0));
        assert_eq!(disk_rate((0, 0), (100, 100), f64::NAN), (0.0, 0.0));
    }

    #[test]
    fn disk_info_used_frac_math() {
        let d = disk_info(PathBuf::from("/x"), 4_096_000, 1_024_000, 512_000);
        assert_eq!(d.total_bytes, 4_096_000);
        assert_eq!(d.used_bytes(), 3_072_000);
        assert_eq!(d.used_frac, 0.75);
        // avail (unprivileged) < free (incl. root reserve) is expected.
        assert!(d.avail_bytes < d.free_bytes);
        let zero = disk_info(PathBuf::from("/x"), 0, 0, 0);
        assert_eq!(zero.used_frac, 0.0);
    }

    #[test]
    fn loadavg_and_uptime_parse() {
        assert_eq!(
            parse_loadavg("0.52 0.58 0.59 2/1234 5678\n"),
            Some((0.52, 0.58, 0.59))
        );
        assert_eq!(parse_loadavg("0.52 0.58\n"), None);
        assert_eq!(parse_loadavg(""), None);
        assert_eq!(parse_uptime("3348.99 51428.91\n"), Some(3348.99));
        assert_eq!(parse_uptime("nope\n"), None);
        assert_eq!(parse_uptime(""), None);
    }

    // Live smoke tests (host-dependent by nature, like platform.rs):
    // only invariants are asserted, never exact values.
    #[test]
    fn live_samples_are_sane() {
        let cpu = sample_cpu().expect("/proc/stat must parse");
        assert!(cpu.total.total() > 0);
        assert!(cpu.core_count() > 0);
        let mem = sample_mem().expect("/proc/meminfo must parse");
        assert!(mem.total_bytes > 0);
        assert!(mem.available_bytes <= mem.total_bytes);
        assert!((0.0..=1.0).contains(&mem.used_frac()));
        assert!(disk_io().is_some());
        let (l1, l5, l15) = loadavg();
        assert!(l1 >= 0.0 && l5 >= 0.0 && l15 >= 0.0);
        assert!(uptime_secs() > 0.0);
    }

    #[test]
    fn live_disks_include_root() {
        let root = disk_at(Path::new("/")).expect("statvfs / must work");
        assert!(root.total_bytes > 0);
        assert!(root.avail_bytes <= root.free_bytes);
        assert!(root.free_bytes <= root.total_bytes);
        assert!((0.0..=1.0).contains(&root.used_frac));
        assert!(disks().iter().any(|d| d.path == Path::new("/")));
    }
}
