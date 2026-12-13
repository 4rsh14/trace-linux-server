//! Process classification over `/proc`: split the flat process list into
//! **User** (our uid), **System** (another uid, usually root services)
//! and **Kernel** (kernel threads), plus cheap per-process resource
//! counters (cumulative CPU ticks, RSS, nice) for a task-manager view.
//!
//! This module is deliberately standalone: it depends only on `std` and
//! `libc`, touches nothing else in the crate, and can be dropped in as
//! `mod procclass;` without changing any existing type. The current
//! `Processes = HashMap<u32, (String, u32)>` snapshot keeps working via
//! [`to_comm_ppid_map`] until the UI is rewired onto [`ProcInfo`].
//!
//! # Scope semantics
//!
//! [`Scope`] is decided in exactly this order:
//!
//! 1. [`Scope::Kernel`] — the task is a kernel thread. Best signal is
//!    `PF_KTHREAD` (`0x20_0000`) in `/proc/<pid>/stat` field 9
//!    (`flags`); corroborating signals, in order: `comm` in bracketed
//!    form (`[kworker/0:1]`, as shown by `ps` — `/proc` itself stores
//!    comm unbracketed) and `ppid == 2` (children of `kthreadd` that
//!    are not `kthreadd` itself). `pid < 3` is *not* sufficient on its
//!    own: pid 1 is `systemd`, a userspace daemon, and lands in
//!    [`Scope::System`] via its uid.
//! 2. [`Scope::User`] — not a kernel thread and the process's
//!    effective uid (from `/proc/<pid>/status`, `Uid:` line, second
//!    column) equals the caller's euid.
//! 3. [`Scope::System`] — everything else: a different uid (typically
//!    0), or the uid could not be read (process exited mid-scan, or a
//!    `hidepid`-mounted `/proc`). Conservative default: unknown-owner
//!    processes are never claimed as the user's.
//!
//! Session membership is recorded ([`ProcInfo::session`], stat field 6)
//! and the self session is a [`classify_pid`]/[`scan`] parameter, but it
//! does **not** gate [`Scope::User`]: daemons double-forked by
//! `systemd --user` leave the graphical session yet are unambiguously
//! the user's processes, and session-less contexts (cron, `sshd`)
//! would misfile them. Compare [`ProcInfo::in_session`] if a future UI
//! wants a "Foreground session" refinement. Note the session stored
//! here is stat field 6, the same value `getsid()` returns;
//! `/proc/<pid>/sessionid` is intentionally *not* used — it is the
//! audit session id (e.g. `4294967295` for pid 1), not comparable to
//! `getsid()`.
//!
//! # Resource counters
//!
//! [`ProcInfo::cpu_ticks`] is `utime + stime` (stat fields 14+15) in
//! `USER_HZ` jiffies, cumulative since process start. Percentage CPU
//! between two snapshots is a delta of that counter:
//! [`cpu_percent`] (or [`ProcInfo::cpu_percent_since`]). Because pids
//! wrap and are reused, compare [`ProcInfo::start_time_ticks`] before
//! diffing counters across snapshots — a changed start time means the
//! pid was recycled and the delta is meaningless.
//!
//! [`ProcInfo::rss_bytes`] is stat field 24 (resident set size, in
//! pages) × page size, falling back to `VmRSS` from
//! `/proc/<pid>/status` when the stat value is unavailable. Kernel
//! threads legitimately report 0.
//!
//! [`ProcInfo::nice`] is stat field **19** (field 18 is `priority`,
//! the kernel scheduler value `120 + nice` for userspace; kernel
//! threads show priority 0 / nice −20).
//!
//! # Races
//!
//! Every per-process read is best-effort: a process that exits
//! mid-scan simply yields `None` from [`classify_pid`] (or `uid: None`
//! when only `status` was lost) and is skipped by [`scan`], mirroring
//! the existing `/proc` scan in `platform.rs`.
//!
//! # Example (wiring sketch)
//!
//! ```ignore
//! let snap = procclass::scan_current();
//! for info in snap.values().filter(|p| p.scope == procclass::Scope::User) {
//!     let pct = prev.get(&info.pid)
//!         .map(|p| info.cpu_percent_since(p, elapsed_secs))
//!         .unwrap_or(0.0);
//! }
//! ```

use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// `PF_KTHREAD` in `task_struct.flags`: the process is a kernel thread
/// and has no userspace image, credentials of its own, or address
/// space (`mm == NULL`). Best single kernel-thread signal.
pub const PF_KTHREAD: u64 = 0x20_0000;

/// Which bucket a process belongs to. Declaration order is also the
/// intended display/grouping order: `User < System < Kernel`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// Runs as the current user (effective uid == our euid) and is not
    /// a kernel thread. Session apps and `systemd --user` services
    /// alike.
    #[default]
    User,
    /// Runs as another uid (in practice uid 0: `systemd`, `sshd`,
    /// daemons), and is not a kernel thread. Also the bucket for
    /// processes whose uid could not be read.
    System,
    /// Kernel thread: `PF_KTHREAD` set, bracketed comm, or parented
    /// to `kthreadd` (pid 2). No userspace image; uid is typically 0
    /// but that is not what puts it here.
    Kernel,
}

impl Scope {
    /// All scopes, in display order.
    pub const ALL: [Scope; 3] = [Scope::User, Scope::System, Scope::Kernel];

    /// Short label for UI tabs/group headers: `"User"`, `"System"`,
    /// `"Kernel"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::User => "User",
            Scope::System => "System",
            Scope::Kernel => "Kernel",
        }
    }
}

/// One classified process. All fields are plain snapshots; nothing
/// here is updated in place.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcInfo {
    /// Process id (also the key in [`scan`] results; pid 0 excluded).
    pub pid: u32,
    /// Kernel `comm` from `/proc/<pid>/stat`: at most 15 bytes,
    /// bracketless (e.g. `kworker/R-rcu_gp`, not `[kworker/...]`).
    pub comm: String,
    /// Parent pid (stat field 4); 0 for pid 1 and kernel threads.
    pub ppid: u32,
    /// Effective uid (second column of the `Uid:` line in
    /// `/proc/<pid>/status`), or `None` when `status` could not be
    /// read (exited mid-scan, `hidepid`). `real uid` is column one;
    /// effective is what matches `geteuid()` comparisons and decides
    /// [`Scope::User`] vs [`Scope::System`].
    pub uid: Option<u32>,
    /// Classification bucket. See the module docs for the exact rules.
    pub scope: Scope,
    /// Cumulative CPU consumed, `utime + stime` (stat fields 14+15)
    /// in ticks (`USER_HZ` = [`ticks_per_sec`]). Diff across snapshots
    /// for %CPU; see [`cpu_percent`].
    pub cpu_ticks: u64,
    /// Resident set size in bytes (stat field 24 pages × page size,
    /// falling back to `VmRSS` from `status`). 0 for kernel threads
    /// and zombies.
    pub rss_bytes: u64,
    /// Nice value (stat field 19), −20..=19.
    pub nice: i32,
    /// Session id (stat field 6): the pid of the session leader —
    /// the same quantity `getsid()` returns for the calling process.
    /// Recorded for optional session-aware filtering; it does not
    /// affect [`Scope`]. See [`ProcInfo::in_session`].
    pub session: u32,
    /// Process group id (stat field 5).
    pub pgrp: u32,
    /// Single-letter state (stat field 3): `R`, `S`, `D`, `Z`, …
    pub state: char,
    /// Raw `flags` (stat field 9), including [`PF_KTHREAD`]. Kept so
    /// callers can apply their own heuristics without re-reading /proc.
    pub flags: u64,
    /// Process start time in ticks since boot (stat field 22).
    /// Compare across snapshots: a changed value for the same pid
    /// means the pid was recycled, so CPU-tick deltas are invalid.
    pub start_time_ticks: u64,
}

impl ProcInfo {
    /// True when this process is in the given session (stat field 6
    /// equals `self_session`, typically from [`self_session`]).
    /// Informational only — [`Scope::User`] does not require it.
    pub fn in_session(&self, self_session: u32) -> bool {
        self_session != 0 && self.session == self_session
    }

    /// %CPU since `prev` (an earlier snapshot of the same pid), over
    /// `elapsed_secs` wall-clock seconds, assuming a single-core
    /// 100%-per-core scale (two busy threads ≈ 200%). Returns 0.0 for
    /// non-positive elapsed time, a zero/negative tick delta (idle,
    /// or pid recycled — also check `start_time_ticks`), or an
    /// unusable tick rate. Thin wrapper over [`cpu_percent`].
    pub fn cpu_percent_since(&self, prev: &ProcInfo, elapsed_secs: f64) -> f64 {
        cpu_percent(prev.cpu_ticks, self.cpu_ticks, elapsed_secs, ticks_per_sec())
    }
}

/// %CPU between two cumulative tick counters:
/// `(curr − prev) / (elapsed_secs × ticks_per_sec) × 100`.
/// Single-core scale: 100% = one fully busy core. Returns 0.0 when
/// `elapsed_secs <= 0.0`, `ticks_per_sec == 0`, or `curr < prev`
/// (counter reset / pid reuse — check start times first).
pub fn cpu_percent(prev_ticks: u64, curr_ticks: u64, elapsed_secs: f64, ticks_per_sec: u64) -> f64 {
    if ticks_per_sec == 0 || elapsed_secs.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) {
        return 0.0;
    }
    let Some(delta) = curr_ticks.checked_sub(prev_ticks) else {
        return 0.0;
    };
    delta as f64 / (elapsed_secs * ticks_per_sec as f64) * 100.0
}

/// User-space clock ticks per second (`USER_HZ`, usually 100) via
/// `sysconf(_SC_CLK_TCK)`; falls back to 100 when unavailable.
pub fn ticks_per_sec() -> u64 {
    let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(tck).ok().filter(|&v| v > 0).unwrap_or(100)
}

/// System page size in bytes via `sysconf(_SC_PAGESIZE)`; falls back
/// to 4096. Used to convert stat field 24 (RSS pages) to bytes.
pub fn page_size() -> u64 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(ps).ok().filter(|&v| v > 0).unwrap_or(4096)
}

/// Effective uid of the calling process (`geteuid()`).
pub fn self_euid() -> u32 {
    // libc::geteuid() already returns u32 (uid_t).
    unsafe { libc::geteuid() }
}

/// Session id of the calling process (`getsid(0)`; stat field 6
/// semantics). 0 when unavailable, which makes
/// [`ProcInfo::in_session`] always false — scopes are unaffected.
pub fn self_session() -> u32 {
    let sid = unsafe { libc::getsid(0) };
    u32::try_from(sid).unwrap_or(0)
}

/// The subset of `/proc/<pid>/stat` this module needs.
///
/// Field numbers below are the kernel's 1-based numbering
/// (`pid (comm) state ppid …`). Parsing locates `comm` between the
/// first `(` and the *last* `)` — comm may itself contain spaces or
/// parens — then indexes the whitespace tokens after `)` accordingly:
/// token `n − 3` is field `n` (token 0 is field 3, `state`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedStat {
    pub pid: u32,
    pub comm: String,
    /// Field 3, single letter (`R`, `S`, `Z`, …). `'\0'` if absent.
    pub state: char,
    /// Field 4.
    pub ppid: u32,
    /// Field 5.
    pub pgrp: u32,
    /// Field 6.
    pub session: u32,
    /// Field 9 (`task_struct.flags`, includes [`PF_KTHREAD`]).
    pub flags: u64,
    /// Field 14.
    pub utime: u64,
    /// Field 15.
    pub stime: u64,
    /// Field 18 (kernel scheduler priority; *not* nice).
    pub priority: i32,
    /// Field 19.
    pub nice: i32,
    /// Field 22, ticks since boot. Identity token for a pid.
    pub start_time_ticks: u64,
    /// Field 24, resident pages. Signed in the kernel format;
    /// negative (truncated read) is clamped to 0 by callers.
    pub rss_pages: i64,
}

/// Parse the full contents of `/proc/<pid>/stat`.
///
/// Returns `None` for undecodable input: missing/misordered parens,
/// or fewer than 24 fields (a truncated line cannot yield ppid,
/// flags, utime/stime, nice, start time and rss). Never panics.
///
/// ```text
/// 4 (kworker/R-rcu_gp) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 0 -20 1 0 16 0 0 …
/// └┬┘ └──────┬───────┘ │ │ │ │  │ └┬────┘                         …
/// pid       comm    f3  f4 f5 f6 f8 f9 flags=0x4208040 (PF_KTHREAD set)
/// ```
pub fn parse_stat(text: &str) -> Option<ParsedStat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid: u32 = text[..open].trim().parse().ok()?;
    let comm = text[open + 1..close].to_string();
    // Tokens after ')': index 0 = field 3 (state), so field n = tok[n-3].
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // Need through field 24 (rss) => at least 22 tokens.
    if rest.len() < 22 {
        return None;
    }
    let tok = |field: usize| rest[field - 3];
    let num = |field: usize| tok(field).parse::<i64>().ok();
    let unum = |field: usize| tok(field).parse::<u64>().ok();
    Some(ParsedStat {
        pid,
        comm,
        state: tok(3).chars().next().unwrap_or('\0'),
        ppid: u32::try_from(num(4)?).ok()?,
        pgrp: u32::try_from(num(5)?).ok()?,
        session: u32::try_from(num(6)?).ok()?,
        flags: unum(9)?,
        utime: unum(14)?,
        stime: unum(15)?,
        priority: i32::try_from(num(18)?).ok()?,
        nice: i32::try_from(num(19)?).ok()?,
        start_time_ticks: unum(22)?,
        rss_pages: num(24)?,
    })
}

/// The subset of `/proc/<pid>/status` this module needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedStatus {
    /// Effective uid: second column of `Uid:\t<real>\t<effective>\t…`.
    /// `None` when no `Uid:` line is present.
    pub uid: Option<u32>,
    /// `VmRSS` converted to bytes, or 0 when absent (kernel threads
    /// and zombies have no `VmRSS` line).
    pub vm_rss_bytes: u64,
}

/// Parse the full contents of `/proc/<pid>/status`. Never fails:
/// missing lines simply leave the defaults. Never panics.
pub fn parse_status(text: &str) -> ParsedStatus {
    let mut out = ParsedStatus::default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Columns: real, effective, saved-set, filesystem.
            out.uid = rest
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            // "<n> kB" — kernel always reports kB here.
            if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                out.vm_rss_bytes = kb.saturating_mul(1024);
            }
        }
    }
    out
}

/// Kernel-thread test, best signal first:
/// [`PF_KTHREAD`] set in `flags`, bracketed `comm` (`[kworker/0:1]`),
/// or parented to `kthreadd` (`ppid == 2` while `pid != 2`).
/// `pid < 3` alone proves nothing (pid 1 is userspace `systemd`).
pub fn is_kernel_thread(pid: u32, comm: &str, ppid: u32, flags: u64) -> bool {
    flags & PF_KTHREAD != 0
        || (comm.starts_with('[') && comm.ends_with(']'))
        || (ppid == 2 && pid != 2)
}

/// Pure scope decision: kernel threads are [`Scope::Kernel`];
/// otherwise a readable uid equal to `euid` is [`Scope::User`] and
/// anything else (different uid, or unreadable) is [`Scope::System`].
pub fn scope_for(uid: Option<u32>, euid: u32, kernel: bool) -> Scope {
    if kernel {
        Scope::Kernel
    } else if uid == Some(euid) {
        Scope::User
    } else {
        Scope::System
    }
}

/// Pure core of [`classify_pid`]: build a [`ProcInfo`] from already-read
/// file contents. `status_text` may be `None` (unreadable / exited);
/// `page_size` converts RSS pages to bytes (see [`page_size`]).
/// `self_session` is currently only recorded-for-comparison context —
/// it does not change the scope (see module docs); it is accepted so
/// the signature is stable if a session-aware refinement lands later.
///
/// Returns `None` when `stat_text` does not parse.
pub fn classify_from_texts(
    stat_text: &str,
    status_text: Option<&str>,
    euid: u32,
    self_session: u32,
    page_size: u64,
) -> Option<ProcInfo> {
    let _ = self_session; // recorded on ProcInfo::session; not a scope input
    let st = parse_stat(stat_text)?;
    let status = status_text.map(parse_status);
    let kernel = is_kernel_thread(st.pid, &st.comm, st.ppid, st.flags);
    let uid = status.as_ref().and_then(|s| s.uid);
    // rss: stat pages first; fall back to VmRSS when stat says 0/missing.
    let mut rss_bytes = if st.rss_pages > 0 {
        (st.rss_pages as u64).saturating_mul(page_size)
    } else {
        0
    };
    if rss_bytes == 0
        && let Some(bytes) = status.as_ref().map(|s| s.vm_rss_bytes).filter(|&b| b > 0)
    {
        rss_bytes = bytes;
    }
    Some(ProcInfo {
        pid: st.pid,
        comm: st.comm,
        ppid: st.ppid,
        uid,
        scope: scope_for(uid, euid, kernel),
        cpu_ticks: st.utime.saturating_add(st.stime),
        rss_bytes,
        nice: st.nice,
        session: st.session,
        pgrp: st.pgrp,
        state: st.state,
        flags: st.flags,
        start_time_ticks: st.start_time_ticks,
    })
}

fn read_lossy(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Classify one process by reading `/proc/<pid>/stat` (required),
/// `/proc/<pid>/status` and the page size (best-effort).
///
/// `euid` is the caller's effective uid ([`self_euid`] when unsure);
/// `self_session` is the caller's session ([`self_session`]). Neither
/// needs a privileged caller. Returns `None` when the process has
/// exited or `stat` is unreadable/unparseable; pid 0 returns `None`.
pub fn classify_pid(pid: u32, euid: u32, self_session: u32) -> Option<ProcInfo> {
    if pid == 0 {
        return None;
    }
    let base = Path::new("/proc").join(pid.to_string());
    let stat_text = read_lossy(&base.join("stat"))?;
    let status_text = read_lossy(&base.join("status"));
    classify_from_texts(
        &stat_text,
        status_text.as_deref(),
        euid,
        self_session,
        page_size(),
    )
}

/// Scan every pid in `/proc` and classify it. Processes that exit
/// mid-scan are skipped; pid 0 and non-numeric entries are ignored.
/// Returns an empty map when `/proc` itself cannot be listed.
///
/// One stat+status read per process — at the app's 750 ms cadence
/// over a few hundred processes this is far below any noise floor.
pub fn scan(euid: u32, self_session: u32) -> HashMap<u32, ProcInfo> {
    let mut out = HashMap::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in rd.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Some(info) = classify_pid(pid, euid, self_session) {
            out.insert(info.pid, info);
        }
    }
    out
}

/// [`scan`] with the caller's own euid/session ([`self_euid`] /
/// [`self_session`]) — the usual wiring entry point.
pub fn scan_current() -> HashMap<u32, ProcInfo> {
    scan(self_euid(), self_session())
}

/// Transitional bridge to the pre-existing snapshot type
/// (`HashMap<u32, (String, u32)>`, pid → (comm, ppid)): lets the
/// current UI keep compiling while it migrates to [`ProcInfo`].
/// Drop once `Msg::Snapshot` carries `HashMap<u32, ProcInfo>`.
pub fn to_comm_ppid_map(infos: &HashMap<u32, ProcInfo>) -> HashMap<u32, (String, u32)> {
    infos
        .iter()
        .map(|(&pid, p)| (pid, (p.comm.clone(), p.ppid)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real /proc lines captured on this machine (kernel 6.x, x86_64).
    // Field 9 flags: pid2 = 2129984 (0x208040), kworker = 69238880
    // (0x4208040) — both have PF_KTHREAD (0x200000) set. pid 1 flags =
    // 4194560 (0x400100), PF_KTHREAD clear.
    const KTHREADD_STAT: &str = "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 16 0 0 18446744073709551615 0 0 0 0 0 0 0 2147483647 0 0 0 0 0 2 0 0 0 0 0 0 0 0 0 0 0 0 0";
    const KWORKER_STAT: &str = "4 (kworker/R-rcu_gp) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 0 -20 1 0 16 0 0 18446744073709551615 0 0 0 0 0 0 0 2147483647 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0";
    const SYSTEMD_STAT: &str = "1 (systemd) S 0 1 1 0 -1 4194560 15230 126124 15 1666 39 69 87 115 20 0 1 0 16 21143552 3583 18446744073709551615 1 1 0 0 0 0 671173123 4096 1260 0 0 0 17 2 0 0 0 0 0 0 0 0 0 0 0 0 0";
    const SYSTEMD_STATUS: &str = "Name:\tsystemd\nUid:\t0\t0\t0\t0\nKthread:\t0\nVmRSS:\t   15204 kB\n";
    const USERAPP_STAT: &str = "50908 (python3) R 50907 50907 50907 0 -1 4194304 1415 0 0 0 2 0 0 0 20 0 1 0 330230 19300352 3023 18446744073709551615 94503756517376 94503756517689 140724657779760 0 0 0 0 16781312 2 0 0 0 17 2 0 0 0 0 0 94503756529080 94503756529680 94504153190400 140724657785018 140724657785028 140724657785028 140724657790951 0";
    const USERAPP_STATUS: &str = "Name:\tpython3\nUid:\t1000\t1000\t1000\t1000\nKthread:\t0\nVmRSS:\t   12224 kB\n";

    const EUID: u32 = 1000;
    const SESSION: u32 = 50907;

    /// Build a syntactically complete stat line (52 fields) with the
    /// given load-bearing fields; everything else 0 except state/tty.
    #[allow(clippy::too_many_arguments)]
    fn stat_line(
        pid: u32,
        comm: &str,
        ppid: u32,
        session: u32,
        flags: u64,
        utime: u64,
        stime: u64,
        nice: i64,
        start: u64,
        rss_pages: i64,
    ) -> String {
        let mut f: Vec<String> = (0..52).map(|_| "0".to_string()).collect();
        f[2] = "S".into(); // f3 state
        f[3] = ppid.to_string(); // f4
        f[4] = ppid.to_string(); // f5 pgrp (close enough for fixtures)
        f[5] = session.to_string(); // f6
        f[6] = "-1".into(); // f7 tty_nr
        f[7] = "0".into(); // f8 tpgid
        f[8] = flags.to_string(); // f9 flags
        f[13] = utime.to_string(); // f14
        f[14] = stime.to_string(); // f15
        f[17] = (20 + nice).to_string(); // f18 priority shown in /proc = 20 + nice (0..=39)
        f[18] = nice.to_string(); // f19 nice
        f[19] = "1".into(); // f20 num_threads
        f[21] = start.to_string(); // f22 starttime
        f[23] = rss_pages.to_string(); // f24 rss
        format!("{} ({}) {}", pid, comm, f[2..].join(" "))
    }

    fn status(uid: u32, vmrss_kb: Option<u64>) -> String {
        let mut s = format!("Name:\tx\nUid:\t{0}\t{0}\t{0}\t{0}\nKthread:\t0\n", uid);
        if let Some(kb) = vmrss_kb {
            s.push_str(&format!("VmRSS:\t{kB:>8} kB\n", kB = kb));
        }
        s
    }

    #[test]
    fn kworker_is_kernel() {
        let info = classify_from_texts(KWORKER_STAT, Some(&status(0, None)), EUID, SESSION, 4096)
            .expect("kworker parses");
        assert_eq!(info.scope, Scope::Kernel);
        assert_eq!(info.comm, "kworker/R-rcu_gp");
        assert_eq!(info.ppid, 2);
        assert_ne!(info.flags & PF_KTHREAD, 0);
        assert_eq!(info.nice, -20); // field 19, not priority (field 18 = 0)
        let st = parse_stat(KWORKER_STAT).unwrap();
        assert_eq!(st.priority, 0);
        assert_eq!(info.cpu_ticks, 0);
        assert_eq!(info.rss_bytes, 0);
    }

    #[test]
    fn kthreadd_is_kernel_despite_ppid_zero() {
        let info = classify_from_texts(KTHREADD_STAT, Some(&status(0, None)), EUID, SESSION, 4096)
            .unwrap();
        assert_eq!(info.scope, Scope::Kernel);
        assert_eq!(info.pid, 2);
    }

    #[test]
    fn pid1_systemd_is_system_not_kernel() {
        // pid < 3 must NOT imply kernel: pid 1 is userspace systemd.
        let info = classify_from_texts(SYSTEMD_STAT, Some(SYSTEMD_STATUS), EUID, SESSION, 4096)
            .unwrap();
        assert_eq!(info.scope, Scope::System);
        assert_eq!(info.uid, Some(0));
        assert_eq!(info.flags & PF_KTHREAD, 0);
        assert_eq!(info.cpu_ticks, 39 + 69); // utime f14 + stime f15
        assert_eq!(info.rss_bytes, 3583 * 4096); // stat pages win over VmRSS
        assert_eq!(info.nice, 0);
        assert_eq!(info.state, 'S');
    }

    #[test]
    fn root_daemon_is_system() {
        let line = stat_line(812, "sshd", 1, 812, 0x40_0100, 30, 12, 0, 5000, 900);
        let info = classify_from_texts(&line, Some(&status(0, Some(3600))), EUID, SESSION, 4096)
            .unwrap();
        assert_eq!(info.scope, Scope::System);
        assert_eq!(info.uid, Some(0));
        assert_eq!(info.cpu_ticks, 42);
        assert_eq!(info.rss_bytes, 900 * 4096);
    }

    #[test]
    fn user_app_is_user() {
        let info = classify_from_texts(USERAPP_STAT, Some(USERAPP_STATUS), EUID, SESSION, 4096)
            .unwrap();
        assert_eq!(info.scope, Scope::User);
        assert_eq!(info.uid, Some(1000));
        assert_eq!(info.cpu_ticks, 2); // utime 2 + stime 0 (captured line)
        assert_eq!(info.rss_bytes, 3023 * 4096);
        assert_eq!(info.session, SESSION);
        assert!(info.in_session(SESSION));
        assert!(!info.in_session(999));
        assert_eq!(info.start_time_ticks, 330230);
    }

    #[test]
    fn same_uid_outside_session_is_still_user() {
        // systemd --user style: our uid, different session => User
        // (session does not gate the scope).
        let line = stat_line(7000, "pipewire", 1500, 1500, 0x40_0000, 5, 5, 0, 9000, 100);
        let info = classify_from_texts(&line, Some(&status(EUID, Some(400))), EUID, SESSION, 4096)
            .unwrap();
        assert_eq!(info.scope, Scope::User);
        assert!(!info.in_session(SESSION));
    }

    #[test]
    fn unknown_uid_defaults_to_system() {
        // status unreadable (hidepid / exited): never claim as user.
        let line = stat_line(4242, "mystery", 1, 1, 0x40_0000, 1, 1, 0, 100, 10);
        let info = classify_from_texts(&line, None, EUID, SESSION, 4096).unwrap();
        assert_eq!(info.uid, None);
        assert_eq!(info.scope, Scope::System);
    }

    #[test]
    fn other_user_is_system_even_when_not_root() {
        let line = stat_line(7777, "otherapp", 1500, 1500, 0x40_0000, 1, 2, 5, 100, 10);
        let info = classify_from_texts(&line, Some(&status(1001, Some(40))), EUID, SESSION, 4096)
            .unwrap();
        assert_eq!(info.scope, Scope::System);
        assert_eq!(info.nice, 5);
    }

    #[test]
    fn bracketed_comm_and_ppid2_are_kernel_signals() {
        assert!(is_kernel_thread(55, "[kworker/0:1]", 2, 0));
        assert!(is_kernel_thread(56, "migration/3", 2, 0)); // ppid==2 heuristic
        assert!(!is_kernel_thread(1, "systemd", 0, 0x40_0100)); // pid<3 alone: no
        assert!(!is_kernel_thread(2, "kthreadd", 0, 0)); // would need flags (real line has PF_KTHREAD)
        assert!(is_kernel_thread(2, "kthreadd", 0, 2129984));
        // End-to-end via bracketed comm with no flags:
        let line = stat_line(55, "[kworker/0:1]", 2, 0, 0, 0, 0, -20, 16, 0);
        let info = classify_from_texts(&line, Some(&status(0, None)), EUID, SESSION, 4096).unwrap();
        assert_eq!(info.scope, Scope::Kernel);
    }

    #[test]
    fn comm_with_spaces_and_parens_parses() {
        // comm may contain spaces/parens; fields follow the LAST ')'.
        let line = stat_line(123, "weird (name) x", 1, 1, 0x40_0000, 7, 3, 0, 42, 11);
        let st = parse_stat(&line).unwrap();
        assert_eq!(st.comm, "weird (name) x");
        assert_eq!(st.ppid, 1);
        assert_eq!(st.utime, 7);
        assert_eq!(st.rss_pages, 11);
    }

    #[test]
    fn vmrss_fallback_when_stat_rss_zero() {
        let line = stat_line(3131, "fresh", 100, 100, 0x40_0000, 0, 0, 0, 100, 0);
        let info = classify_from_texts(&line, Some(&status(EUID, Some(2048))), EUID, SESSION, 4096)
            .unwrap();
        assert_eq!(info.rss_bytes, 2048 * 1024);
        assert_eq!(info.scope, Scope::User);
    }

    #[test]
    fn parse_status_columns() {
        // real=1000 effective=0 (setuid): effective column wins.
        let s = parse_status("Uid:\t1000\t0\t0\t0\nVmRSS:\t  512 kB\n");
        assert_eq!(s.uid, Some(0));
        assert_eq!(s.vm_rss_bytes, 512 * 1024);
        assert_eq!(parse_status("Name:\tx\n"), ParsedStatus::default());
    }

    #[test]
    fn malformed_inputs_return_none() {
        assert!(parse_stat("").is_none());
        assert!(parse_stat("garbage without parens").is_none());
        assert!(parse_stat("1 (x) S 0").is_none()); // truncated: < field 24
        assert!(parse_stat("x (y) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0").is_none()); // bad pid
        assert!(classify_from_texts("nope", None, EUID, SESSION, 4096).is_none());
        assert!(classify_pid(0, EUID, SESSION).is_none());
    }

    #[test]
    fn cpu_percent_math() {
        // 150 ticks in 1.0 s @100 tps = 150% (1.5 cores).
        assert_eq!(cpu_percent(100, 250, 1.0, 100), 150.0);
        // 50 ticks in 0.5 s @100 tps = 100%.
        assert_eq!(cpu_percent(0, 50, 0.5, 100), 100.0);
        // No progress, backwards counter (pid reuse), bad inputs.
        assert_eq!(cpu_percent(100, 100, 1.0, 100), 0.0);
        assert_eq!(cpu_percent(250, 100, 1.0, 100), 0.0);
        assert_eq!(cpu_percent(0, 100, 0.0, 100), 0.0);
        assert_eq!(cpu_percent(0, 100, 1.0, 0), 0.0);
        assert_eq!(cpu_percent(0, 100, -1.0, 100), 0.0);
    }

    #[test]
    fn cpu_percent_since_uses_procinfo() {
        let line_a = stat_line(900, "busy", 100, 100, 0x40_0000, 60, 40, 0, 1000, 10);
        let line_b = stat_line(900, "busy", 100, 100, 0x40_0000, 160, 140, 0, 1000, 10);
        let a = classify_from_texts(&line_a, Some(&status(EUID, None)), EUID, SESSION, 4096).unwrap();
        let b = classify_from_texts(&line_b, Some(&status(EUID, None)), EUID, SESSION, 4096).unwrap();
        assert_eq!(b.cpu_percent_since(&a, 2.0), cpu_percent(100, 300, 2.0, ticks_per_sec()));
    }

    #[test]
    fn scope_order_and_labels() {
        assert!(Scope::User < Scope::System && Scope::System < Scope::Kernel);
        assert_eq!(Scope::Kernel.as_str(), "Kernel");
        assert_eq!(Scope::ALL.len(), 3);
        assert_eq!(scope_for(Some(EUID), EUID, false), Scope::User);
        assert_eq!(scope_for(Some(0), EUID, true), Scope::Kernel); // kernel beats uid
        assert_eq!(scope_for(None, EUID, false), Scope::System);
    }

    #[test]
    fn legacy_bridge_map() {
        let mut m = HashMap::new();
        let info = classify_from_texts(USERAPP_STAT, Some(USERAPP_STATUS), EUID, SESSION, 4096).unwrap();
        m.insert(info.pid, info);
        let legacy = to_comm_ppid_map(&m);
        assert_eq!(legacy.get(&50908), Some(&("python3".to_string(), 50907)));
    }

    #[test]
    fn scan_current_finds_self_as_user() {
        // Live /proc check (mirrors platform.rs::processes_include_self).
        let snap = scan_current();
        let me = snap.get(&std::process::id()).expect("self in scan");
        assert_eq!(me.scope, Scope::User);
        assert_eq!(me.uid, Some(self_euid()));
        // kthreadd (pid 2) is a kernel thread on every Linux boot.
        if let Some(k) = snap.get(&2) {
            assert_eq!(k.scope, Scope::Kernel, "pid 2 = {:?}", k.comm);
        }
    }
}
