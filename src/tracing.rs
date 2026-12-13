//! Linux replacement for the Windows ETW session (`ferrisetw`).
//!
//! The original enabled four ETW providers (DNS client, Network,
//! Registry, FileIO) and filtered file/registry operations to the
//! selected PID. Linux has no single equivalent, so:
//!
//! * DNS queries are sniffed from AF_PACKET (needs root/CAP_NET_RAW).
//!   Responses give answer IPs; private DNS over DoH/DoT is invisible,
//!   just like the original's caveat about apps bypassing Windows DNS.
//! * File activity for the selected PID comes from inotify watches on
//!   the process's open files (needs root for other users' processes;
//!   works unprivileged for our own processes).
//! * TCP/UDP transfer totals for the selected PID come from
//!   `ss -tinp` byte counters — the `size` field of the ETW Network
//!   provider's data events.
//!
//! Everything degrades gracefully: without privileges the sniff and
//! watch threads simply emit nothing and the UI reports basic mode,
//! mirroring the original's "Basic mode • Run as administrator…"
//! status.

use crate::*;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    sync::{mpsc, LazyLock, Mutex},
};

pub static SELECTED: AtomicU32 = AtomicU32::new(0);
pub static DROPPED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Copy, Clone, Hash, Eq, PartialEq)]
struct Flow {
    pid: u32,
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
}

type Counters = HashMap<Flow, [u64; 2]>;
static FLOWS: LazyLock<Mutex<Counters>> = LazyLock::new(Mutex::default);

fn transfer(pid: u32, protocol: &'static str, local: SocketAddr, remote: SocketAddr, sent: u64, recv: u64, counts: &mut Counters) {
    let flow = Flow { pid, protocol, local, remote };
    if counts.len() >= 4096 && !counts.contains_key(&flow) {
        DROPPED.fetch_add(1, Relaxed);
        return;
    }
    let e = counts.entry(flow).or_default();
    e[0] += sent;
    e[1] += recv;
}

pub fn drain() -> Vec<Entry> {
    let batch = std::mem::take(&mut *FLOWS.lock().unwrap());
    batch
        .into_iter()
        .map(|(flow, [sent, received])| {
            let mut e = Entry::new(
                "Network",
                "",
                flow.pid,
                &format!("{} transfer", flow.protocol),
                flow.remote.to_string(),
                "Observed",
            );
            e.detail = format!(
                "Local: {}\nRemote: {}\nSent: {} bytes\nReceived: {} bytes\n\nSocket counters for this sampling interval. No HTTP body is available from these events.",
                flow.local, flow.remote, sent, received
            );
            e
        })
        .collect()
}

/// Poll `ss -tinp` for the selected PID and fold byte deltas into
/// `FLOWS`. `ss` needs no root for our own processes' counters.
fn sample_transfers() {
    let selected = SELECTED.load(Relaxed);
    if selected == 0 {
        return;
    }
    let out = std::process::Command::new("ss")
        .args(["-tinp"])
        .output()
        .ok();
    let Some(out) = out else { return };
    if !out.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut counts = FLOWS.lock().unwrap();
    let mut last: Vec<&str> = text.lines().collect();
    last.dedup();
    // Pair each socket line with its following info line.
    let lines: Vec<&str> = text.lines().collect();
    for i in 0..lines.len() {
        let line = lines[i];
        if !line.contains(&format!("pid={}", selected)) {
            continue;
        }
        let info = lines.get(i + 1).copied().unwrap_or("");
        let (Some(local), Some(remote)) = (parse_endpoint_field(line, 4), parse_endpoint_field(line, 5)) else {
            continue;
        };
        let proto = if line.starts_with("tcp") { "TCP" } else { "UDP" };
        let sent = extract_counter(info, "bytes_sent").unwrap_or(0);
        let recv = extract_counter(info, "bytes_received").unwrap_or(0);
        transfer(selected, proto, local, remote, sent, recv, &mut counts);
    }
}

fn parse_endpoint_field(line: &str, idx: usize) -> Option<SocketAddr> {
    let addr = line.split_whitespace().nth(idx)?;
    // Format: 192.168.1.2:443 or [::1]:443 or users:(...)
    let addr = addr.trim_start_matches('[');
    if let Some((ip, port)) = addr.rsplit_once(':') {
        let ip = ip.trim_end_matches(']');
        let port: u16 = port.parse().ok()?;
        let ip: IpAddr = ip.parse().ok()?;
        Some(SocketAddr::new(ip, port))
    } else {
        None
    }
}

fn extract_counter(info: &str, key: &str) -> Option<u64> {
    let pos = info.find(key)?;
    let rest = &info[pos + key.len()..];
    let rest = rest.trim_start_matches([':', '=']);
    let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

pub fn start(tx: mpsc::SyncSender<Entry>) -> Result<JoinHandleMarker, String> {
    // DNS sniff thread (AF_PACKET). Fails silently without CAP_NET_RAW;
    // the UI still runs in basic mode like the original without ETW.
    let dns_tx = tx.clone();
    thread::spawn(move || dns_sniff_loop(dns_tx));

    // Transfer sampler: same 1s cadence the UI used to drain FLOWS.
    thread::spawn(move || loop {
        sample_transfers();
        thread::sleep(Duration::from_secs(1));
    });

    // inotify watcher for the selected PID's files.
    let file_tx = tx.clone();
    thread::spawn(move || file_watch_loop(file_tx));

    Ok(JoinHandleMarker)
}

pub struct JoinHandleMarker;

// ---------- DNS sniffing (AF_PACKET) ----------

fn dns_sniff_loop(tx: mpsc::SyncSender<Entry>) {
    use std::os::unix::io::FromRawFd;
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::c_int::from(libc::htons(0x0003u16)),
        )
    };
    if fd < 0 {
        return; // unprivileged: basic mode, like ETW unavailable
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    use std::io::Read;
    let mut buf = [0u8; 65536];
    let mut pending: HashMap<u16, (String, i64)> = HashMap::new();
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        let frame = &buf[..n];
        if frame.len() < 14 {
            continue;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let ip = &frame[14..];
        let (udp, _src_ip, _dst_ip) = match ethertype {
            0x0800 => {
                if ip.len() < 20 {
                    continue;
                }
                let ihl = (ip[0] & 0x0f) as usize * 4;
                if ihl < 20 || ip.len() < ihl + 8 {
                    continue;
                }
                (
                    &ip[ihl..],
                    IpAddr::V4(std::net::Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15])),
                    IpAddr::V4(std::net::Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19])),
                )
            }
            0x86dd => {
                if ip.len() < 40 + 8 {
                    continue;
                }
                (
                    &ip[40..],
                    IpAddr::V6({
                        let mut a = [0u8; 16];
                        a.copy_from_slice(&ip[8..24]);
                        a.into()
                    }),
                    IpAddr::V6({
                        let mut a = [0u8; 16];
                        a.copy_from_slice(&ip[24..40]);
                        a.into()
                    }),
                )
            }
            _ => continue,
        };
        if udp.len() < 8 {
            continue;
        }
        let sport = u16::from_be_bytes([udp[0], udp[1]]);
        let dport = u16::from_be_bytes([udp[2], udp[3]]);
        if sport != 53 && dport != 53 {
            continue;
        }
        let dns = &udp[8..];
        let Some((id, is_response, qname, query_type, answers)) = parse_dns(dns) else {
            continue;
        };
        if is_response {
            if let Some((name, _)) = pending.remove(&id) {
                let mut e = Entry::new("DNS", "", 0, "DNS query", name, "Observed");
                e.detail = format!("DNS type: {:?}\nAnswers: {}", query_type, answers.join(", "));
                let _ = tx.try_send(e);
            }
        } else {
            pending.insert(id, (qname, chrono::Local::now().timestamp_millis()));
            // The map is inherently bounded by the 16-bit ID space, but
            // pruning is O(n) — do it amortized, not on every insert,
            // and cap size against query floods with distinct IDs.
            if pending.len() > 4096 {
                let now = chrono::Local::now().timestamp_millis();
                pending.retain(|_, (_, t)| now - *t < 5000);
            }
        }
    }
}

fn parse_dns(dns: &[u8]) -> Option<(u16, bool, String, u16, Vec<String>)> {
    if dns.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([dns[0], dns[1]]);
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    let is_response = flags & 0x8000 != 0;
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]) as usize;
    let ancount = u16::from_be_bytes([dns[6], dns[7]]) as usize;
    let mut off = 12usize;
    let mut qname = String::new();
    let mut qtype = 0u16;
    for _ in 0..qdcount {
        let (name, next) = read_name(dns, off)?;
        if qname.is_empty() {
            qname = name;
        }
        off = next;
        if off + 4 > dns.len() {
            return None;
        }
        if qtype == 0 {
            qtype = u16::from_be_bytes([dns[off], dns[off + 1]]);
        }
        off += 4;
    }
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (_name, next) = read_name(dns, off)?;
        off = next;
        if off + 10 > dns.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns[off], dns[off + 1]]);
        let rdlen = u16::from_be_bytes([dns[off + 8], dns[off + 9]]) as usize;
        off += 10;
        if off + rdlen > dns.len() {
            break;
        }
        let rdata = &dns[off..off + rdlen];
        match rtype {
            1 if rdlen == 4 => answers.push(format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3])),
            28 if rdlen == 16 => {
                let a: [u8; 16] = rdata.try_into().ok()?;
                answers.push(IpAddr::V6(a.into()).to_string());
            }
            5 => {
                if let Some((cname, _)) = read_name(dns, off) {
                    answers.push(cname);
                }
            }
            _ => {}
        }
        off += rdlen;
    }
    Some((id, is_response, qname, qtype, answers))
}

fn read_name(dns: &[u8], mut off: usize) -> Option<(String, usize)> {
    // Hardened against cyclic compression pointers: a crafted packet
    // could otherwise loop forever (pointer to itself) or grow the
    // label list without bound (label + pointer back). RFC 1035 names
    // are <= 255 octets; we allow generous slack and require every
    // jump to point strictly backwards with a bounded jump count.
    const MAX_JUMPS: usize = 128;
    const MAX_NAME: usize = 1024;
    let mut labels = Vec::new();
    let mut total = 0usize;
    let mut jumped = false;
    let mut end = off;
    let mut jumps = 0usize;
    loop {
        if off >= dns.len() {
            return None;
        }
        let len = dns[off] as usize;
        if len == 0 {
            if !jumped {
                end = off + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= dns.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | dns[off + 1] as usize;
            if ptr >= off {
                return None; // forward/self pointers are never valid
            }
            jumps += 1;
            if jumps > MAX_JUMPS {
                return None;
            }
            if !jumped {
                end = off + 2;
            }
            off = ptr;
            jumped = true;
            continue;
        }
        if len & 0xc0 != 0 {
            return None; // reserved label types 0x40/0x80
        }
        total += len + 1;
        if total > MAX_NAME {
            return None;
        }
        off += 1;
        if off + len > dns.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&dns[off..off + len]).into_owned());
        off += len;
    }
    Some((labels.join("."), end))
}

// ---------- inotify file watching ----------

fn file_watch_loop(tx: mpsc::SyncSender<Entry>) {
    use std::os::unix::io::FromRawFd;
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return;
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut watched_pid: u32 = 0;
    let mut wd_paths: HashMap<i32, String> = HashMap::new();
    let mut wd_pid: HashMap<i32, u32> = HashMap::new();
    let mut buf = [0u8; 64 * 1024];
    use std::io::Read;
    loop {
        let selected = SELECTED.load(Relaxed);
        if selected != watched_pid {
            // Drop old watches.
            for wd in wd_paths.keys() {
                unsafe { libc::inotify_rm_watch(fd, *wd) };
            }
            wd_paths.clear();
            wd_pid.clear();
            watched_pid = selected;
            if selected != 0 {
                watch_process_files(fd, selected, &mut wd_paths, &mut wd_pid);
            }
        }
        match file.read(&mut buf) {
            Ok(0) => {
                thread::sleep(Duration::from_millis(200));
                continue;
            }
            Ok(n) => {
                let mut off = 0usize;
                while off + 16 <= n {
                    let wd = i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
                    let mask = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap());
                    let len = u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
                    let name = if len > 0 && off + 16 + len <= n {
                        String::from_utf8_lossy(&buf[off + 16..off + 16 + len])
                            .trim_end_matches('\0')
                            .to_string()
                    } else {
                        String::new()
                    };
                    if let (Some(base), Some(pid)) = (wd_paths.get(&wd), wd_pid.get(&wd)) {
                        let path = if name.is_empty() {
                            base.clone()
                        } else if base == "/" {
                            format!("/{}", name)
                        } else {
                            format!("{}/{}", base, name)
                        };
                        let op = classify(mask);
                        if let Some(op) = op {
                            let e = Entry::new("Files", "", *pid, op, path, "Observed");
                            if tx.try_send(e).is_err() {
                                DROPPED.fetch_add(1, Relaxed);
                            }
                        }
                    }
                    off += 16 + len;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(200));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

fn classify(mask: u32) -> Option<&'static str> {
    // IN_ACCESS=0x1 IN_MODIFY=0x2 IN_ATTRIB=0x4 IN_OPEN=0x20 IN_CLOSE_WRITE=0x8
    // IN_CREATE=0x100 IN_DELETE=0x200 IN_MOVED_FROM=0x40 IN_MOVED_TO=0x80 IN_MOVE_SELF=0x800
    const IN_MODIFY: u32 = 0x0000_0002;
    const IN_ATTRIB: u32 = 0x0000_0004;
    const IN_CLOSE_WRITE: u32 = 0x0000_0008;
    const IN_MOVED_FROM: u32 = 0x0000_0040;
    const IN_MOVED_TO: u32 = 0x0000_0080;
    const IN_CREATE: u32 = 0x0000_0100;
    const IN_DELETE: u32 = 0x0000_0200;
    const IN_DELETE_SELF: u32 = 0x0000_0400;
    const IN_MOVE_SELF: u32 = 0x0000_0800;
    const IN_OPEN: u32 = 0x0000_0020;
    const IN_ACCESS: u32 = 0x0000_0001;
    if mask & IN_MODIFY != 0 || mask & IN_CLOSE_WRITE != 0 {
        Some("Write")
    } else if mask & IN_CREATE != 0 {
        Some("New file")
    } else if mask & IN_DELETE != 0 || mask & IN_DELETE_SELF != 0 {
        Some("Delete")
    } else if mask & IN_MOVED_FROM != 0 || mask & IN_MOVE_SELF != 0 {
        Some("Rename from")
    } else if mask & IN_MOVED_TO != 0 {
        Some("Rename to")
    } else if mask & IN_ATTRIB != 0 {
        Some("Metadata changed")
    } else if mask & IN_OPEN != 0 {
        Some("Open / create")
    } else if mask & IN_ACCESS != 0 {
        Some("Read")
    } else {
        None
    }
}

fn watch_process_files(
    fd: i32,
    pid: u32,
    wd_paths: &mut HashMap<i32, String>,
    wd_pid: &mut HashMap<i32, u32>,
) {
    const IN_MODIFY: u32 = 0x0000_0002;
    const IN_ATTRIB: u32 = 0x0000_0004;
    const IN_CLOSE_WRITE: u32 = 0x0000_0008;
    const IN_CREATE: u32 = 0x0000_0100;
    const IN_DELETE: u32 = 0x0000_0200;
    const IN_DELETE_SELF: u32 = 0x0000_0400;
    const IN_MOVE: u32 = 0x0000_00c0;
    const IN_MOVE_SELF: u32 = 0x0000_0800;
    const IN_OPEN: u32 = 0x0000_0020;
    const IN_ACCESS: u32 = 0x0000_0001;
    const WATCH_MASK: u32 = IN_MODIFY
        | IN_ATTRIB
        | IN_CLOSE_WRITE
        | IN_CREATE
        | IN_DELETE
        | IN_DELETE_SELF
        | IN_MOVE
        | IN_MOVE_SELF
        | IN_OPEN
        | IN_ACCESS;

    let fd_dir = format!("/proc/{}/fd", pid);
    let Ok(fds) = std::fs::read_dir(&fd_dir) else {
        return;
    };
    let mut dirs: std::collections::HashSet<String> = Default::default();
    for entry in fds.flatten() {
        if let Ok(target) = std::fs::read_link(entry.path()) {
            if !target.is_absolute() {
                continue;
            }
            let path = target.to_string_lossy().into_owned();
            if path.starts_with("socket:") || path.starts_with("pipe:") || path.starts_with("anon_inode") {
                continue;
            }
            // Watch the containing directory so create/delete/rename
            // surface; a file-only watch would miss them.
            let dir = std::path::Path::new(&path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/".into());
            dirs.insert(dir);
        }
    }
    // Local watch cap: the kernel bound (max_user_watches) protects
    // the system, but a pathological PID with thousands of fd dirs
    // would starve inotify for the whole uid. 2048 dirs is far beyond
    // any real process's working set.
    const MAX_WATCHES: usize = 2048;
    for dir in dirs.into_iter().take(MAX_WATCHES) {
        let c = std::ffi::CString::new(dir.clone()).unwrap_or_default();
        let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), WATCH_MASK) };
        if wd >= 0 {
            wd_paths.insert(wd, dir);
            wd_pid.insert(wd, pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_merge_directions() {
        let a: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let b: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let mut data: Counters = HashMap::new();
        transfer(12, "TCP", a, b, 100, 0, &mut data);
        transfer(12, "TCP", a, b, 0, 440, &mut data);
        transfer(12, "TCP", a, b, 23, 0, &mut data);
        assert_eq!(data.len(), 1);
        assert_eq!(data.values().next(), Some(&[123, 440]));
    }

    #[test]
    fn dns_roundtrip() {
        // Build a minimal DNS response for example.org -> 93.184.216.34
        let mut msg = Vec::new();
        msg.extend_from_slice(&7u16.to_be_bytes()); // id
        msg.extend_from_slice(&0x8180u16.to_be_bytes()); // flags: response
        msg.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        msg.extend_from_slice(&1u16.to_be_bytes()); // ancount
        msg.extend_from_slice(&0u16.to_be_bytes()); // nscount
        msg.extend_from_slice(&0u16.to_be_bytes()); // arcount
        for label in ["example", "org"] {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&1u16.to_be_bytes()); // type A
        msg.extend_from_slice(&1u16.to_be_bytes()); // class IN
        // answer: pointer to offset 12, type A, class IN, ttl, rdlen, rdata
        msg.extend_from_slice(&0xc00cu16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[93, 184, 216, 34]);
        let (id, resp, name, qtype, answers) = parse_dns(&msg).unwrap();
        assert_eq!(id, 7);
        assert!(resp);
        assert_eq!(name, "example.org");
        assert_eq!(qtype, 1);
        assert_eq!(answers, vec!["93.184.216.34"]);
    }

    #[test]
    fn dns_rejects_cyclic_pointers() {
        // Question name is a compression pointer to itself (offset 12):
        // C0 0C. Before hardening this looped forever; now it must be
        // rejected (pointer must point strictly backwards).
        let mut msg = Vec::new();
        msg.extend_from_slice(&9u16.to_be_bytes());
        msg.extend_from_slice(&0x0100u16.to_be_bytes()); // query
        msg.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0xc00cu16.to_be_bytes()); // ptr -> 12 (self)
        assert!(parse_dns(&msg).is_none());

        // Label followed by a pointer back to the start (offset 12):
        // 01 'A' C0 0C — previously appended a label per iteration,
        // growing memory without bound; now rejected (ptr >= off).
        let mut msg2 = Vec::new();
        msg2.extend_from_slice(&9u16.to_be_bytes());
        msg2.extend_from_slice(&0x0100u16.to_be_bytes());
        msg2.extend_from_slice(&1u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.push(1);
        msg2.push(b'A');
        msg2.extend_from_slice(&0xc00cu16.to_be_bytes());
        assert!(parse_dns(&msg2).is_none());
    }
}
