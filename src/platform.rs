//! Linux process/socket sampler (headless server version).
//!
//! The original sampled processes with the ToolHelp snapshot API and
//! established TCP sockets with `GetExtendedTcpTable` every 750 ms.
//! On Linux we read `/proc` directly (no root needed for process data
//! or for entries in `/proc/net/{tcp,tcp6}`), which preserves the same
//! diff-based semantics: a process that appears/disappears emits
//! Started/Exited, a socket tuple that appears/disappears emits
//! TCP opened/ended.
//!
//! Differences from the GUI build: no desktop helpers — `Notifier`
//! (notify-send), `choose_file`/`choose_log` (zenity) and `open_folder`
//! (xdg-open) assumed a desktop session and are removed. Alerts are
//! surfaced as events in the stream instead.

use crate::*;
use std::fs;

type Result<T> = std::result::Result<T, String>;
type Socket = (u32, String, String);

pub fn elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// PID -> (comm, ppid) from /proc, mirroring ToolHelp's PROCESSENTRY32W.
pub fn processes() -> Result<Processes> {
    let mut names = Processes::new();
    let rd = fs::read_dir("/proc").map_err(|e| e.to_string())?;
    for entry in rd.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let stat = match fs::read_to_string(entry.path().join("stat")) {
            Ok(s) => s,
            Err(_) => continue, // process exited mid-scan
        };
        // stat: pid (comm) state ppid ... — comm may contain spaces/parens.
        let Some(open) = stat.rfind('(') else { continue };
        let Some(close) = stat.rfind(')') else { continue };
        if close <= open {
            continue;
        }
        let comm = &stat[open + 1..close];
        let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        // rest[0] = state, rest[1] = ppid
        let ppid: u32 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        names.insert(pid, (comm.to_string(), ppid));
    }
    Ok(names)
}

fn parse_ip(hex: &str, v6: bool) -> String {
    if !v6 {
        let Ok(v) = u32::from_str_radix(hex, 16) else {
            return hex.into();
        };
        let b = v.to_le_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    } else {
        if hex.len() < 32 {
            return hex.into();
        }
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
        // /proc stores IPv6 as four little-endian 32-bit words.
        for w in 0..4 {
            bytes[w * 4..w * 4 + 4].reverse();
        }
        std::net::Ipv6Addr::from(bytes).to_string()
    }
}

fn parse_endpoint(ep: &str, v6: bool) -> String {
    match ep.split_once(':') {
        Some((ip, port)) => {
            let p = u16::from_str_radix(port, 16).unwrap_or(0);
            let ip = parse_ip(ip, v6);
            if v6 {
                format!("[{}]:{}", ip, p)
            } else {
                format!("{}:{}", ip, p)
            }
        }
        None => ep.into(),
    }
}

/// Established TCP connections: (pid, local, remote).
///
/// `pid` is resolved by scanning the process's fd symlinks for the
/// socket inode, exactly like the owner PID column of
/// TCP_TABLE_OWNER_PID_CONNECTIONS. Socket entries whose owner is
/// another user's process still appear with pid 0 and are skipped,
/// mirroring the Windows `pid != 0 && state == 5` check.
pub fn sockets() -> Result<HashSet<Socket>> {
    let mut rows = HashSet::new();
    let mut inode_owner: HashMap<u64, u32> = HashMap::new();
    for entry in fs::read_dir("/proc/self/fd").into_iter().flatten().flatten() {
        if let Ok(target) = fs::read_link(entry.path()) {
            let s = target.to_string_lossy();
            if let Some(inode) = s.strip_prefix("socket:[").and_then(|v| v.strip_suffix(']')) {
                if let Ok(n) = inode.parse::<u64>() {
                    inode_owner.insert(n, std::process::id());
                }
            }
        }
    }
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else { continue };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                let s = target.to_string_lossy();
                if let Some(inode) = s.strip_prefix("socket:[").and_then(|v| v.strip_suffix(']')) {
                    if let Ok(n) = inode.parse::<u64>() {
                        inode_owner.entry(n).or_insert(pid);
                    }
                }
            }
        }
    }

    for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            // st == 01 (TCP_ESTABLISHED)
            if f[3] != "01" {
                continue;
            }
            let Ok(inode) = f[9].parse::<u64>() else {
                continue;
            };
            let Some(&pid) = inode_owner.get(&inode) else {
                continue;
            };
            if pid == 0 {
                continue;
            }
            rows.insert((
                pid,
                parse_endpoint(f[1], v6),
                parse_endpoint(f[2], v6),
            ));
        }
    }
    Ok(rows)
}

pub fn watch(tx: Sender<Msg>) {
    let mut old = Processes::new();
    let mut previous: HashSet<Socket> = HashSet::new();
    let mut first = true;
    loop {
        let names = match processes() {
            Ok(n) => n,
            Err(e) => {
                let _ = tx.send(Msg::Status(1, format!("Process error {e}")));
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        if tx.send(Msg::Snapshot(names.clone())).is_err() {
            break;
        }
        let emit = |e| {
            let _ = tx.send(Msg::Event(e));
        };
        if !old.is_empty() {
            for (&pid, (name, parent)) in &names {
                if old.get(&pid) != names.get(&pid) {
                    let owner = names.get(parent).map(|p| p.0.as_str()).unwrap_or("Unknown");
                    emit(Entry::new(
                        "Process",
                        name,
                        pid,
                        "Started",
                        format!("Parent: {} ({})", owner, parent),
                        "Observed",
                    ));
                    if *parent != 0 {
                        emit(Entry::new(
                            "Process",
                            owner,
                            *parent,
                            "Child started",
                            format!("{} ({})", name, pid),
                            "Observed",
                        ));
                    }
                }
            }
            for (&pid, (name, _)) in &old {
                if !names.contains_key(&pid) {
                    emit(Entry::new(
                        "Process",
                        name,
                        pid,
                        "Exited",
                        name.clone(),
                        "Observed",
                    ));
                }
            }
        }
        match sockets() {
            Ok(current) => {
                for (new, set, table) in [
                    (true, current.difference(&previous), &names),
                    (false, previous.difference(&current), &old),
                ] {
                    for (pid, local, remote) in set {
                        let mut e = Entry::new(
                            "Network",
                            table.get(pid).map(|p| p.0.as_str()).unwrap_or("Unknown"),
                            *pid,
                            if !new {
                                "TCP ended"
                            } else if first {
                                "TCP active"
                            } else {
                                "TCP opened"
                            },
                            remote.clone(),
                            "Observed",
                        );
                        e.detail = format!(
                            "Local endpoint: {}\nRemote endpoint: {}\nSource: /proc/net/tcp sampling (750 ms)",
                            local, remote
                        );
                        emit(e);
                    }
                }
                previous = current;
                first = false;
                let _ = tx.send(Msg::Status(1, "TCP + processes".into()));
            }
            Err(e) => {
                let _ = tx.send(Msg::Status(1, format!("TCP error {e}")));
            }
        }
        old = names;
        thread::sleep(Duration::from_millis(750));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_include_self() {
        let names = processes().unwrap();
        assert!(names.contains_key(&std::process::id()));
    }

    #[test]
    fn loopback_owner() {
        use std::net::{TcpListener, TcpStream};
        let server = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = server.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (_socket, _) = server.accept().unwrap();
        let rows = sockets().unwrap();
        assert!(rows.contains(&(
            std::process::id(),
            client.local_addr().unwrap().to_string(),
            addr.to_string()
        )));
    }
}
