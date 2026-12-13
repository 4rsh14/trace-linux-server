//! Dependency-free HTTP monitor server (std only).
//!
//! Endpoints:
//! * `GET /` — dashboard page (`web_page.html`, embedded)
//! * `GET /api/state` — full [`StateView`] JSON snapshot (polled ~1 s)
//! * `GET /api/export` — JSONL of retained events (rows + firewall),
//!   byte-compatible with the GUI export format
//! * `POST /api/select` — body `{"pid": 1234}` follows a process
//!   (sets `tracing::SELECTED`); `{"pid": 0}` clears
//! * `GET /api/requests` — parsed HTTP exchanges (HAR / JSONL feed)
//! * `GET /healthz` — `ok`
//!
//! Each connection is handled on its own thread; requests are read
//! with a 5 s timeout. This is intentionally minimal — no TLS, no
//! auth: bind to localhost or a trusted interface only.

use crate::state::SharedState;
use crate::Entry;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

pub const PAGE: &str = include_str!("web_page.html");

/// Serve forever on `addr` (e.g. `127.0.0.1:8787`). Blocks.
pub fn serve(addr: &str, shared: SharedState) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    eprintln!("trace-linux-server: web monitor on http://{addr}/");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let shared = shared.clone();
                std::thread::spawn(move || {
                    let _ = handle(s, shared);
                });
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

fn handle(mut stream: TcpStream, shared: SharedState) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut buf = vec![0u8; 64 * 1024];
    let n = match stream.read(&mut buf) {
        Ok(0) => return Ok(()),
        Ok(n) => n,
        Err(e) => return Err(e),
    };
    let head_text = String::from_utf8_lossy(&buf[..n]).into_owned();
    let mut parts = head_text.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("");
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut rl = request_line.split_whitespace();
    let method = rl.next().unwrap_or("GET");
    let raw_path = rl.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    // Content-Length aware body completion for POSTs.
    let mut payload = body.to_string();
    let content_length: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while payload.len() < content_length {
        let mut more = vec![0u8; 8192];
        match stream.read(&mut more) {
            Ok(0) => break,
            Ok(m) => {
                payload.push_str(&String::from_utf8_lossy(&more[..m]));
            }
            Err(_) => break,
        }
    }

    let (status, ctype, resp_body) = route(method, path, &payload, &shared);
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(resp_body.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn route(
    method: &str,
    path: &str,
    payload: &str,
    shared: &SharedState,
) -> (u16, &'static str, String) {
    match (method, path) {
        ("GET", "/") => (200, "text/html; charset=utf-8", PAGE.to_string()),
        ("GET", "/healthz") => (200, "text/plain; charset=utf-8", "ok\n".into()),
        ("GET", "/api/state") => {
            let view = shared.read().map(|s| s.view());
            match view {
                Ok(v) => (
                    200,
                    "application/json; charset=utf-8",
                    serde_json::to_string(&v).unwrap_or_else(|_| "{}".into()),
                ),
                Err(_) => (500, "application/json", "{\"error\":\"state poisoned\"}".into()),
            }
        }
        ("GET", "/api/export") => match shared.read() {
            Ok(s) => {
                let mut all: Vec<&Entry> = Vec::with_capacity(s.rows.len() + s.fire.len());
                all.extend(s.rows.iter());
                all.extend(s.fire.iter());
                all.sort_by_key(|e| e.time);
                let mut out = String::with_capacity(all.len() * 160);
                for e in all {
                    out.push_str(&serde_json::to_string(e).unwrap_or_else(|_| "{}".into()));
                    out.push('\n');
                }
                (200, "application/json; charset=utf-8", out)
            }
            Err(_) => (500, "application/json", "{\"error\":\"state poisoned\"}".into()),
        },
        ("POST", "/api/select") => {
            let pid: Option<u32> = serde_json::from_str::<serde_json::Value>(payload)
                .ok()
                .and_then(|v| v.get("pid")?.as_u64())
                .and_then(|n| u32::try_from(n).ok());
            match pid {
                Some(pid) => {
                    crate::tracing::SELECTED.store(pid, Relaxed);
                    if let Ok(mut s) = shared.write() {
                        s.selected_pid = pid;
                    }
                    (
                        200,
                        "application/json; charset=utf-8",
                        format!("{{\"selected_pid\":{pid}}}"),
                    )
                }
                None => (
                    400,
                    "application/json",
                    "{\"error\":\"expected {\\\"pid\\\": <u32>}\"}".into(),
                ),
            }
        }
        ("GET", "/api/requests") => match shared.read() {
            Ok(s) => {
                let items: Vec<serde_json::Value> = s
                    .exchanges
                    .iter()
                    .map(|ex| {
                        serde_json::json!({
                            "method": ex.method,
                            "url": ex.url,
                            "status": ex.status,
                            "time": ex.time,
                            "duration": ex.duration,
                            "request": render_side(&ex.sides[0]),
                            "response": render_side(&ex.sides[1]),
                        })
                    })
                    .collect();
                (
                    200,
                    "application/json; charset=utf-8",
                    serde_json::to_string(&items).unwrap_or_else(|_| "[]".into()),
                )
            }
            Err(_) => (500, "application/json", "{\"error\":\"state poisoned\"}".into()),
        },
        _ => (
            404,
            "text/plain; charset=utf-8",
            format!("not found: {method} {path}\n"),
        ),
    }
}

fn render_side(msg: &crate::requests::Message) -> String {
    match msg.render(crate::requests::Format::Text) {
        Ok(s) => s,
        Err(note) => {
            if !msg.headers.is_empty() {
                msg.headers.clone()
            } else {
                note
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_has_no_external_assets() {
        // The dashboard must work offline on a bare findings server:
        // inline CSS/JS only, no CDN links.
        assert!(!PAGE.contains("https://cdn"), "page must not use CDN assets");
        assert!(PAGE.contains("/api/state"));
        assert!(PAGE.contains("<html"));
    }
}
