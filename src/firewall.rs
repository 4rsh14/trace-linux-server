//! Linux replacement for the Windows Firewall event channel.
//!
//! Windows delivered structured rule operations through
//! `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`
//! with a modifying application and record ID. Linux has no such
//! channel, so we poll `nft list ruleset -j` (nftables JSON) and diff
//! successive snapshots: every handle that appears is a Rule added,
//! every one that disappears is a Rule deleted, and a changed handle
//! is a Rule modified. Requires read access to the nftables ruleset
//! (root or CAP_NET_ADMIN); without it we report "Firewall offline"
//! and retry, exactly like the original's EvtSubscribe retry loop.

use crate::*;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;

pub static ALERTS: AtomicBool = AtomicBool::new(true);

type RuleKey = String;

#[derive(Clone)]
struct RuleInfo {
    table: String,
    chain: String,
    op: String,
    detail: String,
}

fn expr_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Array(a) => a.iter().map(expr_str).collect::<Vec<_>>().join(" "),
        Value::Object(o) => o
            .iter()
            .map(|(_k, val)| expr_str(val))
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

fn parse_ruleset(text: &str) -> Result<HashMap<RuleKey, RuleInfo>, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut rules: HashMap<RuleKey, RuleInfo> = HashMap::new();
    let Some(items) = doc["nftables"].as_array() else {
        return Ok(rules);
    };
    let mut table = String::new();
    let mut chain = String::new();
    for item in items {
        if let Some(t) = item.get("table") {
            table = t["name"].as_str().unwrap_or("").to_string();
            if let Some(family) = t["family"].as_str() {
                if !family.is_empty() {
                    table = format!("{}:{}", family, table);
                }
            }
            chain.clear();
        } else if let Some(c) = item.get("chain") {
            chain = c["name"].as_str().unwrap_or("").to_string();
        } else if let Some(r) = item.get("rule") {
            let handle = r["handle"].as_u64().unwrap_or(0);
            let key = format!("{}>{}:{}", table, chain, handle);
            let expr = r["expr"].as_array().cloned().unwrap_or_default();
            let mut verdict = String::new();
            let mut matches: Vec<String> = Vec::new();
            for e in &expr {
                if let Some(obj) = e.as_object() {
                    for (k, v) in obj {
                        match k.as_str() {
                            "counter" | "limit" => {}
                            "accept" | "drop" | "reject" | "return" | "jump" | "goto" => {
                                verdict = format!("{} {}", verdict, k).trim().to_string();
                                if k == "jump" || k == "goto" {
                                    verdict.push(' ');
                                    verdict.push_str(v["target"].as_str().unwrap_or(""));
                                }
                            }
                            _ => matches.push(format!("{} {}", k, expr_str(v))),
                        }
                    }
                }
            }
            let mut detail = format!("Table {table}\nChain {chain}\nHandle {handle}");
            if !matches.is_empty() {
                detail.push_str(&format!("\nMatch: {}", matches.join(", ")));
            }
            if !verdict.is_empty() {
                detail.push_str(&format!("\nVerdict: {verdict}"));
            }
            let target = format!("{} > {} #{}", table, chain, handle);
            rules.insert(
                key,
                RuleInfo {
                    table: table.clone(),
                    chain: chain.clone(),
                    op: target.clone(),
                    detail: format!("{}\nKey: {}", detail, target),
                },
            );
        }
    }
    Ok(rules)
}

fn snapshot() -> Result<HashMap<RuleKey, RuleInfo>, String> {
    let out = std::process::Command::new("nft")
        .args(["-j", "list", "ruleset"])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ruleset(&text)
}

pub fn history() -> Vec<Entry> {
    // No historical channel on Linux: the first snapshot becomes the
    // baseline. The original preloaded 120 Windows events; here the
    // live diff starts after this snapshot is taken.
    let _ = snapshot();
    Vec::new()
}

fn emit(tx: &Sender<Msg>, info: &RuleInfo, op: &str, alert: bool) {
    let mut e = Entry::new("Firewall", "nftables", 0, op, info.op.clone(), "Recorded");
    e.detail = info.detail.clone();
    e.alert = alert;
    let _ = tx.send(Msg::Event(e));
}

/// Mirrors `firewall::listen`: a retrying subscription loop. The UI
/// shows "Firewall live" while diffing succeeds and
/// "Firewall offline (<error>) • retrying" otherwise.
pub fn listen(tx: Sender<Msg>) {
    let mut prev: Option<HashMap<RuleKey, RuleInfo>> = None;
    loop {
        match snapshot() {
            Ok(current) => {
                let _ = tx.send(Msg::Status(0, "Firewall live".into()));
                if let Some(old) = &prev {
                    let old_keys: HashSet<&RuleKey> = old.keys().collect();
                    let new_keys: HashSet<&RuleKey> = current.keys().collect();
                    for key in new_keys.difference(&old_keys) {
                        let info = &current[*key];
                        emit(&tx, info, "Rule added", true);
                        // Headless: no desktop notification. The Entry
                        // carries alert=true into the event stream.
                    }
                    for key in old_keys.difference(&new_keys) {
                        let info = &old[*key];
                        emit(&tx, info, "Rule deleted", true);
                    }
                    for key in new_keys.intersection(&old_keys) {
                        if current[*key].detail != old[*key].detail {
                            let info = &current[*key];
                            emit(&tx, info, "Rule modified", true);
                        }
                    }
                } else {
                    // First successful snapshot: baseline only, like the
                    // original which loaded history without alerting.
                }
                prev = Some(current);
            }
            Err(e) => {
                let short = e.lines().next().unwrap_or("nft unavailable").to_string();
                let _ = tx.send(Msg::Status(
                    0,
                    format!("Firewall offline ({}) • retrying", short),
                ));
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{"nftables":[
        {"metainfo":{"version":"1.0.9"}},
        {"table":{"family":"inet","name":"filter","handle":1}},
        {"chain":{"family":"inet","name":"input","handle":2,"type":"filter","hook":"input","prio":0,"policy":"accept"}},
        {"rule":{"family":"inet","table":"filter","chain":"input","handle":7,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}},
        {"chain":{"family":"inet","name":"forward","handle":3,"type":"filter","hook":"forward","prio":0,"policy":"drop"}},
        {"rule":{"family":"inet","table":"filter","chain":"forward","handle":9,"expr":[{"counter":{"packets":10,"bytes":840}},{"drop":null}]}}
    ]}"#;

    #[test]
    fn parses_rules_and_verdicts() {
        let rules = parse_ruleset(SAMPLE).unwrap();
        assert_eq!(rules.len(), 2);
        let ssh = rules.values().find(|r| r.detail.contains("Handle 7")).unwrap();
        assert!(ssh.detail.contains("accept"), "{}", ssh.detail);
        assert!(ssh.op.contains("input"));
    }
}
