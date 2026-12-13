//! GPU usage, btop-style. Vendors are tried in order, all
//! unprivileged and distro-agnostic:
//!
//! 1. NVIDIA via `nvidia-smi` (util, VRAM, temperature, power,
//!    per-process VRAM) — the original path, unchanged.
//! 2. AMD via `/sys/class/drm/card*/device/` sysfs
//!    (`gpu_busy_percent`, `mem_info_vram_used`/`_total`, hwmon
//!    `temp*_input`/`power1_average`), with a `rocm-smi --json`
//!    fallback when no AMD sysfs card yields data.
//! 3. Intel via the same sysfs files where the driver exposes them
//!    (`gpu_busy_percent` or `gt0/gpu_busy_percent`, `mem_info_*`).
//!
//! Everything is best-effort: unreadable files degrade to 0.0 and a
//! vendor with no readable metric stays silent, so the UI only shows
//! a panel when we actually have data — same graceful degradation as
//! the rest of the app.
//!
//! Limitations: `util_mem`, per-process VRAM and (usually) `power_w`
//! are NVIDIA-only; AMD power comes from hwmon `power1_average` when
//! present. Intel sysfs needs a kernel exposing `gpu_busy_percent`;
//! `intel_gpu_top` is not driven here because it needs privileges and
//! a streaming read, which does not fit the 2 s poll loop.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Clone, Debug, Default)]
pub struct GpuInfo {
    pub name: String,
    pub util_gpu: f32,
    pub util_mem: f32,
    pub vram_used_mib: f32,
    pub vram_total_mib: f32,
    pub temp_c: f32,
    pub power_w: f32,
    /// (pid, process name, VRAM MiB) sorted by memory desc.
    pub processes: Vec<(u32, String, f32)>,
}

impl GpuInfo {
    pub fn present(&self) -> bool {
        !self.name.is_empty()
    }
}

fn parse_f(s: &str) -> f32 {
    s.trim().parse().unwrap_or(0.0)
}

/// PCI vendor of a DRAM card, from
/// `/sys/class/drm/card*/device/vendor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Vendor {
    Nvidia,
    Amd,
    Intel,
}

impl Vendor {
    fn fallback_name(self) -> &'static str {
        match self {
            Vendor::Nvidia => "NVIDIA GPU",
            Vendor::Amd => "AMD GPU",
            Vendor::Intel => "Intel GPU",
        }
    }
}

/// Parse a sysfs `vendor` file's contents (`0x10de`/`0x1002`/`0x8086`).
fn parse_vendor(s: &str) -> Option<Vendor> {
    let t = s.trim();
    let hex = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    match u32::from_str_radix(hex, 16).ok()? {
        0x10de => Some(Vendor::Nvidia),
        0x1002 => Some(Vendor::Amd),
        0x8086 => Some(Vendor::Intel),
        _ => None,
    }
}

fn parse_percent(s: &str) -> Option<f32> {
    s.trim().parse::<f32>().ok().filter(|v| v.is_finite())
}

/// hwmon millidegree Celsius -> Celsius.
fn parse_millidegree(s: &str) -> Option<f32> {
    s.trim().parse::<f32>().ok().map(|v| v / 1000.0)
}

/// Amdgpu `mem_info_vram_*` bytes -> MiB.
fn parse_bytes_mib(s: &str) -> Option<f32> {
    s.trim()
        .parse::<f64>()
        .ok()
        .map(|b| (b / 1_048_576.0) as f32)
}

/// hwmon microwatts -> watts.
fn parse_power_uw(s: &str) -> Option<f32> {
    s.trim()
        .parse::<f64>()
        .ok()
        .map(|w| (w / 1_000_000.0) as f32)
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

fn read_metric(device_dir: &Path, rel: &str, parse: fn(&str) -> Option<f32>) -> Option<f32> {
    read_trimmed(&device_dir.join(rel)).and_then(|s| parse(&s))
}

fn hwmon_dirs(device_dir: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = match std::fs::read_dir(device_dir.join("hwmon")) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect(),
        Err(_) => Vec::new(),
    };
    dirs.sort();
    dirs
}

/// First readable hwmon file among `names`, searching hwmon dirs in
/// sorted order.
fn hwmon_file(device_dir: &Path, names: &[&str]) -> Option<String> {
    for dir in hwmon_dirs(device_dir) {
        for name in names {
            if let Some(s) = read_trimmed(&dir.join(name)) {
                return Some(s);
            }
        }
    }
    None
}

fn read_hwmon_temp(device_dir: &Path) -> Option<f32> {
    if let Some(v) = hwmon_file(device_dir, &["temp1_input"]).and_then(|s| parse_millidegree(&s)) {
        return Some(v);
    }
    // Fall back to any other temp*_input (temp2/3 = junction/mem on AMD).
    for dir in hwmon_dirs(device_dir) {
        let mut temps: Vec<PathBuf> = match std::fs::read_dir(&dir) {
            Ok(rd) => rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("temp") && n.ends_with("_input"))
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        temps.sort();
        for t in temps {
            if let Some(v) = read_trimmed(&t).and_then(|s| parse_millidegree(&s)) {
                return Some(v);
            }
        }
    }
    None
}

/// Build a `GpuInfo` from one DRM card's `device` directory.
/// Returns `None` when no metric is readable (vendor stays silent
/// rather than showing a misleading all-zero panel).
fn read_sysfs_card(device_dir: &Path, vendor: Vendor) -> Option<GpuInfo> {
    let util = read_metric(device_dir, "gpu_busy_percent", parse_percent)
        .or_else(|| read_metric(device_dir, "gt0/gpu_busy_percent", parse_percent));
    let vram_used = read_metric(device_dir, "mem_info_vram_used", parse_bytes_mib);
    let vram_total = read_metric(device_dir, "mem_info_vram_total", parse_bytes_mib);
    let temp = read_hwmon_temp(device_dir);
    let power = hwmon_file(device_dir, &["power1_average"]).and_then(|s| parse_power_uw(&s));
    if util.is_none()
        && vram_used.is_none()
        && vram_total.is_none()
        && temp.is_none()
        && power.is_none()
    {
        return None;
    }
    let name = ["product_name", "label"]
        .iter()
        .filter_map(|f| read_trimmed(&device_dir.join(f)))
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| vendor.fallback_name().to_string());
    Some(GpuInfo {
        name,
        util_gpu: util.unwrap_or(0.0),
        util_mem: 0.0,
        vram_used_mib: vram_used.unwrap_or(0.0),
        vram_total_mib: vram_total.unwrap_or(0.0),
        temp_c: temp.unwrap_or(0.0),
        power_w: power.unwrap_or(0.0),
        processes: Vec::new(),
    })
}

/// `card12` -> `Some(12)`; connectors (`card1-HDMI-A-1`), render
/// nodes (`renderD128`) and anything else -> `None`.
fn card_index(name: &str) -> Option<u32> {
    let n = name.strip_prefix("card")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

/// All `device` dirs under `drm_root` whose PCI vendor matches
/// `want`, lowest card index first.
fn find_sysfs_cards(drm_root: &Path, want: Vendor) -> Vec<PathBuf> {
    let mut cards: Vec<(u32, PathBuf)> = Vec::new();
    let rd = match std::fs::read_dir(drm_root) {
        Ok(rd) => rd,
        Err(_) => return Vec::new(),
    };
    for entry in rd.flatten() {
        let Some(idx) = card_index(&entry.file_name().to_string_lossy()) else {
            continue;
        };
        let device = entry.path().join("device");
        let Some(vendor_s) = read_trimmed(&device.join("vendor")) else {
            continue;
        };
        if parse_vendor(&vendor_s) == Some(want) {
            cards.push((idx, device));
        }
    }
    cards.sort_by_key(|c| c.0);
    cards.into_iter().map(|(_, p)| p).collect()
}

fn query_sysfs_at(drm_root: &Path, want: Vendor) -> Option<GpuInfo> {
    for device in find_sysfs_cards(drm_root, want) {
        if let Some(info) = read_sysfs_card(&device, want) {
            return Some(info);
        }
    }
    None
}

fn json_f32(v: &serde_json::Value) -> Option<f32> {
    match v {
        serde_json::Value::Number(n) => n.as_f64().map(|x| x as f32),
        serde_json::Value::String(s) => s.trim().parse::<f32>().ok(),
        _ => None,
    }
}

fn json_card_value<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    needle: &str,
) -> Option<&'a serde_json::Value> {
    obj.iter()
        .find(|(k, _)| k.to_ascii_lowercase().contains(needle))
        .map(|(_, v)| v)
}

/// Parse `rocm-smi --showuse --showmeminfo vram --showtemp --json`
/// output. Keys vary across ROCm versions (`GPU use (%)`,
/// `VRAM Used Memory (MiB)`, `Temp: Edge (C)`, ...), so matching is
/// case-insensitive containment, and values may be numbers or
/// strings. VRAM is reported in MiB by rocm-smi.
fn parse_rocm_json(text: &str) -> Option<GpuInfo> {
    let root: serde_json::Value = serde_json::from_str(text).ok()?;
    let cards: Vec<&serde_json::Value> = match &root {
        serde_json::Value::Object(m) => m.values().filter(|v| v.is_object()).collect(),
        serde_json::Value::Array(a) => a.iter().filter(|v| v.is_object()).collect(),
        _ => return None,
    };
    for card in cards {
        let Some(obj) = card.as_object() else {
            continue;
        };
        let get = |needle: &str| json_card_value(obj, needle).and_then(json_f32);
        let util = get("gpu use (%)").or_else(|| get("gpu use"));
        let vram_used = get("vram used");
        let vram_total = get("vram total");
        let temp = get("temp");
        if util.is_none() && vram_used.is_none() && vram_total.is_none() && temp.is_none() {
            continue;
        }
        return Some(GpuInfo {
            name: Vendor::Amd.fallback_name().to_string(),
            util_gpu: util.unwrap_or(0.0),
            util_mem: 0.0,
            vram_used_mib: vram_used.unwrap_or(0.0),
            vram_total_mib: vram_total.unwrap_or(0.0),
            temp_c: temp.unwrap_or(0.0),
            power_w: 0.0,
            processes: Vec::new(),
        });
    }
    None
}

fn query_rocm() -> Option<GpuInfo> {
    let out = Command::new("rocm-smi")
        .args(["--showuse", "--showmeminfo", "vram", "--showtemp", "--json"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_rocm_json(&String::from_utf8_lossy(&out.stdout))
}

fn query_nvidia() -> Option<GpuInfo> {
    let out = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,utilization.gpu,utilization.memory,memory.used,memory.total,temperature.gpu,power.draw",
            "--format=csv,noheader,nounits",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next()?;
    let f: Vec<&str> = first.split(',').collect();
    if f.len() < 7 {
        return None;
    }
    let mut info = GpuInfo {
        name: f[0].trim().to_string(),
        util_gpu: parse_f(f[1]),
        util_mem: parse_f(f[2]),
        vram_used_mib: parse_f(f[3]),
        vram_total_mib: parse_f(f[4]),
        temp_c: parse_f(f[5]),
        power_w: parse_f(f[6]),
        processes: Vec::new(),
    };

    if let Ok(pout) = Command::new("nvidia-smi")
        .args([
            "--query-compute-apps=pid,process_name,used_memory",
            "--format=csv,noheader,nounits",
        ])
        .output()
    {
        if pout.status.success() {
            let ptext = String::from_utf8_lossy(&pout.stdout);
            for line in ptext.lines() {
                let p: Vec<&str> = line.split(',').collect();
                if p.len() >= 3 {
                    if let Ok(pid) = p[0].trim().parse::<u32>() {
                        info.processes
                            .push((pid, p[1].trim().to_string(), parse_f(p[2])));
                    }
                }
            }
            info.processes
                .sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        }
    }
    Some(info)
}

/// Try vendors in order: NVIDIA (`nvidia-smi`) -> AMD sysfs ->
/// `rocm-smi` -> Intel sysfs. `None` when nothing readable was found.
pub fn query() -> Option<GpuInfo> {
    let drm = Path::new("/sys/class/drm");
    query_nvidia()
        .or_else(|| query_sysfs_at(drm, Vendor::Amd))
        .or_else(query_rocm)
        .or_else(|| query_sysfs_at(drm, Vendor::Intel))
}

/// Background poller: queries every 2 seconds and sends updates over
/// the channel. Exits silently when no vendor path works.
pub fn poll_loop(tx: std::sync::mpsc::Sender<Option<GpuInfo>>) {
    loop {
        let _ = tx.send(query());
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn parse_handles_na_power() {
        // GTX 1050 Ti reports [N/A] for power.draw — must parse as 0.
        let csv = "NVIDIA GeForce GTX 1050 Ti, 5, 2, 457, 4096, 36, [N/A]";
        let f: Vec<&str> = csv.split(',').collect();
        assert_eq!(f[6].trim(), "[N/A]");
        assert_eq!(parse_f(f[6]), 0.0);
        assert_eq!(parse_f(f[3]), 457.0);
    }

    #[test]
    fn vendor_ids_parse() {
        assert_eq!(parse_vendor("0x10de\n"), Some(Vendor::Nvidia));
        assert_eq!(parse_vendor("0x1002"), Some(Vendor::Amd));
        assert_eq!(parse_vendor(" 0x8086 "), Some(Vendor::Intel));
        assert_eq!(parse_vendor("0X1002"), Some(Vendor::Amd));
        assert_eq!(parse_vendor("1002"), Some(Vendor::Amd));
        assert_eq!(parse_vendor("0x1234"), None);
        assert_eq!(parse_vendor(""), None);
        assert_eq!(parse_vendor("amdgpu"), None);
    }

    #[test]
    fn scalar_parsers() {
        assert_eq!(parse_percent("42\n"), Some(42.0));
        assert_eq!(parse_percent(" 7.5 "), Some(7.5));
        assert_eq!(parse_percent("busy"), None);
        assert_eq!(parse_millidegree("65000\n"), Some(65.0));
        assert_eq!(parse_millidegree("-5000"), Some(-5.0));
        assert_eq!(parse_millidegree(""), None);
        assert_eq!(parse_bytes_mib("2147483648"), Some(2048.0));
        assert_eq!(parse_bytes_mib("17179869184\n"), Some(16384.0));
        assert_eq!(parse_bytes_mib("x"), None);
        assert_eq!(parse_power_uw("55000000"), Some(55.0));
        assert_eq!(parse_power_uw(""), None);
    }

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn fixture_dir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("trace-gpu-{}-{tag}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, rel: &str, content: &str) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content).unwrap();
    }

    fn approx(a: f32, b: f32) {
        assert!((a - b).abs() < 0.01, "{a} != {b}");
    }

    #[test]
    fn amd_sysfs_card_full_read() {
        let root = fixture_dir("amd-full");
        let dev = root.join("card0/device");
        write(&dev, "vendor", "0x1002\n");
        write(&dev, "gpu_busy_percent", "42\n");
        write(&dev, "mem_info_vram_used", "2147483648\n"); // 2 GiB
        write(&dev, "mem_info_vram_total", "17179869184\n"); // 16 GiB
        write(&dev, "hwmon/hwmon3/temp1_input", "65000\n");
        write(&dev, "hwmon/hwmon3/power1_average", "55000000\n");
        write(&dev, "product_name", "Radeon RX 7900 XTX\n");
        let info = read_sysfs_card(&dev, Vendor::Amd).expect("AMD card");
        assert_eq!(info.name, "Radeon RX 7900 XTX");
        approx(info.util_gpu, 42.0);
        approx(info.util_mem, 0.0);
        approx(info.vram_used_mib, 2048.0);
        approx(info.vram_total_mib, 16384.0);
        approx(info.temp_c, 65.0);
        approx(info.power_w, 55.0);
        assert!(info.processes.is_empty());
        assert!(info.present());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn intel_sysfs_card_minimal_fallback_name() {
        let root = fixture_dir("intel-min");
        let dev = root.join("card0/device");
        write(&dev, "vendor", "0x8086\n");
        // Newer kernels expose busy under gt0/.
        write(&dev, "gt0/gpu_busy_percent", "7\n");
        let info = read_sysfs_card(&dev, Vendor::Intel).expect("Intel card");
        assert_eq!(info.name, "Intel GPU");
        approx(info.util_gpu, 7.0);
        approx(info.vram_total_mib, 0.0);
        approx(info.temp_c, 0.0);
        approx(info.power_w, 0.0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sysfs_card_without_metrics_is_silent() {
        let root = fixture_dir("empty");
        let dev = root.join("card0/device");
        write(&dev, "vendor", "0x1002\n");
        assert!(read_sysfs_card(&dev, Vendor::Amd).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sysfs_hwmon_temp2_fallback() {
        let root = fixture_dir("temp2");
        let dev = root.join("card0/device");
        write(&dev, "gpu_busy_percent", "3\n");
        write(&dev, "hwmon/hwmon0/temp2_input", "47000\n");
        let info = read_sysfs_card(&dev, Vendor::Amd).expect("temp2 card");
        approx(info.temp_c, 47.0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sysfs_discovery_by_vendor_ignores_connectors() {
        let root = fixture_dir("discovery");
        // card0 = AMD dGPU, card1 = Intel iGPU; plus junk entries.
        write(&root, "card0/device/vendor", "0x1002\n");
        write(&root, "card0/device/gpu_busy_percent", "20\n");
        write(&root, "card1/device/vendor", "0x8086\n");
        write(&root, "card1/device/gpu_busy_percent", "10\n");
        write(&root, "card1-HDMI-A-1/device/vendor", "0x1002\n");
        write(&root, "card1-HDMI-A-1/device/gpu_busy_percent", "99\n");
        write(&root, "renderD128/device/vendor", "0x1002\n");
        write(&root, "renderD128/device/gpu_busy_percent", "88\n");
        // NVIDIA card must not match the AMD/Intel sysfs paths.
        write(&root, "card2/device/vendor", "0x10de\n");
        write(&root, "card2/device/gpu_busy_percent", "77\n");

        let amd = query_sysfs_at(&root, Vendor::Amd).expect("AMD found");
        approx(amd.util_gpu, 20.0);
        assert_eq!(amd.name, "AMD GPU");
        let intel = query_sysfs_at(&root, Vendor::Intel).expect("Intel found");
        approx(intel.util_gpu, 10.0);
        assert_eq!(intel.name, "Intel GPU");
        assert!(find_sysfs_cards(&root, Vendor::Nvidia).len() == 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rocm_json_parses_sample() {
        let text = r#"{"card0": {"GPU use (%)": 37.5, "VRAM Used Memory (MiB)": 2048, "VRAM Total Memory (MiB)": 16384, "Temp: Edge (C)": 58.0}}"#;
        let info = parse_rocm_json(text).expect("rocm sample");
        approx(info.util_gpu, 37.5);
        approx(info.vram_used_mib, 2048.0);
        approx(info.vram_total_mib, 16384.0);
        approx(info.temp_c, 58.0);
        approx(info.power_w, 0.0);
        assert!(info.processes.is_empty());
    }

    #[test]
    fn rocm_json_parses_string_values() {
        let text = r#"{"card1": {"gpu use (%)": "12", "vram used memory (mib)": "512"}}"#;
        let info = parse_rocm_json(text).expect("rocm strings");
        approx(info.util_gpu, 12.0);
        approx(info.vram_used_mib, 512.0);
        approx(info.temp_c, 0.0);
    }

    #[test]
    fn rocm_json_rejects_garbage() {
        assert!(parse_rocm_json("not json").is_none());
        assert!(parse_rocm_json("{}").is_none());
        assert!(parse_rocm_json(r#"{"card0": {"foo": 1}}"#).is_none());
        assert!(parse_rocm_json("[]").is_none());
    }
}
