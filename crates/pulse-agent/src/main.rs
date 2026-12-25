//! `pulse-agent` — Worker-side kernel & hypervisor telemetry exporter for Virtax `0.1.19`.
//!
//! Inspects live Linux kernel surfaces on each Virtax worker:
//!   1. `/sys/module/virtax_host/parameters/abi` (`virtax_host.ko` ABI verification)
//!   2. `/sys/fs/bpf/virtax-net/VIRTAX_TAPS` (ifindex -> guest IPv4 map) + pinned Virtax maps
//!   3. `/proc/<pid>/fdinfo/*` (`iff: virtax-x*`) mapping each `virtax-vmm` PID 1:1 to its tap & IPv4
//!   4. `/proc/<pid>/smaps_rollup` (`Pss`, `Private_Clean`, `Private_Dirty`, `Shared_*`)
//!   5. `/sys/fs/bpf/virtax-pulse/{vmm_cow_counters,tap_counters}` with verified `tcx` attachment status
//!   6. `/var/lib/virtax/pool.img` apparent vs physically allocated sparse bytes
//!
//! Binds strictly to `127.0.0.1:9477` by default (override via `PULSE_AGENT_BIND`).

use anyhow::Result;
use axum::{routing::get, Json, Router};
use pulse_ebpf_common::{TapFlowCounters, VmmCowFaultCounters};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmmProcessMemory {
    pub pid: u32,
    pub machine_hint: Option<String>,
    pub tap_interface: Option<String>,
    pub tap_ifindex: Option<u32>,
    pub guest_ipv4: Option<String>,
    pub rss_bytes: u64,
    pub pss_bytes: u64,
    pub shared_cow_bytes: u64,
    pub shared_amortized_pss_bytes: u64,
    pub private_bytes: u64,
    pub private_dirty_bytes: u64,
    pub cpu_time_ns: u64,
    pub cow_kprobe_counters: Option<VmmCowFaultCounters>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TapInterfaceTelemetry {
    pub name: String,
    pub ifindex: u32,
    pub guest_ipv4: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub ebpf_attached: bool,
    pub attach_error: Option<String>,
    pub ebpf_counters: Option<TapFlowCounters>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerKernelSnapshot {
    pub hostname: String,
    pub timestamp_ms: u64,
    pub kernel_release: String,
    pub virtax_host_abi: Option<String>,
    pub virtax_bpf_pinned_entries: Vec<String>,
    pub pool_logical_bytes: Option<u64>,
    pub pool_allocated_bytes: Option<u64>,
    pub vmm_processes: Vec<VmmProcessMemory>,
    pub tap_interfaces: Vec<TapInterfaceTelemetry>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Parses Linux `/proc/<pid>/smaps_rollup` into
/// `(rss, pss, shared_total, shared_amortized_pss, private_total, private_dirty)` in bytes.
/// Guarantees `shared_amortized_pss + private_total == pss` identically.
pub fn parse_smaps_rollup(text: &str) -> (u64, u64, u64, u64, u64, u64) {
    let mut rss_kb = 0u64;
    let mut pss_kb = 0u64;
    let mut shared_clean_kb = 0u64;
    let mut shared_dirty_kb = 0u64;
    let mut private_clean_kb = 0u64;
    let mut private_dirty_kb = 0u64;

    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val_str) = parts.next() else { continue };
        let Ok(kb) = val_str.parse::<u64>() else { continue };
        match key {
            "Rss:" => rss_kb = kb,
            "Pss:" => pss_kb = kb,
            "Shared_Clean:" => shared_clean_kb = kb,
            "Shared_Dirty:" => shared_dirty_kb = kb,
            "Private_Clean:" => private_clean_kb = kb,
            "Private_Dirty:" => private_dirty_kb = kb,
            _ => {}
        }
    }

    let rss_bytes = rss_kb * 1024;
    let pss_bytes = pss_kb * 1024;
    let shared_total_bytes = (shared_clean_kb + shared_dirty_kb) * 1024;
    let private_bytes = (private_clean_kb + private_dirty_kb) * 1024;
    let private_dirty_bytes = private_dirty_kb * 1024;
    let shared_amortized_pss_bytes = pss_bytes.saturating_sub(private_bytes);

    (
        rss_bytes,
        pss_bytes,
        shared_total_bytes,
        shared_amortized_pss_bytes,
        private_bytes,
        private_dirty_bytes,
    )
}

/// Extracts `mch_[a-z0-9]+` machine ID token from a `virtax-vmm` command line or environment string.
pub fn extract_machine_id_hint(cmdline: &str) -> Option<String> {
    for token in cmdline.split(|c: char| c.is_whitespace() || c == '\0' || c == '=' || c == '/') {
        if token.starts_with("mch_") && token.len() >= 8 {
            return Some(token.to_string());
        }
    }
    None
}

/// Parses `bpftool -j map dump pinned /sys/fs/bpf/virtax-net/VIRTAX_TAPS`
/// into a map of `ifindex -> guest IPv4 string`.
pub fn parse_virtax_taps_map_json(raw: &[u8]) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let Ok(entries) = serde_json::from_slice::<Vec<serde_json::Value>>(raw) else {
        return map;
    };

    let parse_hex_bytes = |arr: &serde_json::Value| -> Option<Vec<u8>> {
        let items = arr.as_array()?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let s = item.as_str()?;
            let hex = s.strip_prefix("0x").unwrap_or(s);
            out.push(u8::from_str_radix(hex, 16).ok()?);
        }
        Some(out)
    };

    for entry in entries {
        let Some(k) = entry.get("key").and_then(parse_hex_bytes) else {
            continue;
        };
        let Some(v) = entry.get("value").and_then(parse_hex_bytes) else {
            continue;
        };
        if k.len() == 4 && v.len() == 4 {
            let ifindex = u32::from_le_bytes([k[0], k[1], k[2], k[3]]);
            let ip = format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3]);
            map.insert(ifindex, ip);
        }
    }
    map
}

fn read_virtax_taps_ip_map() -> HashMap<u32, String> {
    let pin = "/sys/fs/bpf/virtax-net/VIRTAX_TAPS";
    if !Path::new(pin).exists() {
        return HashMap::new();
    }
    let Ok(out) = Command::new("bpftool")
        .args(["-j", "map", "dump", "pinned", pin])
        .output()
    else {
        return HashMap::new();
    };
    if !out.status.success() {
        return HashMap::new();
    }
    parse_virtax_taps_map_json(&out.stdout)
}

fn find_vmm_tap_interface(pid: u32) -> Option<String> {
    let fdinfo_dir = format!("/proc/{pid}/fdinfo");
    let entries = fs::read_dir(fdinfo_dir).ok()?;
    for entry in entries.flatten() {
        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("iff:") {
                let name = rest.trim();
                if name.starts_with("virtax-x") {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

fn read_pinned_vmm_cow_map() -> HashMap<u32, VmmCowFaultCounters> {
    let mut map = HashMap::new();
    let pin = "/sys/fs/bpf/virtax-pulse/vmm_cow_counters";
    if !Path::new(pin).exists() {
        return map;
    }
    let Ok(out) = Command::new("bpftool")
        .args(["-j", "map", "dump", "pinned", pin])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let Ok(entries) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) else {
        return map;
    };
    for entry in entries {
        let Some(fmt) = entry.get("formatted") else { continue };
        let Some(pid) = fmt.get("key").and_then(|v| v.as_u64()).map(|v| v as u32) else {
            continue;
        };
        let Some(val) = fmt.get("value") else { continue };
        if let Ok(counters) = serde_json::from_value::<VmmCowFaultCounters>(val.clone()) {
            map.insert(pid, counters);
        }
    }
    map
}

fn read_pinned_tap_map() -> HashMap<u32, TapFlowCounters> {
    let mut map = HashMap::new();
    let pin = "/sys/fs/bpf/virtax-pulse/tap_counters";
    if !Path::new(pin).exists() {
        return map;
    }
    let Ok(out) = Command::new("bpftool")
        .args(["-j", "map", "dump", "pinned", pin])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let Ok(entries) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) else {
        return map;
    };
    for entry in entries {
        let Some(fmt) = entry.get("formatted") else { continue };
        let Some(ifidx) = fmt.get("key").and_then(|v| v.as_u64()).map(|v| v as u32) else {
            continue;
        };
        let Some(val) = fmt.get("value") else { continue };
        if let Ok(counters) = serde_json::from_value::<TapFlowCounters>(val.clone()) {
            map.insert(ifidx, counters);
        }
    }
    map
}

/// Checks `bpftool -j net show dev <iface>` for exact `tcx/ingress` & `tcx/egress` attachments.
fn check_tap_tcx_status(iface: &str) -> (bool, bool) {
    let Ok(out) = Command::new("bpftool")
        .args(["-j", "net", "show", "dev", iface])
        .output()
    else {
        return (false, false);
    };
    if !out.status.success() {
        return (false, false);
    }
    let Ok(parsed) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) else {
        return (false, false);
    };
    let mut has_tx = false;
    let mut has_rx = false;
    for entry in parsed {
        if let Some(tcs) = entry.get("tc").and_then(|v| v.as_array()) {
            for tc in tcs {
                let kind = tc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let name = tc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if kind == "tcx/ingress" && name == "pulse_tap_tx" {
                    has_tx = true;
                }
                if kind == "tcx/egress" && name == "pulse_tap_rx" {
                    has_rx = true;
                }
            }
        }
    }
    (has_tx, has_rx)
}

/// Prepends `pulse_tap_tx` (`tcx/ingress`) and `pulse_tap_rx` (`tcx/egress`) ahead of Virtax's
/// `at_the_machine` redirector using `TCX_NEXT`, verifying real kernel attachment and reporting errors.
fn ensure_tap_tcx_attached(iface: &str) -> (bool, Option<String>) {
    let tx_pin = "/sys/fs/bpf/virtax-pulse/pulse_tap_tx";
    let rx_pin = "/sys/fs/bpf/virtax-pulse/pulse_tap_rx";
    if !Path::new(tx_pin).exists() || !Path::new(rx_pin).exists() {
        return (
            false,
            Some("pinned pulse_tap_tx/pulse_tap_rx not found in /sys/fs/bpf/virtax-pulse".to_string()),
        );
    }

    let (mut has_tx, mut has_rx) = check_tap_tcx_status(iface);
    let mut errs = Vec::new();

    if !has_tx {
        match Command::new("bpftool")
            .args([
                "net",
                "attach",
                "tcx_ingress",
                "pinned",
                tx_pin,
                "dev",
                iface,
                "prepend",
            ])
            .output()
        {
            Ok(res) if !res.status.success() => {
                errs.push(format!(
                    "tcx_ingress: {}",
                    String::from_utf8_lossy(&res.stderr).trim()
                ));
            }
            Err(err) => errs.push(format!("tcx_ingress spawn: {err}")),
            _ => {}
        }
    }

    if !has_rx {
        match Command::new("bpftool")
            .args([
                "net",
                "attach",
                "tcx_egress",
                "pinned",
                rx_pin,
                "dev",
                iface,
                "prepend",
            ])
            .output()
        {
            Ok(res) if !res.status.success() => {
                errs.push(format!(
                    "tcx_egress: {}",
                    String::from_utf8_lossy(&res.stderr).trim()
                ));
            }
            Err(err) => errs.push(format!("tcx_egress spawn: {err}")),
            _ => {}
        }
    }

    (has_tx, has_rx) = check_tap_tcx_status(iface);
    let attached = has_tx && has_rx;
    let err_msg = if attached {
        None
    } else if !errs.is_empty() {
        Some(errs.join("; "))
    } else {
        Some(format!("tcx verify failed (tx={has_tx}, rx={has_rx})"))
    };
    (attached, err_msg)
}

fn read_ifindex(iface: &str) -> Option<u32> {
    fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn collect_vmm_processes(tap_ip_map: &HashMap<u32, String>) -> Vec<VmmProcessMemory> {
    let mut out = Vec::new();
    let cow_map = read_pinned_vmm_cow_map();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else { continue };
        let Ok(pid) = pid_str.parse::<u32>() else { continue };

        let proc_dir = entry.path();
        let Ok(raw_cmd) = fs::read(proc_dir.join("cmdline")) else {
            continue;
        };
        let cmdline = String::from_utf8_lossy(&raw_cmd);
        if !cmdline.contains("virtax-vmm") || cmdline.contains("pgrep") {
            continue;
        }

        let smaps = fs::read_to_string(proc_dir.join("smaps_rollup")).unwrap_or_default();
        let (
            rss_bytes,
            pss_bytes,
            shared_cow_bytes,
            shared_amortized_pss_bytes,
            private_bytes,
            private_dirty_bytes,
        ) = parse_smaps_rollup(&smaps);

        let tap_interface = find_vmm_tap_interface(pid);
        let tap_ifindex = tap_interface.as_deref().and_then(read_ifindex);
        let guest_ipv4 = tap_ifindex.and_then(|idx| tap_ip_map.get(&idx).cloned());

        // Parse utime + stime ticks from `/proc/<pid>/stat` (100 Hz USER_HZ -> 10_000_000 ns/tick)
        let cpu_time_ns = fs::read_to_string(proc_dir.join("stat"))
            .ok()
            .and_then(|stat| {
                let after_comm = stat.rsplit_once(')')?.1;
                let fields: Vec<&str> = after_comm.split_whitespace().collect();
                let utime = fields.get(11)?.parse::<u64>().ok()?;
                let stime = fields.get(12)?.parse::<u64>().ok()?;
                Some((utime + stime) * 10_000_000)
            })
            .unwrap_or(0);

        out.push(VmmProcessMemory {
            pid,
            machine_hint: extract_machine_id_hint(&cmdline),
            tap_interface,
            tap_ifindex,
            guest_ipv4,
            rss_bytes,
            pss_bytes,
            shared_cow_bytes,
            shared_amortized_pss_bytes,
            private_bytes,
            private_dirty_bytes,
            cpu_time_ns,
            cow_kprobe_counters: cow_map.get(&pid).copied(),
        });
    }
    out
}

fn collect_tap_interfaces(tap_ip_map: &HashMap<u32, String>) -> Vec<TapInterfaceTelemetry> {
    let mut out = Vec::new();
    let tap_map = read_pinned_tap_map();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return out;
    };

    for entry in entries.flatten() {
        let iface = entry.file_name().to_string_lossy().to_string();
        if !iface.starts_with("virtax-x") {
            continue;
        }
        let path = entry.path();
        let (ebpf_attached, attach_error) = ensure_tap_tcx_attached(&iface);

        let read_u64 = |rel: &str| -> u64 {
            fs::read_to_string(path.join(rel))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };

        let ifindex = read_u64("ifindex") as u32;
        let ebpf_counters = tap_map.get(&ifindex).copied();
        let guest_ipv4 = tap_ip_map.get(&ifindex).cloned();

        out.push(TapInterfaceTelemetry {
            name: iface,
            ifindex,
            guest_ipv4,
            rx_bytes: read_u64("statistics/rx_bytes"),
            tx_bytes: read_u64("statistics/tx_bytes"),
            rx_packets: read_u64("statistics/rx_packets"),
            tx_packets: read_u64("statistics/tx_packets"),
            ebpf_attached,
            attach_error,
            ebpf_counters,
        });
    }
    out
}

fn read_pool_sparse_usage() -> (Option<u64>, Option<u64>) {
    let pool_path =
        std::env::var("VIRTAX_POOL_PATH").unwrap_or_else(|_| "/var/lib/virtax/pool.img".to_string());
    let Ok(meta) = fs::metadata(&pool_path) else {
        return (None, None);
    };
    let logical = Some(meta.len());
    #[cfg(unix)]
    let allocated = {
        use std::os::unix::fs::MetadataExt;
        Some(meta.blocks().saturating_mul(512))
    };
    #[cfg(not(unix))]
    let allocated = None;
    (logical, allocated)
}

pub fn sample_worker_kernel() -> WorkerKernelSnapshot {
    let hostname = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "local-dev-host".to_string());

    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| std::env::consts::OS.to_string());

    let virtax_host_abi = fs::read_to_string("/sys/module/virtax_host/parameters/abi")
        .ok()
        .map(|s| s.trim().to_string());

    let virtax_bpf_pinned_entries = fs::read_dir("/sys/fs/bpf/virtax-net")
        .ok()
        .map(|dir| {
            dir.flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();

    let tap_ip_map = read_virtax_taps_ip_map();
    let (pool_logical_bytes, pool_allocated_bytes) = read_pool_sparse_usage();

    WorkerKernelSnapshot {
        hostname,
        timestamp_ms: now_ms(),
        kernel_release,
        virtax_host_abi,
        virtax_bpf_pinned_entries,
        pool_logical_bytes,
        pool_allocated_bytes,
        vmm_processes: collect_vmm_processes(&tap_ip_map),
        tap_interfaces: collect_tap_interfaces(&tap_ip_map),
    }
}

async fn get_telemetry() -> Json<WorkerKernelSnapshot> {
    Json(sample_worker_kernel())
}

async fn get_prometheus_metrics() -> String {
    let snap = sample_worker_kernel();
    let mut out = String::new();
    out.push_str("# HELP virtax_pulse_host_module_loaded 1 if virtax_host.ko is loaded on this worker.\n");
    out.push_str("# TYPE virtax_pulse_host_module_loaded gauge\n");
    let loaded = if snap.virtax_host_abi.is_some() { 1 } else { 0 };
    out.push_str(&format!(
        "virtax_pulse_host_module_loaded{{host=\"{}\"}} {loaded}\n",
        snap.hostname
    ));

    out.push_str("# HELP virtax_pulse_vmm_private_bytes Exclusive private pages per virtax-vmm process.\n");
    out.push_str("# TYPE virtax_pulse_vmm_private_bytes gauge\n");
    out.push_str("# HELP virtax_pulse_vmm_pss_bytes Proportional Set Size (Pss) per virtax-vmm process.\n");
    out.push_str("# TYPE virtax_pulse_vmm_pss_bytes gauge\n");
    for vmm in &snap.vmm_processes {
        let ip = vmm.guest_ipv4.as_deref().unwrap_or("unknown");
        out.push_str(&format!(
            "virtax_pulse_vmm_private_bytes{{pid=\"{}\",ip=\"{}\"}} {}\n",
            vmm.pid, ip, vmm.private_bytes
        ));
        out.push_str(&format!(
            "virtax_pulse_vmm_pss_bytes{{pid=\"{}\",ip=\"{}\"}} {}\n",
            vmm.pid, ip, vmm.pss_bytes
        ));
    }

    out.push_str("# HELP virtax_pulse_tap_tx_bytes_total Cumulative TX bytes per Virtax guest tap.\n");
    out.push_str("# TYPE virtax_pulse_tap_tx_bytes_total counter\n");
    for tap in &snap.tap_interfaces {
        let ip = tap.guest_ipv4.as_deref().unwrap_or("unknown");
        out.push_str(&format!(
            "virtax_pulse_tap_tx_bytes_total{{iface=\"{}\",ifindex=\"{}\",ip=\"{}\",tcx_attached=\"{}\"}} {}\n",
            tap.name, tap.ifindex, ip, tap.ebpf_attached, tap.tx_bytes
        ));
    }
    out
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--once") {
        println!("{}", serde_json::to_string_pretty(&sample_worker_kernel())?);
        return Ok(());
    }

    let bind: SocketAddr = std::env::var("PULSE_AGENT_BIND")
        .unwrap_or_else(|_| "127.0.0.1:9477".to_string())
        .parse()?;

    let app = Router::new()
        .route("/v1/worker-telemetry", get(get_telemetry))
        .route("/metrics", get(get_prometheus_metrics));

    let listener = TcpListener::bind(bind).await?;
    tracing::info!(%bind, "VirtaxPulse worker telemetry agent listening");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_smaps_rollup_pss_and_private_dirty() {
        let sample = "\
00400000-7fff0000 ---p 00000000 00:00 0          [rollup]
Rss:             2162688 kB
Pss:              258048 kB
Pss_Anon:         131072 kB
Shared_Clean:    1966080 kB
Shared_Dirty:      65536 kB
Private_Clean:      4096 kB
Private_Dirty:    131072 kB
";
        let (rss, pss, shared, shared_amortized_pss, priv_total, priv_dirty) =
            parse_smaps_rollup(sample);
        assert_eq!(rss, 2162688 * 1024);
        assert_eq!(pss, 258048 * 1024);
        assert_eq!(shared, (1966080 + 65536) * 1024);
        assert_eq!(priv_total, (4096 + 131072) * 1024);
        assert_eq!(priv_dirty, 131072 * 1024);
        assert_eq!(shared_amortized_pss + priv_total, pss);
    }

    #[test]
    fn parses_virtax_taps_map_json_to_ifindex_ipv4() {
        let raw = br#"[
            {"key":["0x11","0x00","0x00","0x00"],"value":["0x0a","0x40","0x00","0x0b"]},
            {"key":["0x12","0x00","0x00","0x00"],"value":["0x0a","0x40","0x00","0x0c"]}
        ]"#;
        let map = parse_virtax_taps_map_json(raw);
        assert_eq!(map.get(&17).map(String::as_str), Some("10.64.0.11"));
        assert_eq!(map.get(&18).map(String::as_str), Some("10.64.0.12"));
    }

    #[test]
    fn extracts_machine_id_from_vmm_cmdline() {
        let cmd = "/usr/lib/virtax/virtax-vmm\0--machine=mch_4e2d81f6a09c4b37d512\0--cpus=2";
        assert_eq!(
            extract_machine_id_hint(cmd).as_deref(),
            Some("mch_4e2d81f6a09c4b37d512")
        );
    }
}
