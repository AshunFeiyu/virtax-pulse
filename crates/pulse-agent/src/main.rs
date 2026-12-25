//! `pulse-agent` — Worker-side kernel & hypervisor telemetry exporter for Virtax `0.1.19`.
//!
//! Inspects three live Linux kernel surfaces on each Virtax worker:
//!   1. `/sys/module/virtax_host/parameters/abi` (`virtax_host.ko` CoW memory ABI verification)
//!   2. `/sys/fs/bpf/virtax-net` (pinned Virtax tap & Geneve eBPF maps) + `pulse-ebpf` tap counters
//!   3. `/proc/<pid>/cmdline` & `/proc/<pid>/smaps_rollup` for every running `virtax-vmm` process
//!      (`Pss` vs `Private_Dirty` + `Shared_Clean`/`Shared_Dirty` to quantify exact CoW `Point` memory sharing!)
//!
//! Exports JSON snapshots (`GET /v1/worker-telemetry`) and Prometheus/OpenMetrics (`GET /metrics`).

use anyhow::Result;
use axum::{routing::get, Json, Router};
use pulse_ebpf_common::TapFlowCounters;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::SocketAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmmProcessMemory {
    pub pid: u32,
    pub machine_hint: Option<String>,
    pub rss_bytes: u64,
    pub pss_bytes: u64,
    pub shared_cow_bytes: u64,
    pub private_dirty_bytes: u64,
    pub cpu_time_ns: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TapInterfaceTelemetry {
    pub name: String,
    pub ifindex: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub ebpf_attached: bool,
    pub ebpf_counters: Option<TapFlowCounters>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerKernelSnapshot {
    pub hostname: String,
    pub timestamp_ms: u64,
    pub kernel_release: String,
    pub virtax_host_abi: Option<String>,
    pub virtax_bpf_pinned_entries: Vec<String>,
    pub vmm_processes: Vec<VmmProcessMemory>,
    pub tap_interfaces: Vec<TapInterfaceTelemetry>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Parses Linux `/proc/<pid>/smaps_rollup` text into `(rss, pss, shared_total, private_dirty)` in bytes.
pub fn parse_smaps_rollup(text: &str) -> (u64, u64, u64, u64) {
    let mut rss_kb = 0u64;
    let mut pss_kb = 0u64;
    let mut shared_clean_kb = 0u64;
    let mut shared_dirty_kb = 0u64;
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
            "Private_Dirty:" => private_dirty_kb = kb,
            _ => {}
        }
    }

    (
        rss_kb * 1024,
        pss_kb * 1024,
        (shared_clean_kb + shared_dirty_kb) * 1024,
        private_dirty_kb * 1024,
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

fn collect_vmm_processes() -> Vec<VmmProcessMemory> {
    let mut out = Vec::new();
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
        if !cmdline.contains("virtax-vmm") {
            continue;
        }

        let smaps = fs::read_to_string(proc_dir.join("smaps_rollup")).unwrap_or_default();
        let (rss_bytes, pss_bytes, shared_cow_bytes, private_dirty_bytes) =
            parse_smaps_rollup(&smaps);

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
            rss_bytes,
            pss_bytes,
            shared_cow_bytes,
            private_dirty_bytes,
            cpu_time_ns,
        });
    }
    out
}

fn collect_tap_interfaces() -> Vec<TapInterfaceTelemetry> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return out;
    };

    for entry in entries.flatten() {
        let iface = entry.file_name().to_string_lossy().to_string();
        if iface == "lo" {
            continue;
        }
        let path = entry.path();
        // Virtax tap devices expose `tun_flags` in sysfs or start with `vx` / `virtax` / `tap`
        let is_tap = path.join("tun_flags").exists()
            || iface.starts_with("vx")
            || iface.starts_with("virtax")
            || iface.starts_with("tap");
        if !is_tap {
            continue;
        }

        let read_u64 = |rel: &str| -> u64 {
            fs::read_to_string(path.join(rel))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };

        out.push(TapInterfaceTelemetry {
            name: iface,
            ifindex: read_u64("ifindex") as u32,
            rx_bytes: read_u64("statistics/rx_bytes"),
            tx_bytes: read_u64("statistics/tx_bytes"),
            rx_packets: read_u64("statistics/rx_packets"),
            tx_packets: read_u64("statistics/tx_packets"),
            ebpf_attached: Path::new("/sys/fs/bpf/virtax-net").exists(),
            ebpf_counters: None,
        });
    }
    out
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

    WorkerKernelSnapshot {
        hostname,
        timestamp_ms: now_ms(),
        kernel_release,
        virtax_host_abi,
        virtax_bpf_pinned_entries,
        vmm_processes: collect_vmm_processes(),
        tap_interfaces: collect_tap_interfaces(),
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

    out.push_str("# HELP virtax_pulse_vmm_private_dirty_bytes Exclusive dirty CoW pages per virtax-vmm process.\n");
    out.push_str("# TYPE virtax_pulse_vmm_private_dirty_bytes gauge\n");
    for vmm in &snap.vmm_processes {
        let m = vmm.machine_hint.as_deref().unwrap_or("unknown");
        out.push_str(&format!(
            "virtax_pulse_vmm_private_dirty_bytes{{pid=\"{}\",machine=\"{}\"}} {}\n",
            vmm.pid, m, vmm.private_dirty_bytes
        ));
        out.push_str(&format!(
            "virtax_pulse_vmm_pss_bytes{{pid=\"{}\",machine=\"{}\"}} {}\n",
            vmm.pid, m, vmm.pss_bytes
        ));
    }

    out.push_str("# HELP virtax_pulse_tap_tx_bytes_total Cumulative TX bytes per Virtax tap device.\n");
    out.push_str("# TYPE virtax_pulse_tap_tx_bytes_total counter\n");
    for tap in &snap.tap_interfaces {
        out.push_str(&format!(
            "virtax_pulse_tap_tx_bytes_total{{iface=\"{}\",ifindex=\"{}\"}} {}\n",
            tap.name, tap.ifindex, tap.tx_bytes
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
        .unwrap_or_else(|_| "0.0.0.0:9477".to_string())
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
Private_Clean:         0 kB
Private_Dirty:    131072 kB
";
        let (rss, pss, shared, priv_dirty) = parse_smaps_rollup(sample);
        assert_eq!(rss, 2162688 * 1024);
        assert_eq!(pss, 258048 * 1024);
        assert_eq!(shared, (1966080 + 65536) * 1024);
        assert_eq!(priv_dirty, 131072 * 1024);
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
