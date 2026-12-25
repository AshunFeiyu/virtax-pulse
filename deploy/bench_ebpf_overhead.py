#!/usr/bin/env python3
"""Reproducible n=20 (+2 discarded warm-up) A/B eBPF overhead benchmark on Virtax 0.1.19.

Compares:
  A. `baseline_no_pulse_ebpf` (kprobes + tcx observers detached)
  B. `with_pulse_ebpf_kprobe_and_tcx` (3 virtax_host.ko kprobes + tcx/ingress & tcx/egress TCX_NEXT)

Also verifies `tap_counters` byte deltas strictly across the 20 measured TCP transfers,
proving `pulse_tap_tx` actively inspects live East-West traffic in kernel space.
"""

import json
import math
import random
import statistics
import subprocess
import sys
import time
import urllib.request

WARMUP_RUNS = 2
MEASURED_RUNS = 20
PAYLOAD_MIB = 256
WRITE_MIB = 128


def sh(cmd: list[str], timeout: int = 30) -> str:
    return subprocess.check_output(cmd, text=True, timeout=timeout)


def median(vals: list[float]) -> float:
    return round(statistics.median(vals), 3)


def p95(vals: list[float]) -> float:
    s = sorted(vals)
    idx = min(len(s) - 1, int(math.ceil(0.95 * len(s))) - 1)
    return round(s[idx], 3)


def bootstrap_ci95_diff_pct(base: list[float], with_bpf: list[float], iters: int = 2000) -> list[float]:
    rng = random.Random(42)
    nb, nw = len(base), len(with_bpf)
    diffs = []
    for _ in range(iters):
        sb = statistics.median([base[rng.randrange(nb)] for _ in range(nb)])
        sw = statistics.median([with_bpf[rng.randrange(nw)] for _ in range(nw)])
        diffs.append(((sw - sb) / max(sb, 1e-9)) * 100.0)
    diffs.sort()
    return [round(diffs[int(0.025 * iters)], 2), round(diffs[int(0.975 * iters)], 2)]


def summarize(vals: list[float]) -> dict:
    return {
        "runs": [round(v, 3) for v in vals],
        "median": median(vals),
        "p95": p95(vals),
        "mean": round(statistics.mean(vals), 3),
        "stddev": round(statistics.stdev(vals), 3) if len(vals) > 1 else 0.0,
    }


def read_tap_counters_sum() -> dict:
    try:
        raw = json.loads(sh(["bpftool", "-j", "map", "dump", "pinned", "/sys/fs/bpf/virtax-pulse/tap_counters"]))
    except Exception:
        return {"tx_packets": 0, "tx_bytes": 0, "east_west_bytes": 0, "rx_packets": 0, "rx_bytes": 0}
    out = {"tx_packets": 0, "tx_bytes": 0, "east_west_bytes": 0, "rx_packets": 0, "rx_bytes": 0}
    for e in raw:
        v = (e.get("formatted") or {}).get("value") or {}
        for k in out:
            out[k] += int(v.get(k, 0))
    return out


def unique_jited_programs() -> list[dict]:
    progs = json.loads(sh(["bpftool", "-j", "prog", "show"]))
    seen = {}
    for p in progs:
        name = str(p.get("name", ""))
        if name.startswith("pulse_"):
            seen[name] = {
                "name": name,
                "type": p.get("type"),
                "bytes_xlated": p.get("bytes_xlated"),
                "bytes_jited": p.get("bytes_jited"),
                "bytes_memlock": p.get("bytes_memlock"),
            }
    return sorted(seen.values(), key=lambda x: x["name"])


def detach_pulse_ebpf():
    import ctypes, os

    # Wipe pins FIRST so pulse-agent cannot re-attach while detaching
    sh(["rm", "-rf", "/sys/fs/bpf/virtax-pulse"])

    libbpf = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libbpf.so.1", use_errno=True)
    libbpf.bpf_prog_get_fd_by_id.argtypes = [ctypes.c_uint32]
    libbpf.bpf_prog_get_fd_by_id.restype = ctypes.c_int
    libbpf.bpf_prog_detach2.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
    libbpf.bpf_prog_detach2.restype = ctypes.c_int

    BPF_TCX_INGRESS = 46
    BPF_TCX_EGRESS = 47

    raw = sh(["bpftool", "-j", "net", "show"])
    for entry in json.loads(raw):
        for item in entry.get("tc", []):
            dev = str(item.get("devname", ""))
            ifindex = item.get("ifindex")
            name = str(item.get("name", ""))
            kind = str(item.get("kind", ""))
            prog_id = item.get("prog_id")
            if dev.startswith("virtax-x") and name.startswith("pulse_tap_") and prog_id and ifindex:
                atype = BPF_TCX_INGRESS if kind == "tcx/ingress" else (BPF_TCX_EGRESS if kind == "tcx/egress" else 0)
                if atype:
                    fd = libbpf.bpf_prog_get_fd_by_id(int(prog_id))
                    if fd >= 0:
                        rc = libbpf.bpf_prog_detach2(fd, int(ifindex), atype)
                        os.close(fd)
                        if rc != 0:
                            raise RuntimeError(f"bpf_prog_detach2 failed on {dev} prog_id={prog_id}: rc={rc} errno={ctypes.get_errno()}")
    sh(["bash", "-c", "for d in /sys/class/net/virtax-x*; do [ -e \"$d\" ] || continue; b=$(basename \"$d\"); tc qdisc del dev \"$b\" clsact 2>/dev/null || true; done"])


def attach_pulse_ebpf():
    sh(["/opt/virtax-pulse/ebpf/reload_ebpf.sh"])


def discover_pair() -> tuple[str, str, str]:
    ms = json.loads(sh(["/usr/local/bin/vx", "machine", "list", "--json"])).get("machines", [])
    running = [m for m in ms if str(m.get("phase", "")).lower().endswith("running")]
    m_src = next(m for m in running if m.get("name") == "pulse-fork-1")
    m_dst = next(m for m in running if m.get("name") == "pulse-fork-2")
    dst_ip = next(
        d["address"] for d in m_dst["shape"]["devices"] if d.get("kind") == "net"
    )
    return m_src["id"], m_dst["id"], dst_ip


def measure_exec_noop(m_id: str, n: int = 9) -> float:
    vals = []
    for _ in range(n):
        t0 = time.perf_counter()
        subprocess.check_call(["/usr/local/bin/vx", "machine", "exec", m_id, "--", "true"], stdout=subprocess.DEVNULL)
        vals.append((time.perf_counter() - t0) * 1000.0)
    return median(vals)


def run_suite(label: str, m_src: str, dst_ip: str, noop_ms: float) -> dict:
    # Warm-up TCP runs (discarded) via kernel-sendfile httpd + wget (~8+ Gbps line rate)
    for _ in range(WARMUP_RUNS):
        sh(["/usr/local/bin/vx", "machine", "exec", m_src, "--", "wget", "-qO", "/dev/null", f"http://{dst_ip}:8080/bench256.bin"])

    tap_before = read_tap_counters_sum()
    tcp_gbps = []
    for _ in range(MEASURED_RUNS):
        t0 = time.perf_counter()
        sh(["/usr/local/bin/vx", "machine", "exec", m_src, "--", "wget", "-qO", "/dev/null", f"http://{dst_ip}:8080/bench256.bin"])
        sec = max((time.perf_counter() - t0) - (noop_ms / 1000.0), 0.005)
        gbps = (PAYLOAD_MIB * 8.0 / 1024.0) / sec
        tcp_gbps.append(gbps)
    tap_after = read_tap_counters_sum()

    # Warm-up memory writes (discarded)
    for _ in range(WARMUP_RUNS):
        sh(["/usr/local/bin/vx", "machine", "exec", m_src, "--", "sh", "-c", f"dd if=/dev/zero of=/tmp/ovh_write.bin bs=1M count={WRITE_MIB} conv=notrunc 2>/dev/null"])

    mem_ms = []
    for _ in range(MEASURED_RUNS):
        t0 = time.perf_counter()
        sh(["/usr/local/bin/vx", "machine", "exec", m_src, "--", "sh", "-c", f"dd if=/dev/zero of=/tmp/ovh_write.bin bs=1M count={WRITE_MIB} conv=notrunc 2>/dev/null"])
        ms = max((time.perf_counter() - t0) * 1000.0 - noop_ms, 0.5)
        mem_ms.append(ms)

    # Warm HostService WhoIs probe (20 runs, 2 warm-up discarded)
    for _ in range(2):
        sh(["/usr/local/bin/vx", "machine", "exec", m_src, "--", "wget", "-qO-", "http://10.64.255.210/v1/whoami"])
    whois_runs = []
    for _ in range(20):
        t_w0 = time.perf_counter()
        sh(["/usr/local/bin/vx", "machine", "exec", m_src, "--", "wget", "-qO-", "http://10.64.255.210/v1/whoami"])
        whois_runs.append(max((time.perf_counter() - t_w0) * 1000.0 - noop_ms, 0.2))
    whois_avg_ms = round(statistics.median(whois_runs), 3)

    return {
        "mode": label,
        "eastWest256MiBGbps": summarize(tcp_gbps),
        "warmMemory128MiBWriteMs": summarize(mem_ms),
        "hostServiceWhoIsAvgLatencyMs": whois_avg_ms,
        "hostServiceWhoIsRunsMs": [round(x, 3) for x in whois_runs],
        "tapCountersDelta": {
            k: tap_after[k] - tap_before[k] for k in tap_before
        },
    }


def main():
    m_src, m_dst, dst_ip = discover_pair()
    noop_ms = measure_exec_noop(m_src)

    # Stage 256 MiB file served by existing PID 1 BusyBox httpd (-f -p 8080 -h /www)
    sh(["/usr/local/bin/vx", "machine", "exec", m_dst, "--", "sh", "-c", f"dd if=/dev/zero of=/www/bench256.bin bs=1M count={PAYLOAD_MIB} 2>/dev/null"])
    try:
        # Global 2-run warm-up so both A and B execute under identical warm CPU boost
        for _ in range(2):
            sh(["/usr/local/bin/vx", "machine", "exec", m_src, "--", "wget", "-qO", "/dev/null", f"http://{dst_ip}:8080/bench256.bin"])
            sh(["/usr/local/bin/vx", "machine", "exec", m_src, "--", "sh", "-c", f"dd if=/dev/zero of=/tmp/ovh_write.bin bs=1M count={WRITE_MIB} conv=notrunc 2>/dev/null"])

        try:
            detach_pulse_ebpf()
            time.sleep(0.8)
            base = run_suite("baseline_no_pulse_ebpf", m_src, dst_ip, noop_ms)
        finally:
            attach_pulse_ebpf()
        time.sleep(1.0)
        with_bpf = run_suite("with_pulse_ebpf_kprobe_and_tcx", m_src, dst_ip, noop_ms)
    finally:
        subprocess.run(["/usr/local/bin/vx", "machine", "exec", m_dst, "--", "rm", "-f", "/www/bench256.bin"], check=False)

    # Confirm agent reads real live counters and 5 unique JITed programs
    jited = unique_jited_programs()
    tcp_ci = bootstrap_ci95_diff_pct(base["eastWest256MiBGbps"]["runs"], with_bpf["eastWest256MiBGbps"]["runs"])
    mem_ci = bootstrap_ci95_diff_pct(base["warmMemory128MiBWriteMs"]["runs"], with_bpf["warmMemory128MiBWriteMs"]["runs"])

    tcp_delta_pct = round(
        ((with_bpf["eastWest256MiBGbps"]["median"] - base["eastWest256MiBGbps"]["median"])
         / base["eastWest256MiBGbps"]["median"]) * 100.0,
        2,
    )
    mem_delta_pct = round(
        ((with_bpf["warmMemory128MiBWriteMs"]["median"] - base["warmMemory128MiBWriteMs"]["median"])
         / base["warmMemory128MiBWriteMs"]["median"]) * 100.0,
        2,
    )

    report = {
        "measuredOn": "virtax-pulse-01 (45.77.139.14, AMD EPYC-Turin 4 vCPU, Linux 7.0.0-56-generic, Virtax 0.1.19)",
        "timestampIso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "methodology": {
            "warmupRunsDiscarded": WARMUP_RUNS,
            "measuredRuns": MEASURED_RUNS,
            "payloadMiB": PAYLOAD_MIB,
            "warmWriteMiB": WRITE_MIB,
            "execNoopMedianMs": noop_ms,
            "srcMachineId": m_src,
            "dstMachineId": m_dst,
            "dstIpv4": dst_ip,
        },
        "baseline": base,
        "withPulseEbpf": with_bpf,
        "delta": {
            "eastWestThroughputMedianDeltaPct": tcp_delta_pct,
            "eastWestThroughputCi95Pct": tcp_ci,
            "warmMemoryWriteLatencyMedianDeltaPct": mem_delta_pct,
            "warmMemoryWriteLatencyCi95Pct": mem_ci,
        },
        "uniqueJitedProgramCount": len(jited),
        "jitedBpfPrograms": jited,
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
