# VirtaxPulse (`vx-pulse`) — Architecture & 9-Day Championship Plan

- **Track**: `ai-whitehat-hunter` / `track9-virtax-hackathon`
- **Target**: Virtax Holiday Hackathon (`$15,000` pool, `$10,000` 1st place)
- **Hard Deadline**: `2027-01-02 23:59 CET` = **`2027-01-03 06:59 CST (UTC+8)`**
- **Pinned Virtax Release**: `0.1.19` (`https://storage.googleapis.com/virtax-releases/releases/0.1.19`)

---

## 1. Core Thesis (Zero-Wrapper, Virtax-Native Infrastructure)

**VirtaxPulse** adds zero-intrusion **kernel-level metering, CoW `Point` lineage cost attribution, and sub-second quota circuit-breaking** to any Virtax cluster—directly answering three items on the official Virtax Roadmap (`eBPF programs`, `metering`, and `host & guest services`) without patching `virtax-worker` or requiring custom base images.

### Why Generic VPS / Container Metering Breaks on Virtax (and How We Solve It)

1. **CoW Memory & Disk Forking (`Point`s)**:
   - On Virtax, a 2 GiB machine captured into a `Point` (`0.118s`) and forked into 20 warm clones (`0.087s` each) shares base memory layers inside `virtax_host.ko` and base CoW disk blocks in the pool.
   - Naive per-VM billing either **20x double-charges** shared memory/disk or misses dirty-page divergence.
   - **VirtaxPulse Lineage Ledger** consumes the Raft `Cluster/Events` stream (`MachineCreated`, `MachinePhase`, `PointCaptured`, `PointReady`, `MachineMoved`) + host `virtax-vmm` / memory stats to build a live **Machine–Point–Disk DAG**, separating **shared ancestor footprint** (amortized across active descendants) from **exclusive delta RSS / dirty block I/O / egress bytes**.
2. **Exact Sub-Second Epoch Boundaries Across Snapshot / Fork / Hibernate**:
   - Standard agents inside a forked or woken VM inherit stale counters and duplicate metric timestamps.
   - **`vx-pulse-guest` (`GuestService`, static `musl` Rust binary)** implements `virtax.init.Guest` (`Configure` + `Hook` on `/run/virtax/services/vx-pulse-guest.sock`) for all three Virtax lifecycle hooks:
     - `HOOK_BEFORE_CAPTURE`: flushes in-guest application/FS counters and seals the pre-point accounting epoch (`< 50ms`, well inside the 5s budget).
     - `HOOK_AFTER_START_FROM_POINT`: resets fork-local epoch sequence, re-seeds branch correlation ID, and tags telemetry with parent `Point` lineage.
     - `HOOK_AFTER_WAKE`: records hibernation duration (zero compute charge while hibernated, pool retention charge only) and opens a fresh wake epoch.
3. **Zero-Config Tenant Self-Query & Egress-Bypassing Telemetry**:
   - **`vx-pulse-host` (`HostService`, static `musl` Rust binary)** runs per worker (`--listen=10.64.255.210`, `--config=`, `--worker=`), calling `virtax.cluster.Hosted/WhoIs` over the worker Unix socket to authenticate any calling VM by source `/32` IP (even when the VM's egress firewall is `none`), and `Hosted/Call` to query `vx-pulse-guest` on the local worker.
4. **Non-Intrusive Host eBPF Dataplane (`vx-pulse-ebpf`)**:
   - Virtax already pins its tap packet router under `/sys/fs/bpf/virtax-net`.
   - `vx-pulse-ebpf` (Rust `aya`, BTF-enabled on Linux `6.17+`) attaches **strictly read-only / non-interfering** observability probes (tap `tcx` / tracepoints `netif_receive_skb` / `sched_switch` / block & `virtax-vmm` PID tracking) so Virtax's own tap program and `node-guard` remain 100% untouched, targeting **`< 1.5%` throughput/latency overhead** verified via head-to-head `iperf3` + `fio` + `vx` fork-storm benchmarks.
5. **Automated Quota Circuit-Breaker**:
   - Configurable per-machine / per-lineage budgets (egress bytes, PPS anomaly, CPU-seconds, dirty-memory ceiling) trigger deterministic Control API actions:
     1. **Soft Throttle / Egress Lockdown** (rewrite net device egress rules to internal-only);
     2. **Port Unroute** (`Port/Route` detach public ingress);
     3. **Sub-200ms Freeze** (`Machine/Hibernate` — frees worker RAM/vCPU in `~0.16s` while preserving 100% state in the pool until budget top-up, optionally paired with `Host --wakes`).

---

## 2. Four-Component Deliverable Architecture

| Component | Stack | Role |
| --- | --- | --- |
| **`crates/pulse-ebpf` & `crates/pulse-agent`** | Rust + `aya` (Linux `6.17+` BTF) | Host eBPF collector mapping tap interfaces & `virtax-vmm` PIDs to `mch_*` IDs; exports OTLP/Prometheus metrics + streams live ringbuf telemetry to the ledger. |
| **`crates/pulse-host-svc` & `crates/pulse-guest-svc`** | Rust (`x86_64-unknown-linux-musl` static OCI images) | Native Virtax `[[cluster.host_services]]` (`virtax.cluster.Hosted` `WhoIs` + `Call`) and `[[cluster.guest_services]]` (`virtax.init.Guest` `before-capture` / `after-start-from-point` / `after-wake`). |
| **`packages/pulse-sdk` & `vx-pulse` CLI** | TypeScript (`virtax@0.1.19` + `virtax/testing`) | Lineage DAG attribution engine, quota policy controller, CLI (`vx-pulse top`, `vx-pulse tree`, `vx-pulse budget`, `vx-pulse bench`), and offline deterministic test suite backed by `virtax/testing` fake control plane. |
| **`apps/pulse-console`** | Obsidian Telemetry Web UI (React/Vite + live WebSocket/replay) | Kinetic real-time CoW `Point` lineage DAG, packet/resource flow gauges, 1-click fork-storm & quota-hibernate live trigger (plus zero-secret deterministic replay mode for judges). |

---

## 3. 9-Day Execution Schedule (2026-12-24 → 2027-01-03 06:59 CST)

- **Day 0–1 (Dec 24–25) — Preflight & Virtax `0.1.19` Cluster Bring-Up**:
  - Read-only preflight on Linux server (`uname -r`, `/dev/kvm`, distro/GCC headers, NIC, ports, disk).
  - Boot kernel `>= 6.17` if needed; run `virtax-install up cluster.toml` (`0.1.19` single-node); verify `vx` from local macOS (`darwin-arm64`), inspect live `/sys/fs/bpf/virtax-net`, tap naming, and `virtax-vmm` process layout.
- **Day 2–3 (Dec 26–27) — Host eBPF Collector + Host/Guest Services**:
  - Implement & attach `pulse-ebpf` + `pulse-agent` on the live Linux worker; verify zero interference with Virtax tap eBPF and `node-guard`.
  - Build static `musl` OCI images for `pulse-host-svc` and `pulse-guest-svc`; register in `cluster.toml` and verify `WhoIs`, `Call`, and all 3 `Point`/hibernate hooks live.
- **Day 4–5 (Dec 28–29) — CoW Lineage Ledger, Quota Circuit-Breaker & SDK/CLI**:
  - Build `Cluster/Events` Raft state machine + amortized CoW `Point`/Disk attribution engine + automated `hibernate` / egress lockdown policy loop.
  - Ship full unit/integration tests against `virtax/testing` + live cluster end-to-end tests.
- **Day 6 (Dec 30) — Quantitative Benchmarks & Obsidian Telemetry Console**:
  - Run reproducible head-to-head benchmarks (`iperf3` throughput, `fio` 4K `fsync`, 16-way `Point` fork storm overhead & CoW memory attribution accuracy: naive vs. VirtaxPulse).
  - Build `pulse-console` interactive visualizer connected to the live cluster + deterministic replay snapshot.
- **Day 7 (Dec 31) — Studio Demo Video (`<= 2:45`, Cold Open + Live Under-the-Hood Proof) & Zero-Slop README**:
  - Record real terminal + live Virtax cluster + console telemetry (`<= 3:00` hard cap); pass `unslop` and visual QC.
- **Day 8 (Jan 1–2) — Re-Check Rules (`T-48h`), Public Repo Audit & Early Submission**:
  - Verify public GitHub repo from clean checkout, submit at `virtax.dev/hackathon/submit/` at least 12–18 hours before `2027-01-03 06:59 CST` (keep live server up for judge inspection: `"We may ask to see an entry run"`).
