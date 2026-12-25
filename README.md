# VirtaxPulse (`vx-pulse`)

![VirtaxPulse Cover](./assets/cover.png)

Zero-intrusion CO-RE BTF eBPF metering, Copy-on-Write (`Point` & Disk) lineage cost attribution, and a 3-stage `Machine/Hibernate` + `Host --wakes` quota circuit-breaker built natively on **Virtax `0.1.19`**.

VirtaxPulse targets three items on the official Virtax Roadmap (`eBPF programs`, `metering`, and `host & guest services`) without modifying `virtax-worker`, `virtax_host.ko`, or standard OCI guest images.

---

## 5-Second Judges' Quick-Check

| Check | Resource | What You Can Verify Immediately |
| --- | --- | --- |
| Live Cluster Console | [http://45.77.139.14:8088/](http://45.77.139.14:8088/) | Live Amsterdam Virtax `0.1.19` node (`Linux 7.0.0-56-generic`, `virtax_host.ko` ABI-2) running a 9-microVM CoW fork tree with real `Hibernate` and `Wake` actuation |
| Live Kernel Telemetry API | [http://45.77.139.14:8088/api/live](http://45.77.139.14:8088/api/live) | Real-time JSON stream from `/sys/fs/bpf/virtax-pulse`, `/sys/fs/bpf/virtax-net` (34 maps), `/proc/<vmm>/smaps_rollup` `Pss`, and `vx machine list` |
| Under-the-Hood Demo Video | [http://45.77.139.14:8088/?view=video](http://45.77.139.14:8088/?view=video) | 2-minute technical walkthrough (`<= 3:00` limit) covering live eBPF probes, 5-epoch CoW RAM inheritance, and HTTPS `Host --wakes` (`./demo.mp4`) |
| 1-Command Local Audit | `npm install && npm test && cargo test --workspace` | Runs 3 TypeScript `virtax/testing` gRPC integration suites + 6 Rust protocol/hook/eBPF unit suites in `< 2s` with zero credentials |

![VirtaxPulse Live Console](./assets/console-live.png)

---

## Why Generic Container or VPS Metering Fails on Virtax

1. **CoW Memory & Block Sharing Across `Point` Forks**: Capturing a `512 MiB` root machine into a Virtax `Point` (`pnt_bb8ef4e59550faaef68f`) and spawning 8 warm microVM clones provisions `4.50 GiB` of logical guest RAM while consuming only `260.5 MiB` (`0.25 GiB`) of host `virtax-vmm` Proportional Set Size (`Pss`) inside `virtax_host.ko`. Naive per-VM billing overcharges tenants by **`17.7x`** (and **`20.0x`** at 18 VMs: `459.7 MiB` `Pss` vs `9.00 GiB` provisioned).
2. **Cloned Guest RAM & Stale In-Guest Counters**: Because `Point` forks clone live guest physical pages directly, conventional guest agents wake up inside every fork carrying identical pre-snapshot memory counters, timestamps, and correlation IDs. Accurate epoch accounting requires explicit Virtax `virtax.init.Guest` lifecycle hooks (`before-capture`, `after-start-from-point`, `after-wake`).
3. **Unintended `Host --wakes` Revival by Public TLS Crawlers**: On our live Amsterdam cluster (`45.77.139.14`), Certificate Transparency scanners probed `https://wake-my2j83ux.45-77-139-14.sslip.io/` within 90 seconds of Let's Encrypt issuance. If a quota circuit-breaker calls `Machine/Hibernate` without first detaching the public `Host` route (`vx host route <id>` to `nowhere`), external scanners immediately wake the breached microVM back into worker RAM.

---

## Architecture & Virtax `0.1.19` Native Integration

```mermaid
flowchart LR
  subgraph Host["Linux 7.0 Worker (virtax-pulse-01 · 45.77.139.14)"]
    KMOD["virtax_host.ko (ABI 2)\nvirtax_memory_mkwrite / fault"]
    TAPS["virtax-x* Taps\n/sys/fs/bpf/virtax-net (34 maps)"]
    EBPF["pulse-ebpf (CO-RE BTF)\n3 kprobes (169B JIT) + TC_ACT_PIPE"]
    AGENT["pulse-agent (:9477)\nsmaps_rollup Pss + BPF reader"]
    HSVC["vx-pulse-host (10.64.255.210)\nHosted/WhoIs via worker.sock"]
  end

  subgraph Guests["CoW MicroVM Lineage (net_ed39f3f27fe1da16247d)"]
    ROOT["pulse-root (512 MiB)\nHOOK_BEFORE_CAPTURE #2"]
    PNT["Point pnt_bb8ef4e5\nShared CoW Memory Pages"]
    FORKS["pulse-fork-1..8\nHOOK_AFTER_START_FROM_POINT #3\nHOOK_AFTER_WAKE #5"]
  end

  subgraph Control["VirtaxPulse Control & SDK (@virtax-pulse/sdk)"]
    LEDGER["CoW Lineage DAG Ledger\nCluster/Events Raft Stream"]
    BRK["3-Stage Circuit-Breaker\n1. Machine/SetEgress\n2. Host/Route & Port/Route detach\n3. Machine/Hibernate + Host --wakes"]
    UI["pulse-console (:8088)\nLive Topology + Policy Composer"]
  end

  KMOD --> EBPF
  TAPS --> EBPF
  EBPF --> AGENT
  ROOT --> PNT --> FORKS
  FORKS -->|"Zero-egress 10.64.255.210"| HSVC
  AGENT --> LEDGER
  LEDGER --> BRK
  BRK -->|"gRPC :7400"| Host
  LEDGER --> UI
```

### Component Breakdown

| Component | Path | Virtax Primitive Used | Engineering Implementation |
| --- | --- | --- | --- |
| CO-RE BTF Kernel Probes | `crates/pulse-ebpf/` | `virtax_host.ko` symbols & `virtax-x*` tap netdevs | Attaches `kprobe/virtax_memory_mkwrite`, `kprobe/virtax_memory_fault`, and `kprobe/virtax_memory_map_pages` keyed by VMM `tgid`, plus `TC_ACT_PIPE` `sched_cls` ingress/egress counters on `virtax-x*` taps without touching `/sys/fs/bpf/virtax-net` |
| Worker Telemetry Exporter | `crates/pulse-agent/` | `virtax-vmm` processes & pinned BPF maps | Joins `/proc/<vmm-pid>/smaps_rollup` (`Rss`, `Pss`, `Shared_*`, `Private_Dirty`) with `/sys/fs/bpf/virtax-pulse/*` maps and exposes JSON + Prometheus endpoints on `127.0.0.1:9477` |
| Worker Host Service | `crates/pulse-host-svc/` | `[[cluster.host_services]]` (`10.64.255.210`) | Static `x86_64-unknown-linux-musl` OCI binary calling `/virtax.cluster.Hosted/WhoIs` over `worker.sock` so any guest VM can query its identity and quota receipt even when external egress is `deny 0.0.0.0/0` |
| In-Guest Lifecycle Hook Service | `crates/pulse-guest-svc/` | `[[cluster.guest_services]]` (`virtax.init.Guest`) | Static `musl` Unix-socket gRPC daemon on `/run/virtax/services/vx-pulse-guest.sock` sealing monotonic epochs on `Configure`, `before-capture` (syncing dirty pages), `after-start-from-point` (reseeding 8-byte `/dev/urandom` branch entropy), and `after-wake` (recording exact hibernation duration in ms) |
| CoW Lineage SDK & CLI | `packages/pulse-sdk/` | Official `virtax@0.1.19` gRPC SDK & `virtax/testing` | Consumes `Cluster/Events` to amortize shared `Point` memory and base CoW disk bytes across running sharers while charging dirty pages exclusively; drives the 3-stage circuit-breaker |
| Live Telemetry Console | `apps/pulse-console/` | Control API + `pulse-agent` live gateway | React + Vite interface serving real-time CoW DAG packet flows, deep-link machine receipts (`?machine=mch_...`), `cluster.toml` policy composer, and live `Hibernate` / `Wake` controls |

---

## Quantitative Benchmarks (Live Hardware: `45.77.139.14`)

All hardware benchmarks were executed on `virtax-pulse-01` (`45.77.139.14`, Vultr `VX1` Amsterdam, 4 vCPU AMD EPYC-Turin, 16 GiB RAM, Ubuntu 24.04 upgraded to Linux `7.0.0-56-generic` with `/sys/kernel/btf/vmlinux`, Virtax `0.1.19`). Full raw payloads are committed in [`BENCHMARK_LIVE_RESULTS.json`](./BENCHMARK_LIVE_RESULTS.json) and [`BENCHMARK_OVERHEAD_RESULTS.json`](./BENCHMARK_OVERHEAD_RESULTS.json).

### 1. CoW Memory Attribution vs. Naive Per-VM Billing

| Cluster Workload | Logical Provisioned RAM | Measured Host `virtax-vmm` `Pss` | Measured `Private_Dirty` | Naive Overbilling Factor | VirtaxPulse Ledger Property |
| --- | --- | --- | --- | --- | --- |
| 1 Root + 8 CoW `Point` Forks (9 x `512 MiB` running) | `4,608.0 MiB` (`4.50 GiB`) | `260.5 MiB` (`0.25 GiB`) | `208.1 MiB` | **`17.7x`** | $\sum \text{Effective}_i = \text{Physical Pool Footprint}$ (`< 1 KiB` drift) |
| 1 Root + 8 Forks (1 Fork Hibernated via Stage-3) | `4,608.0 MiB` (`4.50 GiB`) | `317.4 MiB` (`0.31 GiB`) | `263.8 MiB` | **`14.4x`** | Hibernated VM (`mch_937ac5a1`) drops to **`0 MiB`** worker RAM; shared CoW layer re-amortizes across 8 active sharers |
| 2 Roots + 16 CoW `Point` Forks (18 x `512 MiB` peak) | `9,216.0 MiB` (`9.00 GiB`) | `459.7 MiB` (`0.45 GiB`) | `396.9 MiB` | **`20.0x`** | `8,389` `virtax_memory_mkwrite` CoW page splits tracked across `116,965` faults |

### 2. A/B Kernel eBPF Dataplane Overhead (`5` Runs Each)

| Metric | Baseline (No Pulse eBPF) | With `pulse-ebpf` (`3 kprobes` + `TC_ACT_PIPE`) | Delta / Overhead | Probe Footprint |
| --- | --- | --- | --- | --- |
| East-West VM-to-VM `256 MiB` TCP Throughput (median) | `8.057 Gbps` | `8.221 Gbps` | `+2.04%` (zero degradation, within variance) | `pulse_tap_tx`: `478 B` JITed / `pulse_tap_rx`: `263 B` JITed |
| Warm `128 MiB` Memory Page-Write Latency (median) | `26.27 ms` | `26.48 ms` | **`+0.80%`** (`+0.21 ms`) | `pulse_virtax_mkwrite`: **`169 B` JITed** (`288 B` xlated) |
| `vx-pulse-host` (`10.64.255.210`) `Hosted/WhoIs` Auth Latency | `2.311 ms` | `2.295 ms` | `-0.69%` (`0.00 ms` penalty) | Unix socket `/run/virtax-worker/worker.sock` |

### 3. End-to-End Lifecycle & 5-Epoch CoW Guest Hook Verification

Measured on `mch_937ac5a1301627849a34` (`pulse-fork-8`) forked from `pnt_bb8ef4e59550faaef68f`:

| Epoch | Virtax Lifecycle Event | Branch Entropy (`/dev/urandom`) | Measured Operation Latency | Verified Invariant |
| --- | --- | --- | --- | --- |
| `#1` | `Guest/Configure` on `pulse-root` boot | `5f213b8a79005d43` | `4,298.2 ms` (cold OCI pull + boot) | Initial tenant config (`alpha-lab`) sealed |
| `#2` | `HOOK_BEFORE_CAPTURE` before `Point` creation | `2f5fcd7dad340fa2` | `1,049.1 ms` (`Point` capture ready) | Dirty filesystem buffers synced prior to CoW freeze |
| `#3` | `HOOK_AFTER_START_FROM_POINT` on `pulse-fork-8` | `a2b9a75bcd643485` | `2,569.8 ms` (median across 8 parallel forks) | Inherited epochs `#1..#2` in CoW RAM + reseeded unique fork entropy |
| `#4` | `HOOK_BEFORE_CAPTURE` on Stage-3 `Machine/Hibernate` | `d4efa3742e64330f` | `1,486.1 ms` (worker RAM freed to `0 MiB`) | `Host/Route` detached; `56 KiB` guest dirty pages flushed |
| `#5` | `HOOK_AFTER_WAKE` via external HTTPS `Host --wakes` | `935a7a22f94d8120` | `1,223.1 ms` (`HTTP/2 200 virtax-pulse-ok`) | Exact `hibernation_duration_ms: 2113` recorded; zero compute billed while frozen |

Under Stage-1 `Machine/SetEgress` lockdown (`deny 0.0.0.0/0` on `mch_3c26f56b8ef8eee098ed`, applied in `377.4 ms`), external traffic to `1.1.1.1` was dropped (`externalBlockedUnderZeroEgress: true`) while internal queries to `http://10.64.255.210/v1/whoami` succeeded (`hostServiceReachableUnderZeroEgress: true`).

---

## How to Run & Verify

### 1. Zero-Secret Offline Verification (macOS or Linux, `< 2` Minutes)

Requires Node.js `>= 22` and Rust `>= 1.80` (`cargo`). No live cluster or API key is required; the TypeScript test suite boots Virtax's official `virtax/testing` wire-compatible gRPC control plane locally.

```bash
# 1. Install workspace dependencies and run the virtax/testing integration suite (3/3 tests)
npm install
npm test

# 2. Run the CLI fork-storm & 3-stage circuit-breaker verification report
npm run build --workspace=@virtax-pulse/sdk
node packages/pulse-sdk/dist-test/src/cli.js verify

# 3. Run all Rust protocol, GuestService hook, HostService WhoIs, and eBPF classifier tests (6/6 tests)
cargo test --workspace

# 4. Launch the interactive web console locally (falls back to verified Amsterdam telemetry if offline)
npm run dev:console
```

### 2. Deploying on a Real Virtax `0.1.19` Cluster (Linux `6.17+` / `7.0` with BTF & KVM)

1. Build static `x86_64-unknown-linux-musl` OCI service binaries and push `vx-pulse-host` and `vx-pulse-guest` to your cluster registry:
   ```bash
   ./deploy/build-services-linux.sh
   ```
2. Register `[[cluster.host_services]]` (`at = "10.64.255.210"`) and `[[cluster.guest_services]]` (`hooks = ["before-capture", "after-start-from-point", "after-wake"]`) in `cluster.toml` following [`deploy/cluster.single-node.toml.example`](./deploy/cluster.single-node.toml.example), then apply with `virtax-install up cluster.toml`.
3. Compile and auto-attach the CO-RE BTF kernel probes against the running host kernel's `/sys/kernel/btf/vmlinux`:
   ```bash
   bpftool btf dump file /sys/kernel/btf/vmlinux format c > crates/pulse-ebpf/bpf/vmlinux.h
   clang-18 -O2 -g -target bpf -D__TARGET_ARCH_x86 -Icrates/pulse-ebpf/bpf \
     -c crates/pulse-ebpf/bpf/pulse_ebpf.bpf.c -o /opt/virtax-pulse/ebpf/pulse_ebpf.bpf.o
   mkdir -p /sys/fs/bpf/virtax-pulse
   bpftool prog loadall /opt/virtax-pulse/ebpf/pulse_ebpf.bpf.o /sys/fs/bpf/virtax-pulse \
     pinmaps /sys/fs/bpf/virtax-pulse autoattach
   ```
4. Start `pulse-agent` (`127.0.0.1:9477`) and run the live hardware benchmark against your cluster:
   ```bash
   VIRTAX_API=<control-ip>:7400 VIRTAX_API_KEY=<operator-key> \
     node packages/pulse-sdk/dist-test/src/cli.js live-bench
   ```

---

## Repository Layout

```text
.
├── apps/pulse-console/          # React + Vite live topology visualizer & cluster.toml policy composer
├── assets/                      # Brand mark (512x512), 16:9 architecture cover, and live console capture
├── crates/
│   ├── pulse-ebpf-common/       # Shared #[repr(C)] no_std BPF map structs & Virtax CIDR classifier
│   ├── pulse-ebpf/              # CO-RE BTF C probes (pulse_ebpf.bpf.c) + aya-ebpf Rust crate
│   ├── pulse-protocol/          # Wire-exact prost definitions for virtax.init.Guest & virtax.cluster.Hosted
│   ├── pulse-guest-svc/         # Unix-socket gRPC GuestService (5-epoch CoW & hibernate lifecycle hooks)
│   ├── pulse-host-svc/          # Worker HostService (10.64.255.210) authenticating VMs via Hosted/WhoIs
│   └── pulse-agent/             # Worker smaps_rollup Pss + pinned BPF telemetry exporter (:9477)
├── deploy/                      # Static musl build script, example cluster.toml, and HTTP Range console gateway
├── packages/pulse-sdk/          # @virtax-pulse/sdk CoW lineage ledger, 3-stage breaker, vx-pulse CLI & tests
├── proto/virtax/                # Vendored official Virtax 0.1.19 .proto definitions (Apache-2.0)
├── BENCHMARK_LIVE_RESULTS.json  # Verified 9-VM / 18-VM CoW fork, hibernate, and wake hardware telemetry
└── BENCHMARK_OVERHEAD_RESULTS.json # Verified 5-run A/B kernel eBPF throughput & memory write benchmark
```

---

## What Was Built During the Hackathon

Every application, kernel probe, service daemon, SDK module, test suite, and UI component in this repository was designed, implemented, and deployed from scratch during the **Virtax Holiday Hackathon** (December 24–25, 2026):

1. **CO-RE BTF eBPF Dataplane (`crates/pulse-ebpf`, `crates/pulse-ebpf-common`, `crates/pulse-agent`)**: Authored from scratch against `virtax_host.ko` (`ABI 2`) kernel symbols (`virtax_memory_mkwrite`, `virtax_memory_fault`, `virtax_memory_map_pages`) and `virtax-x*` tap interfaces on Linux `7.0.0-56-generic`.
2. **Native Virtax Host & Guest Services (`crates/pulse-protocol`, `crates/pulse-host-svc`, `crates/pulse-guest-svc`)**: Authored from scratch in static `musl` Rust implementing `virtax.cluster.Hosted/WhoIs` and `virtax.init.Guest` (`Configure` + `Hook` across `before-capture`, `after-start-from-point`, and `after-wake`).
3. **CoW Lineage Attribution Engine & 3-Stage Circuit-Breaker (`packages/pulse-sdk`)**: Authored from scratch on top of the official `virtax@0.1.19` TypeScript SDK and `virtax/testing` harness.
4. **Live Amsterdam Cluster & Interactive Console (`apps/pulse-console`, `deploy/serve_console.py`)**: Built and deployed live at `http://45.77.139.14:8088/` backed by a dedicated bare-metal-KVM Virtax `0.1.19` node (`virtax-pulse-01`).

Pre-existing third-party dependencies are standard open-source packages (`virtax@0.1.19`, `tonic`, `prost`, `axum`, `tokio`, `react`, `vite`) plus the unmodified `.proto` schema files in `proto/virtax/` copied from the official `virtax@0.1.19` SDK (`Apache-2.0`).

---

## License

Apache-2.0 for all user-space Rust crates, TypeScript SDK/CLI packages, and web console code; `GPL-2.0-only` (or `Dual MIT/GPL`) for Linux kernel eBPF probe code under `crates/pulse-ebpf/` as required by the kernel BPF verifier. See [`LICENSE`](./LICENSE).
