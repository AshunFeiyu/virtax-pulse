# VirtaxPulse (`vx-pulse`)

![VirtaxPulse Cover](./assets/cover.png)

CO-RE BTF eBPF metering, Copy-on-Write (`Point`) memory attribution reconciled against `/proc/<vmm>/smaps_rollup` `Pss`, and a cumulative 3-stage `Machine/Hibernate` + `Host --wakes` circuit-breaker built natively on **Virtax `0.1.19`**.

VirtaxPulse targets three items on the Virtax Roadmap (`eBPF programs`, `metering`, and `host & guest services`) without modifying `virtax-worker`, `virtax_host.ko`, or standard OCI guest images.

---

## 5-Second Judges' Quick-Check

| Check | Resource | What You Can Verify Immediately |
| --- | --- | --- |
| Live Cluster Console | [http://45.77.139.14:8088/](http://45.77.139.14:8088/) | Live Amsterdam Virtax `0.1.19` node (`Linux 7.0.0-56-generic`, `virtax_host.ko` ABI-2) with real-time `smaps_rollup` `Pss` + `tcx` tap counters (`synthetic: false`). Use Judge Action PIN **`virtax-0119`** to toggle live `Hibernate` / `Wake` on `pulse-fork-8`. |
| Live Kernel Telemetry API | [http://45.77.139.14:8088/api/live](http://45.77.139.14:8088/api/live) | Real-time JSON joined 1:1 from `vx machine list`, `/proc/<vmm>/fdinfo/*` -> `VIRTAX_TAPS`, `/proc/<vmm>/smaps_rollup`, and `/sys/fs/bpf/virtax-pulse`. Live `Pss` fluctuates as VMs serve HTTP traffic, hibernate, or wake; committed benchmark snapshots appear separately under `benchmarkSnapshot`. |
| Health Endpoint | [http://45.77.139.14:8088/api/health](http://45.77.139.14:8088/api/health) | Returns `200 {"ok": true, "service": "virtax-pulse-console"}`; unknown `/api/*` and non-existent paths return `404` JSON. |
| Under-the-Hood Demo Video | [https://www.youtube.com/watch?v=8XMZbSnPJ1g](https://www.youtube.com/watch?v=8XMZbSnPJ1g) | 2:25 `1440p` VP9 walkthrough covering live `tcx` probes, 5-epoch fork-aware `GuestService`, and `Host --wakes` (direct MP4 mirror: [http://45.77.139.14:8088/demo.mp4](http://45.77.139.14:8088/demo.mp4)). |
| 1-Command Offline Audit | `npm install && npm test && cargo test --workspace` | Runs **18 automated tests** (`7` TypeScript + `11` Rust) with zero credentials in under `2s`. |

![VirtaxPulse Live Console](./assets/console-live.png)

---

## Three Virtax-Specific Problems Addressed

1. **CoW Memory Sharing Across `Point` Forks**: Capturing a `512 MiB` root machine into a Virtax `Point` (`pnt_995b1c7ebe8c9d28d0e6`) and spawning 8 warm microVMs provisions `4,608.0 MiB` (`4.50 GiB`) of logical guest RAM. In our post-fork snapshot ([`BENCHMARK_LIVE_RESULTS.json`](./BENCHMARK_LIVE_RESULTS.json), `2026-12-25T07:42:20Z`), the sum of host `virtax-vmm` `smaps_rollup` `Pss` is **`213.1 MiB`** (`223,484,928 B`), a **`21.62x`** gap versus naive per-VM billing (`187.1 MiB` / **`24.63x`** while `pulse-fork-8` is hibernated). Backing sparse `pool.img` storage occupies **`522.3 MiB`** allocated out of `80.00 GiB` logical pool size.
2. **Cloned Guest Identity & Stale Counters**: Because `Point` forks clone live guest RAM, a forked daemon wakes carrying the root machine's pre-snapshot state. VirtaxPulse's `vx-pulse-guest` listens to `virtax.init.Guest` (`before-capture`, `after-start-from-point`, `after-wake`), calls `http://10.64.255.210/v1/whoami` on fork startup to refresh `machine_id`, records `forked_from_machine_id` and `parent_point_id`, and reseeds 8-byte `/dev/urandom` branch entropy at every epoch.
3. **Public TLS Scanners Waking Hibernated `Host --wakes` VMs**: Certificate Transparency scanners probe newly issued `sslip.io` certificates within minutes. Calling `Machine/Hibernate` without first detaching the public `Host` route allows external crawlers to immediately wake breached microVMs. `HibernateCircuitBreaker` executes `Machine/SetEgress` -> `Host/Route` + `Port/Route` detach -> `Machine/Hibernate` cumulatively (even on a direct `NORMAL` -> `HIBERNATE_FREEZE` jump) and persists detached route IDs in machine labels so `replenishAndWake` survives process restarts.

---

## Architecture & Virtax `0.1.19` Integration

```mermaid
flowchart LR
  subgraph Host["Linux 7.0 Worker (virtax-pulse-01 · 45.77.139.14)"]
    KMOD["virtax_host.ko (ABI 2)\nvirtax_memory_mkwrite / fault"]
    TAPS["virtax-x* Taps\ntcx/ingress at_the_machine"]
    EBPF["pulse-ebpf (CO-RE BTF, GPL-2.0-only)\n3 kprobes (425B) + tcx TCX_NEXT"]
    AGENT["pulse-agent (127.0.0.1:9477)\nfdinfo + VIRTAX_TAPS + smaps_rollup"]
    HSVC["vx-pulse-host (10.64.255.210)\nWhoIs + Bearer /v1/quotas/sync"]
  end

  subgraph Guests["CoW MicroVM Lineage (net_5297a356a26b7da8394b)"]
    ROOT["pulse-root (mch_19cc1ca4)\nconfigured #1 · before-capture #2"]
    PNT["Point pnt_995b1c7e\nShared CoW Memory Pages"]
    FORKS["pulse-fork-1..8\nafter-start-from-point #3\nafter-wake #5 (forked_from root)"]
  end

  subgraph Control["Control & SDK (@virtax-pulse/sdk)"]
    LEDGER["CoW Lineage DAG Ledger\nsmaps_rollup Pss Reconciliation"]
    BRK["Cumulative 3-Stage Breaker\n1. Machine/SetEgress\n2. Host/Route & Port/Route detach\n3. Machine/Hibernate + label persist"]
    UI["pulse-console (:8088)\nPIN-Protected Live Gateway"]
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

| Component | Path | Virtax Primitive Used | Implementation Detail |
| --- | --- | --- | --- |
| CO-RE BTF Kernel Probes | `crates/pulse-ebpf/` | `virtax_host.ko` symbols & `virtax-x*` tap `tcx` hooks | Single authoritative C eBPF dataplane (`GPL-2.0-only`). `is_virtax_vmm_tgid()` inspects `task->group_leader->comm == "virtax-vmm"` to filter out unrelated processes while capturing `tokio-rt-worker` threads. `pulse_tap_tx` (`tcx/ingress`) and `pulse_tap_rx` (`tcx/egress`) return `TCX_NEXT` (`-1`) so probes run before Virtax's `at_the_machine` redirector without altering packets. Tap classification counts all Ethernet frames (IPv4/IPv6/ARP) before IPv4 CIDR matching. |
| Worker Telemetry Exporter | `crates/pulse-agent/` | `virtax-vmm` processes & `/sys/fs/bpf/virtax-net/VIRTAX_TAPS` | Default bind `127.0.0.1:9477`. Joins each `virtax-vmm` PID 1:1 via `/proc/<pid>/fdinfo/*` (`iff: virtax-x*`) and `VIRTAX_TAPS` (`ifindex -> guest_ipv4`), parses `smaps_rollup` (`shared_amortized_pss_bytes + private_bytes == pss_bytes`), checks real `bpftool -j net show` attachment (reporting `attach_error` on failure), and reads `/var/lib/virtax/pool.img` sparse allocation. |
| Worker Host Service | `crates/pulse-host-svc/` | `[[cluster.host_services]]` (`10.64.255.210`) | Static `musl` OCI binary calling `/virtax.cluster.Hosted/WhoIs` over `worker.sock`. `POST /v1/quotas/sync` requires `Authorization: Bearer <sync_token>` (`401`/`403` otherwise); `sync_token` is stripped from `/v1/whoami` responses. |
| In-Guest Lifecycle Hook Service | `crates/pulse-guest-svc/` | `[[cluster.guest_services]]` (`virtax.init.Guest`) | Static `musl` Unix-socket gRPC daemon sealing monotonic epochs on `Configure`, `before-capture`, `after-start-from-point`, and `after-wake`. Queries `10.64.255.210/v1/whoami` on fork startup and wake to refresh `machine_id` and record `forked_from_machine_id` and `parent_point_id`. |
| CoW Lineage SDK & CLI | `packages/pulse-sdk/` | Official `virtax@0.1.19` gRPC SDK & `virtax/testing` | Reconciles ledger attribution directly to real `smaps_rollup` `Pss` (`0 B` drift), handles multi-depth nested `Point` trees, and runs the cumulative 3-stage `HibernateCircuitBreaker` with label-persisted route recovery. |
| Live Console & Gateway | `apps/pulse-console/`, `deploy/serve_console.py` | Control API + `pulse-agent` JSON | Zero synthetic machine fields. `1.5s` TTL cache, bounded concurrency (`32`), `os.path.commonpath` static guard, `404` JSON on unknown paths, `64 KiB` chunked HTTP `206` MP4 streaming, and `X-Pulse-Pin`-protected `POST /api/action` (`400`/`401`/`429` JSON handling). |

---

## Verified Measurements (`45.77.139.14`)

Hardware: Vultr `VX1` Amsterdam (`virtax-pulse-01`), 4 vCPU AMD EPYC-Turin, 16 GiB RAM, Ubuntu 24.04 on Linux `7.0.0-56-generic` (`virtax_host.ko` ABI-2), Virtax `0.1.19`. Raw JSON payloads: [`BENCHMARK_LIVE_RESULTS.json`](./BENCHMARK_LIVE_RESULTS.json) and [`BENCHMARK_OVERHEAD_RESULTS.json`](./BENCHMARK_OVERHEAD_RESULTS.json).

### 1. Live Snapshot vs. Committed Benchmark Snapshot

| Measurement | Provisioned RAM | Measured `virtax-vmm` `Pss` | Measured `Private_Dirty` | Ratio vs. Per-VM Billing | Drift vs. `smaps_rollup` |
| --- | --- | --- | --- | --- | --- |
| Post-fork 9 running VMs (`BENCHMARK_LIVE_RESULTS.json`, `2026-12-25T07:42:20Z`) | `4,608.0 MiB` (`4.50 GiB`) | `213.1 MiB` (`223,484,928 B`) | `189.9 MiB` (`199,118,848 B`) | **`21.62x`** | **`0 B`** |
| Same 9 VMs with `pulse-fork-8` hibernated (`0 MiB` worker RAM) | `4,608.0 MiB` (`4.50 GiB`) | `187.1 MiB` (`196,200,448 B`) | — | **`24.63x`** | **`0 B`** |

Live `/api/live` reflects current host memory residency as VMs serve HTTP traffic, hibernate, or wake; values naturally rise above the cold post-fork `213.1 MiB` snapshot as guests write pages. Note that `mkwriteCalls` (`5,438` in the snapshot, `66,968` faults) measures `virtax-vmm`-filtered `virtax_memory_mkwrite` kprobe entry hits. Disk attribution reports logical vs sparse `pool.img` allocation (`522.3 MiB / 80.00 GiB`) rather than claiming per-disk CoW savings in the snapshot (`naiveTotalDiskBytes == truePhysicalDiskBytes`).

### 2. Statistical A/B Kernel eBPF Dataplane Overhead (`n = 20` + `2` Warm-Ups)

Executed via [`deploy/bench_ebpf_overhead.py`](./deploy/bench_ebpf_overhead.py) between `pulse-fork-1` (`mch_8b7e597f9f4586b7b185`) and `pulse-fork-2` (`mch_54ea4ca1e45a980b5ff3`, `10.64.0.4`) using kernel-`sendfile()` `httpd` + `wget` (`256 MiB` payload), with `bpftool prog show` confirming **5 unique JITed programs** (`0` duplicates).

| Metric | Baseline (No Pulse eBPF) | With `pulse-ebpf` (`5` Unique Progs) | Median Delta & 95% Bootstrap CI | Kernel Footprint |
| --- | --- | --- | --- | --- |
| East-West `256 MiB` TCP Throughput (median / p95 / stddev) | `8.935` / `9.825` / `0.600 Gbps` | `8.879` / `11.370` / `1.018 Gbps` | `-0.63%` (`[-4.39%, +4.62%]`) | `pulse_tap_tx`: `477 B` JIT / `pulse_tap_rx`: `208 B` JIT (`TCX_NEXT`) |
| `tap_counters` Kernel BPF Map Delta (20 × `256 MiB`) | `0` pkts / `0 B` | **`121,232` pkts / `5,376,716,472 B` (`5.01 GiB`)** | Exact match on both TX and RX (`east_west_bytes`) | `BPF_MAP_TYPE_HASH` |
| Warm `128 MiB` Memory Write Latency (median / p95 / stddev) | `12.604` / `13.135` / `0.314 ms` | `13.373` / `14.190` / `0.438 ms` | **`+6.10%`** (`+0.77 ms`, `[+4.53%, +7.73%]`) | `3` kprobes: `425 B` JIT each (`group_leader->comm` read on entry) |
| `vx-pulse-host` (`10.64.255.210`) `WhoIs` Median Latency (`n=20`) | `1.318 ms` | `1.127 ms` | `-0.191 ms` (within noise) | Unix socket `worker.sock` |

Honest measurement note: `warmMemoryWriteLatencyMedianDeltaPct` shows a statistically measurable `+6.10%` (`+0.77 ms`) write-path overhead because each `virtax_memory_mkwrite` / `fault` / `map_pages` kprobe invocation reads `task->group_leader->comm` via `bpf_probe_read_kernel`. Replacing that string read with a user-space-populated `tgid` allowlist map is the logical next optimization. East-West TCP throughput (`-0.63%`, CI spanning zero) shows no measurable throughput regression across `5.01 GiB` of live `tcx` packet inspection.

### 3. Five-Epoch Fork-Aware `GuestService` & Circuit-Breaker Timings

Measured on `pulse-fork-8` (`mch_55a476473e7eeca9548d`), forked from `pulse-root` (`mch_19cc1ca41e11bf25310a`) via `pnt_995b1c7ebe8c9d28d0e6`:

| Epoch | Moment | Recorded `machine_id` | `forked_from_machine_id` | `parent_point_id` | Entropy | Latency / Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `#1` | `configured` | `mch_19cc1ca4...` | `null` | `null` | `4c54eec70f02fdbd` | `3,727.5 ms` cold OCI boot |
| `#2` | `before-capture` | `mch_19cc1ca4...` | `null` | `null` | `b089d0b4589104fd` | `833.2 ms` `Point` capture |
| `#3` | `after-start-from-point` | **`mch_55a47647...`** | **`mch_19cc1ca4...`** | **`pnt_995b1c7e...`** | `3fbe60116d68dcb1` | `2,971.7 ms` median fork (`8`-way total `24.18 s`) |
| `#4` | `before-capture` | **`mch_55a47647...`** | **`mch_19cc1ca4...`** | **`pnt_995b1c7e...`** | `b94fe9646f19f0d2` | Stage-2 `Host/Route` detach `494.3 ms` + Stage-3 `Hibernate` `1,160.9 ms` |
| `#5` | `after-wake` | **`mch_55a47647...`** | **`mch_19cc1ca4...`** | **`pnt_995b1c7e...`** | `2f2f68177cece832` | `1,373.2 ms` wake; `hibernation_duration_ms: 4899` |

Under Stage-1 `Machine/SetEgress` lockdown (`637.7 ms`, `deny 0.0.0.0/0` on `pulse-fork-7` `mch_e461bf076ea2e403c147`), external egress to `1.1.1.1` was blocked (`externalBlockedUnderZeroEgress: true`) while internal `10.64.255.210` remained reachable (`hostServiceReachableUnderZeroEgress: true`) and `/v1/quota` returned a Bearer-synced receipt (`stage: "THROTTLE_EGRESS"`, `cost_units: 0.0291`). Unauthenticated `POST /v1/quotas/sync` returns `HTTP 401`.

---

## How to Run & Verify

### 1. Zero-Secret Offline Verification (macOS or Linux, `< 2` Minutes)

Requires Node.js `>= 22` and Rust `>= 1.80`.

```bash
npm install
npm test                  # 7 TypeScript tests (CoW DAG, smaps drift, cumulative Host/Route detach + restart, real node:http2 gRPC Guest svc)
cargo test --workspace    # 11 Rust tests (ABI struct parity, golden raw-wire PlacedMachine, async WhoIs fork refresh, Bearer 401 guard)
npm run dev:console       # Optional local console UI dev server
```

### 2. Deploying on a Real Virtax `0.1.19` Cluster (Linux `6.17+` / `7.0` with BTF & KVM)

1. Build static `musl` OCI binaries with `./deploy/build-services-linux.sh` and push both tag (`:0.2.0`) and `sha256_<digest>` manifests to your cluster registry.
2. Configure `[[cluster.host_services]]` (`10.64.255.210`, with `sync_token`) and `[[cluster.guest_services]]` in `cluster.toml` following [`deploy/cluster.single-node.toml.example`](./deploy/cluster.single-node.toml.example) and run `virtax-install up cluster.toml`.
3. Compile `crates/pulse-ebpf/bpf/pulse_ebpf.bpf.c` against `/sys/kernel/btf/vmlinux` and run [`deploy/reload_ebpf.sh`](./deploy/reload_ebpf.sh) (uses `libbpf.so.1` `bpf_prog_detach2` to cleanly reload `pulse_tap_*` without touching Virtax's `at_the_machine` link).
4. Start `pulse-agent` (`127.0.0.1:9477`) and reproduce both benchmarks:
   ```bash
   VIRTAX_API=<control-ip> VIRTAX_API_KEY=<key> VIRTAX_SSH_HOST=root@<worker-ip> \
     PULSE_SYNC_TOKEN=<token> node packages/pulse-sdk/dist-test/src/cli.js live-bench --keep-live > BENCHMARK_LIVE_RESULTS.json
   python3 deploy/bench_ebpf_overhead.py > BENCHMARK_OVERHEAD_RESULTS.json
   ```

---

## Repository Layout

```text
.
├── apps/pulse-console/             # React + Vite live console, policy composer & fast-streaming demo.mp4
├── assets/                         # Brand mark, 16:9 architecture cover, and live console capture
├── crates/
│   ├── pulse-ebpf-common/          # Shared #[repr(C)] no_std map structs (72B / 24B ABI parity) + CIDR classifier
│   ├── pulse-ebpf/bpf/             # Authoritative Linux CO-RE BTF C probes (GPL-2.0-only, tcx TCX_NEXT)
│   ├── pulse-protocol/             # Wire-exact prost definitions + golden raw-wire PlacedMachine test
│   ├── pulse-guest-svc/            # Unix-socket gRPC GuestService (5-epoch fork-aware WhoIs refresh)
│   ├── pulse-host-svc/             # Worker HostService (10.64.255.210, WhoIs + Bearer /v1/quotas/sync)
│   └── pulse-agent/                # Loopback smaps_rollup + VIRTAX_TAPS + BPF exporter (127.0.0.1:9477)
├── deploy/                         # reload_ebpf.sh, bench_ebpf_overhead.py, serve_console.py, musl build script
├── packages/pulse-sdk/             # @virtax-pulse/sdk CoW ledger, cumulative 3-stage breaker, CLI & 7 tests
├── proto/virtax/                   # Vendored Virtax 0.1.19 .proto definitions (Apache-2.0)
├── BENCHMARK_LIVE_RESULTS.json     # Verified 9-VM CoW snapshot, 5-epoch fork lineage & /v1/quota receipt
└── BENCHMARK_OVERHEAD_RESULTS.json # Verified n=20 (+2 warm-up) A/B eBPF overhead & 5.01 GiB BPF map proof
```

---

## License

Apache-2.0 for all user-space Rust crates, TypeScript SDK/CLI packages, and web console code; `GPL-2.0-only` for Linux kernel eBPF probe code under `crates/pulse-ebpf/bpf/`. See [`LICENSE`](./LICENSE).
