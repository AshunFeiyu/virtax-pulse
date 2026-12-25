# VirtaxPulse — Virtax Holiday Hackathon Submission Pack

- Competition: Virtax Holiday Hackathon (`https://virtax.dev/hackathon/`)
- Submission Portal: `https://virtax.dev/hackathon/submit/`
- Hard Deadline: `2027-01-02 23:59 CET` (`2027-01-03 06:59 CST / UTC+8`)

---

## 1. Ready-to-Paste Form Fields (`virtax.dev/hackathon/submit/`)

### Project Name
`VirtaxPulse`

### Repository URL
`https://github.com/AshunFeiyu/virtax-pulse`

### Video URL (under the `3:00` limit)
- Primary YouTube (`Unlisted`, `2560x1440` VP9): `https://www.youtube.com/watch?v=8XMZbSnPJ1g`
- Direct Fast-Streaming `1080p` MP4 Mirror (HTTP `206` Range): `http://45.77.139.14:8088/demo.mp4`
- GitHub Repository Mirror: `https://github.com/AshunFeiyu/virtax-pulse/blob/main/apps/pulse-console/public/demo.mp4`

### Live Demo URL
`http://45.77.139.14:8088/` (Judge Action PIN for toggling `pulse-fork-8`: `virtax-0119`)

### Project Description / Notes for Judges

VirtaxPulse adds CO-RE BTF eBPF metering, Copy-on-Write (`Point`) memory attribution reconciled directly against host `/proc/<vmm>/smaps_rollup` `Pss`, and a cumulative 3-stage `Machine/Hibernate` + `Host --wakes` circuit-breaker to Virtax `0.1.19` without modifying `virtax-worker`, `virtax_host.ko`, or standard OCI guest images.

1. Kernel CO-RE BTF Dataplane (`crates/pulse-ebpf`, `crates/pulse-agent`): Five unique JITed eBPF programs (`GPL-2.0-only`). Three `425 B` kprobes (`virtax_memory_mkwrite`, `virtax_memory_fault`, `virtax_memory_map_pages`) filter callers by `task->group_leader->comm == "virtax-vmm"`, while `pulse_tap_tx` (`477 B`, `tcx/ingress`) and `pulse_tap_rx` (`208 B`, `tcx/egress`) return `TCX_NEXT` ahead of Virtax's `at_the_machine` redirector. Twenty-run (+2 warm-up) A/B benchmarks on Amsterdam Linux `7.0.0-56-generic` (`45.77.139.14`) measure `8.879 Gbps` vs `8.935 Gbps` East-West TCP (`-0.63%`, 95% CI `[-4.39%, +4.62%]`), verify `121,232` packets / `5,376,716,472 B` (`5.01 GiB`) identically across TX and RX in `tap_counters`, and honestly report `+6.10%` (`+0.77 ms`, CI `[+4.53%, +7.73%]`) warm `128 MiB` write overhead from the `comm` read.
2. Zero-Drift `smaps_rollup` CoW Attribution (`packages/pulse-sdk`): Joins each `virtax-vmm` PID 1:1 via `/proc/<pid>/fdinfo/*` and `VIRTAX_TAPS` (`ifindex -> guest_ipv4`). Post-fork 9 × `512 MiB` snapshot (`BENCHMARK_LIVE_RESULTS.json`) measures `213.1 MiB` `Pss` vs `4.50 GiB` provisioned (`21.62x`, `0 B` drift; `187.1 MiB` / `24.63x` while `pulse-fork-8` is hibernated), plus sparse `pool.img` allocation (`522.3 MiB / 80.00 GiB`).
3. Native `HostService` and Fork-Aware 5-Epoch `GuestService` (`crates/pulse-host-svc`, `crates/pulse-guest-svc`): Static `musl` Rust services in `cluster.toml`. `vx-pulse-host` (`10.64.255.210`) serves `/virtax.cluster.Hosted/WhoIs` (`1.127 ms` median) and enforces Bearer auth (`HTTP 401`) on `POST /v1/quotas/sync`, returning live `THROTTLE_EGRESS` quota receipts under zero-egress lockdown (`deny 0.0.0.0/0`). `vx-pulse-guest` refreshes `machine_id` via `WhoIs` on fork startup, linking all 5 epochs on `mch_55a476473e7eeca9548d` back to root `mch_19cc1ca41e11bf25310a` and `pnt_995b1c7ebe8c9d28d0e6` (`hibernation_duration_ms: 4899`).
4. Cumulative 3-Stage Circuit-Breaker & Hardened Gateway: Even on a direct `NORMAL` -> `HIBERNATE_FREEZE` jump, the SDK executes `Machine/SetEgress` (`637.7 ms`) -> `Host/Route` + `Port/Route` detach (`494.3 ms`) -> `Machine/Hibernate` (`1,160.9 ms`, `0 MiB` worker RAM), persisting detached route IDs in machine labels for restart-resilient `replenishAndWake` (`1,373.2 ms`). The public console (`deploy/serve_console.py`) returns zero synthetic fields, `404` JSON on unknown paths, `400` on malformed JSON, and requires `X-Pulse-Pin: virtax-0119` for live mutations.

Live console: `http://45.77.139.14:8088/` · Health: `http://45.77.139.14:8088/api/health` · Raw telemetry: `http://45.77.139.14:8088/api/live`. Offline zero-secret audit: `npm install && npm test && cargo test --workspace` (`18` automated tests: `7` TypeScript + `11` Rust).

---

## 2. YouTube Upload Metadata (Zero Angle Brackets)

Upload local gitignored `demo-youtube-1440p.mp4` (`2560x1440 @ 30fps`) as **Public** or **Unlisted** so YouTube allocates **VP9**, and optionally attach `apps/pulse-console/public/demo.vtt`.

### YouTube Title
`VirtaxPulse: Real smaps_rollup CoW Metering & tcx eBPF Circuit-Breaker on Virtax 0.1.19`

### YouTube Description
```text
VirtaxPulse adds Linux 7.0 CO-RE BTF eBPF metering, Copy-on-Write Point memory attribution reconciled against proc smaps_rollup Pss, and a cumulative 3-stage Machine/Hibernate + Host --wakes circuit-breaker to Virtax 0.1.19.

Live Amsterdam Virtax 0.1.19 Console (PIN: virtax-0119): http://45.77.139.14:8088/
Live Kernel eBPF & smaps_rollup JSON API: http://45.77.139.14:8088/api/live
Source Repository (Apache-2.0 / GPL-2.0-only eBPF): https://github.com/AshunFeiyu/virtax-pulse

Verified Measurements on Live Hardware (45.77.139.14, AMD EPYC-Turin, Linux 7.0.0-56-generic):
- 21.62x CoW RAM attribution (213.1 MiB virtax-vmm Pss vs 4.50 GiB provisioned, 0 B drift; 24.63x with fork-8 hibernated)
- n=20 (+2 warm-up) A/B eBPF benchmark across 5 unique JITed programs: 8.88 vs 8.94 Gbps East-West TCP (-0.63%, CI -4.39% to +4.62%), 5.01 GiB counted identically on TX and RX in tap_counters, +6.10% warm 128 MiB write latency from kprobe comm filter
- 5-epoch fork-aware vx-pulse-guest lineage refreshing machine_id via WhoIs (mch_55a476473e7eeca9548d forked from mch_19cc1ca41e11bf25310a, hibernation_duration_ms: 4899)
- Bearer-authenticated HostService /v1/quotas/sync (HTTP 401 guard) + THROTTLE_EGRESS quota receipts under deny 0.0.0.0/0
- 18 offline automated tests (7 TypeScript + 11 Rust) with zero credentials

Chapters:
0:00 Act 1 — 21.6x CoW Overbilling Problem & VirtaxPulse Thesis
0:24 Act 2 — Under the Hood: virtax-vmm kprobes, tcx TCX_NEXT & Fork-Aware Guest Hooks
1:00 Act 3A — Live Amsterdam Cluster: PIN-Protected Host --wakes & Hibernate
1:36 Act 3B — n=20 A/B eBPF Overhead Telemetry & Live cluster.toml Policy Composer
1:58 Act 4 — Live bpftool Proof (5 Unique Progs) & 18/18 Zero-Secret Automated Tests
```

---

## 3. Pre-Submit Checklist

- [x] Deploy live Virtax `0.1.19` Amsterdam cluster (`45.77.139.14:8088`) with zero-synthetic telemetry and PIN-protected mutations (`virtax-0119`)
- [x] Verify `5` unique JITed eBPF programs (`0` duplicates), `9/9` `tcx` tap attachments with live counters, `0 B` `smaps_rollup` drift, and `n=20` A/B benchmark JSON committed
- [x] Pass `18` automated tests (`7` TypeScript + `11` Rust) offline with zero secrets and clean-clone check
- [x] Strip internal docs (`TASK_BRIEF.md`, `ARCHITECTURE_AND_9DAY_PLAN.md`) and personal paths from tracked files
- [x] Register team email at `https://virtax.dev/hackathon/#register` (`VirtaxPulse`, receipt `You're in: virtax holiday hackathon`, `2026-12-25 09:24 UTC`)
- [x] Star `https://github.com/boxd-sh/virtax` from your GitHub account (`AshunFeiyu`, verified `HTTP 204`)
- [ ] Join `#virtax-hackathon` on the boxd Discord (`https://discord.gg/ka46ermEUB`)
- [x] Upload `demo-youtube-1440p.mp4` to YouTube (`Unlisted`): `https://www.youtube.com/watch?v=8XMZbSnPJ1g`
- [x] Submit entry at `https://virtax.dev/hackathon/submit/` (receipt `We got your hackathon entry`, `2026-12-25 09:52 UTC`, `Demo: https://45.77.139.14:8088/`)
- [ ] Keep Vultr Amsterdam `45.77.139.14` online throughout judging (`2027-01-03` onward)
