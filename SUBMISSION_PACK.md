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

### Video URL (`2:25`, under the `3:00` limit)
- Primary (after uploading `demo-youtube-1440p.mp4` to YouTube): `https://www.youtube.com/watch?v=YOUR_VIDEO_ID`
- Direct Openable MP4 Mirror (live now with HTTP 206 Range streaming): `http://45.77.139.14:8088/demo.mp4`

### Live Demo URL
`http://45.77.139.14:8088/`

### Project Description / Notes for Judges

VirtaxPulse adds zero-intrusion CO-RE BTF eBPF metering, Copy-on-Write (`Point` and Disk) lineage cost attribution, and a 3-stage `Machine/Hibernate` + `Host --wakes` quota circuit-breaker to Virtax `0.1.19` without modifying `virtax-worker`, `virtax_host.ko`, or standard OCI guest images.

1. Kernel CO-RE BTF Dataplane (`crates/pulse-ebpf`, `crates/pulse-agent`): Hooks `virtax_host.ko` (`ABI 2`) exported symbols (`virtax_memory_mkwrite`, `virtax_memory_fault`, `virtax_memory_map_pages`) via 169-byte JITed x86_64 `kprobe` programs alongside `TC_ACT_PIPE` tap classifiers on `virtax-x*` interfaces, leaving `/sys/fs/bpf/virtax-net` (34 pinned maps) untouched. Five-run A/B benchmarks on our live Amsterdam Linux `7.0.0-56-generic` cluster (`45.77.139.14`) measure `8.221 Gbps` East-West TCP throughput (vs `8.057 Gbps` baseline) and `+0.80%` memory page-write latency (`26.48 ms` vs `26.27 ms`).
2. Physical Conservation CoW Attribution (`packages/pulse-sdk`): Joins Raft `Cluster/Events` `Point` lineage with host `/proc/vmm/smaps_rollup` `Pss` (`260.5 MiB` physical RAM across nine `512 MiB` CoW microVMs = `17.7x` savings; `459.7 MiB` across 18 microVMs = `20.0x`), eliminating per-VM double-billing while charging dirty page splits exclusively.
3. Native `HostService` and 5-Epoch `GuestService` (`crates/pulse-host-svc`, `crates/pulse-guest-svc`): Static `musl` Rust OCI services registered in `cluster.toml`. `vx-pulse-host` (`10.64.255.210`) authenticates calling VMs via `/virtax.cluster.Hosted/WhoIs` in `2.30 ms` even under zero-egress lockdown (`deny 0.0.0.0/0`). `vx-pulse-guest` implements `virtax.init.Guest` across `Configure`, `before-capture`, `after-start-from-point` (reseeding `/dev/urandom` branch entropy), and `after-wake` (measuring exact hibernation milliseconds in cloned CoW RAM).
4. Three-Stage Native Circuit-Breaker: Escalates from `Machine/SetEgress` (`377.4 ms`) to `Host/Route` + `Port/Route` detach (preventing public Certificate Transparency scanners from waking breached `Host --wakes` VMs) to `Machine/Hibernate` (`1.49 s`, freeing worker RAM to `0 MiB`), then re-arms `Host --wakes` upon top-up (`1.22 s` HTTPS auto-wake).

Live cluster console: `http://45.77.139.14:8088/` (raw kernel telemetry JSON: `http://45.77.139.14:8088/api/live`). Offline zero-secret verification: `npm install && npm test && cargo test --workspace` (`9/9` automated suites pass in under `2s`).

---

## 2. YouTube Upload Metadata (Zero Angle Brackets — Safe to Paste Directly)

Upload the gitignored 2K master `demo-youtube-1440p.mp4` (`2560x1440 @ 30fps`) as **Public** or **Unlisted** so YouTube encodes with the sharp **VP9** codec, and optionally attach `apps/pulse-console/public/demo.vtt` as English subtitles.

### YouTube Title
`VirtaxPulse: CoW Point eBPF Metering & Native Hibernate Circuit-Breaker on Virtax 0.1.19`

### YouTube Description
```text
VirtaxPulse brings zero-intrusion Linux 7.0 CO-RE BTF eBPF metering, Copy-on-Write Point lineage cost attribution, and a 3-stage Machine/Hibernate + Host --wakes quota circuit-breaker to Virtax 0.1.19.

Live Amsterdam Virtax 0.1.19 Cluster Console: http://45.77.139.14:8088/
Live Kernel eBPF & smaps_rollup JSON API: http://45.77.139.14:8088/api/live
Source Repository (Apache-2.0): https://github.com/AshunFeiyu/virtax-pulse

Key Engineering Measurements on Live Hardware (45.77.139.14, AMD EPYC-Turin, Linux 7.0.0-56-generic):
- 17.7x to 20.0x CoW RAM attribution accuracy (260.5 MiB true virtax-vmm Pss vs 4.50 GiB naive provisioned across 9 forked microVMs)
- +0.80% memory write latency overhead under active 169-byte JITed kprobe/virtax_memory_mkwrite probes, with 8.22 Gbps East-West TCP throughput under TC_ACT_PIPE tap filters
- 5-epoch CoW RAM state continuity inside vx-pulse-guest (Configure → before-capture → after-start-from-point → Hibernate before-capture → after-wake)
- 2.30 ms zero-egress caller authentication at 10.64.255.210 via virtax.cluster.Hosted/WhoIs
- Stage-2 Host/Route detach before Machine/Hibernate (0 MiB worker RAM in 1.49s) + 1.22s external HTTPS Host --wakes recovery

Chapters:
0:00 Act 1 — 17.7x CoW Overbilling Problem & VirtaxPulse Thesis
0:24 Act 2 — Under the Hood: virtax_host.ko eBPF, 5-Epoch Guest Hooks & Hosted/WhoIs
1:02 Act 3A — Live Amsterdam Cluster: HTTPS Host --wakes & Stage-3 Hibernate
1:40 Act 3B — A/B eBPF Overhead Telemetry & Live cluster.toml Policy Composer
2:02 Act 4 — Live bpftool Kernel Proof & 9/9 Zero-Secret Automated Tests
```

---

## 3. Final Pre-Submit Checklist

- [ ] Register team email at `https://virtax.dev/hackathon/#register`
- [ ] Star `https://github.com/boxd-sh/virtax` from your GitHub account
- [ ] Join `#virtax-hackathon` on the boxd Discord (`https://discord.gg/ka46ermEUB`)
- [ ] Confirm public GitHub push to `https://github.com/AshunFeiyu/virtax-pulse`
- [ ] Upload `demo-youtube-1440p.mp4` to YouTube and paste canonical `https://www.youtube.com/watch?v=...` URL (or direct `http://45.77.139.14:8088/demo.mp4` link) into `https://virtax.dev/hackathon/submit/`
- [ ] Keep Vultr Amsterdam `45.77.139.14` online throughout judging (`2027-01-03` onward) so Virtax engineers can test the live cluster directly
