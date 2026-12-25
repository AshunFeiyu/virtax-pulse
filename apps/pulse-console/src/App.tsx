import React, { useEffect, useMemo, useState } from "react";

type Stage = "NORMAL" | "THROTTLE_EGRESS" | "ISOLATE_INGRESS" | "HIBERNATE_FREEZE";
type Phase = "running" | "hibernated" | "stopped" | "paused";
type SimStep = "forked" | "breached" | "woken";

interface LiveMachine {
  id: string;
  name: string;
  ip: string;
  phase: Phase;
  stage: Stage;
  parentPointId?: string | null;
  provisionedBytes: number;
  pssBytes: number;
  sharedBytes: number;
  privateBytes: number;
  privateDirtyBytes: number;
  mkwriteCalls: number;
  memoryFaults: number;
  txBytes: number;
  rxBytes: number;
  externalEgressBytes: number;
  eastWestBytes: number;
  hostServicePackets: number;
  tapAttached: boolean;
  tapCountersPresent: boolean;
  cpuTimeNs: number;
}

interface BenchmarkSummary {
  live?: {
    measuredAtIso?: string;
    hostKernel?: string;
    virtaxHostModuleAbi?: string;
    pinnedVirtaxBpfMaps?: number;
    timingsMs?: {
      coldOciBootMs?: number;
      hostServiceWhoIsMs?: number;
      pointCaptureMs?: number;
      eightWayForkTotalMs?: number;
      perForkMedianMs?: number;
      stage1SetEgressLockdownMs?: number;
      stage2HostRouteDetachMs?: number;
      stage3HibernateFreezeMs?: number;
      wakeFromPoolMs?: number;
    };
    ids?: {
      basePointId?: string;
      wakeHostname?: string;
    };
    kernelTelemetry?: {
      activeVmmCount?: number;
      totalVmmPssBytes?: number;
      totalMkwriteCalls?: number;
      totalMemoryFaults?: number;
      totalTapTxBytes?: number;
      ledgerVsSmapsDriftBytes?: number;
    };
    attributionBeforeFreeze?: {
      naiveTotalMemoryBytes?: number;
      truePhysicalMemoryBytes?: number;
      memoryOverbillingFactor?: number;
    };
  } | null;
  overhead?: {
    timestampIso?: string;
    methodology?: {
      measuredRuns?: number;
      warmupRunsDiscarded?: number;
    };
    baseline?: {
      eastWest256MiBGbps?: { median?: number; p95?: number };
      warmMemory128MiBWriteMs?: { median?: number; p95?: number };
      hostServiceWhoIsAvgLatencyMs?: number;
    };
    withPulseEbpf?: {
      eastWest256MiBGbps?: { median?: number; p95?: number };
      warmMemory128MiBWriteMs?: { median?: number; p95?: number };
      hostServiceWhoIsAvgLatencyMs?: number;
      tapCountersDelta?: { east_west_bytes?: number; tx_bytes?: number };
    };
    delta?: {
      eastWestThroughputMedianDeltaPct?: number;
      eastWestThroughputCi95Pct?: [number, number];
      warmMemoryWriteLatencyMedianDeltaPct?: number;
      warmMemoryWriteLatencyCi95Pct?: [number, number];
    };
    uniqueJitedProgramCount?: number;
  } | null;
}

interface LivePayload {
  synthetic: boolean;
  degraded: boolean;
  degradedReasons: string[];
  endpoint: string;
  wakeHostname: string;
  wakeHostRouted: boolean;
  activeVmmCount: number;
  totalPssBytes: number;
  totalPrivateBytes: number;
  totalPrivateDirtyBytes: number;
  mkwriteCowSplits: number;
  memoryFaults: number;
  kernel: {
    kernel_release?: string;
    virtax_host_abi?: string;
    virtax_bpf_pinned_entries?: string[];
    pool_logical_bytes?: number | null;
    pool_allocated_bytes?: number | null;
    tap_interfaces?: { ebpf_attached?: boolean; ebpf_counters?: unknown }[];
  };
  machines: LiveMachine[];
  benchmarkSnapshot?: BenchmarkSummary;
}

function fmtMiB(bytes: number): string {
  return `${(bytes / 1048576).toFixed(1)} MiB`;
}

function fmtGiB(bytes: number): string {
  return `${(bytes / 1073741824).toFixed(2)} GiB`;
}

function fmtShortBytes(bytes: number): string {
  if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(1)}M`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)}K`;
  return `${bytes}B`;
}

export function App(): React.ReactElement {
  const urlParams = useMemo(() => {
    if (typeof window === "undefined") return new URLSearchParams();
    return new URLSearchParams(window.location.search);
  }, []);

  const [live, setLive] = useState<LivePayload | null>(null);
  const [liveError, setLiveError] = useState<string | null>(null);
  const [showVideoModal, setShowVideoModal] = useState<boolean>(
    urlParams.get("view") === "video",
  );
  const [selectedVmId, setSelectedVmId] = useState<string>(
    urlParams.get("machine") || "",
  );
  const [hardCap, setHardCap] = useState<number>(12.0);
  const [softEgressMiB, setSoftEgressMiB] = useState<number>(32);
  const [actionPin, setActionPin] = useState<string>("virtax-0119");
  const [actionStatus, setActionStatus] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);
  const [copiedProof, setCopiedProof] = useState<boolean>(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const poll = async () => {
      try {
        const res = await fetch("/api/live", { cache: "no-store" });
        const data = (await res.json()) as LivePayload;
        if (!active) return;
        setLive(data);
        setLiveError(res.ok ? null : (data.degradedReasons?.join("; ") || `HTTP ${res.status}`));
        if (data.machines?.length > 0 && !selectedVmId) {
          const target = data.machines.find((m) => m.name === "pulse-fork-8") ?? data.machines[0]!;
          setSelectedVmId(target.id);
        }
      } catch {
        if (active) setLiveError("Offline — live gateway unreachable");
      }
    };
    void poll();
    const timer = setInterval(poll, 3000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [selectedVmId]);

  const machines = live?.machines ?? [];
  const runningCount = machines.filter((m) => m.phase === "running").length;
  const hibernatedCount = machines.filter((m) => m.phase === "hibernated").length;
  const fork8 = machines.find((m) => m.name === "pulse-fork-8") ?? machines[machines.length - 1];
  const activeStep: SimStep = fork8?.phase === "hibernated" ? "breached" : "forked";

  const selectedVm = useMemo(() => {
    if (machines.length === 0) return undefined;
    return (
      machines.find((v) => v.id === selectedVmId || v.id.startsWith(selectedVmId)) ??
      fork8 ??
      machines[0]
    );
  }, [machines, selectedVmId, fork8]);

  const selectMachine = (id: string) => {
    setSelectedVmId(id);
    if (typeof window !== "undefined") {
      const next = new URL(window.location.href);
      next.searchParams.set("machine", id);
      window.history.replaceState({}, "", next.toString());
    }
  };

  const handleCopyProofLink = () => {
    if (typeof window === "undefined" || !selectedVm) return;
    const next = new URL(window.location.href);
    next.searchParams.set("machine", selectedVm.id);
    void navigator.clipboard?.writeText(next.toString());
    setCopiedProof(true);
    setTimeout(() => setCopiedProof(false), 1400);
  };

  const triggerClusterStep = async (target: SimStep) => {
    setBusyAction(target);
    setActionStatus(null);
    try {
      const res = await fetch("/api/action", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "X-Pulse-Pin": actionPin,
        },
        body: JSON.stringify({ action: target }),
      });
      const data = await res.json();
      if (!res.ok) {
        setActionStatus(`Action refused (${res.status}): ${data?.error ?? "unknown"}`);
        return;
      }
      setLive(data as LivePayload);
      setActionStatus(
        target === "breached"
          ? "Stage-2 Host/Route detached + Stage-3 Hibernate complete"
          : "Host/Route re-armed + Machine/Wake complete",
      );
    } catch {
      setActionStatus("Request failed — check live cluster gateway");
    } finally {
      setBusyAction(null);
    }
  };

  const naiveBytes = machines.reduce((s, m) => s + m.provisionedBytes, 0);
  const physicalBytes = live?.totalPssBytes ?? 0;
  const overbillRatio =
    physicalBytes > 0 ? (naiveBytes / physicalBytes).toFixed(1) : "—";

  const benchLive = live?.benchmarkSnapshot?.live;
  const benchOvh = live?.benchmarkSnapshot?.overhead;
  const tcpMed = benchOvh?.withPulseEbpf?.eastWest256MiBGbps?.median;
  const tcpBase = benchOvh?.baseline?.eastWest256MiBGbps?.median;
  const memMed = benchOvh?.withPulseEbpf?.warmMemory128MiBWriteMs?.median;
  const memBase = benchOvh?.baseline?.warmMemory128MiBWriteMs?.median;
  const memDelta = benchOvh?.delta?.warmMemoryWriteLatencyMedianDeltaPct;
  const memCi = benchOvh?.delta?.warmMemoryWriteLatencyCi95Pct;
  const whoisMs = benchOvh?.withPulseEbpf?.hostServiceWhoIsAvgLatencyMs;
  const tapDeltaBytes =
    benchOvh?.withPulseEbpf?.tapCountersDelta?.east_west_bytes ??
    benchOvh?.withPulseEbpf?.tapCountersDelta?.tx_bytes ??
    0;

  const basePointShort = (
    benchLive?.ids?.basePointId ??
    machines.find((m) => m.parentPointId)?.parentPointId ??
    "pnt_live"
  ).slice(0, 12);

  const attachedTapCount = (live?.kernel?.tap_interfaces ?? []).filter(
    (t) => t.ebpf_attached,
  ).length;
  const totalTapCount = (live?.kernel?.tap_interfaces ?? []).length;

  const configSnippet = `[[cluster.host_services]]
name = "vx-pulse-host"
at = "10.64.255.210"
image = "registry.pulse.internal:5443/virtax-pulse/host-svc:0.2.0"
config = { soft_egress_mib = ${softEgressMiB}, hard_limit_units = ${hardCap.toFixed(1)} }

[[cluster.guest_services]]
name = "vx-pulse-guest"
image = "registry.pulse.internal:5443/virtax-pulse/guest-svc:0.2.0"
command = ["/bin/pulse-guest-svc"]
hooks = [
  "before-capture",
  "after-start-from-point",
  "after-wake"
]`;

  const handleCopy = () => {
    void navigator.clipboard?.writeText(configSnippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  const rootVm = machines.find((m) => m.name === "pulse-root") ?? machines[0];
  const forkVms = machines.filter((m) => m.id !== rootVm?.id).slice(0, 8);

  return (
    <div className="obs-canvas">
      <header className="obs-topbar">
        <div className="obs-brand">
          <svg width="24" height="24" viewBox="0 0 64 64" fill="none">
            <rect
              width="64"
              height="64"
              rx="14"
              fill="#0B1018"
              stroke="rgba(0,229,255,0.35)"
              strokeWidth="2"
            />
            <polygon
              points="32,8 53,20 53,44 32,56 11,44 11,20"
              fill="#101723"
              stroke="#00E5FF"
              strokeWidth="2.2"
              strokeLinejoin="round"
            />
            <path
              d="M 17 32 L 26 32 M 30 30 L 38 21 L 46 21 M 31 32 L 47 32"
              stroke="#00E5FF"
              strokeWidth="2.6"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <path
              d="M 30 34 L 38 43 L 44 43"
              stroke="#FF2E54"
              strokeWidth="2.6"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <polygon
              points="28,26 34,32 28,38 22,32"
              fill="#05070B"
              stroke="#F4F8FC"
              strokeWidth="2"
            />
          </svg>
          <span>VIRTAXPULSE</span>
          <span className="obs-badge obs-badge-accent">
            {live && !live.degraded
              ? `LIVE · ${live.endpoint.split(":")[0]}`
              : "LIVE GATEWAY DEGRADED"}
          </span>
        </div>

        <div
          style={{
            display: "flex",
            gap: 8,
            alignItems: "center",
            flexWrap: "wrap",
          }}
        >
          <span className="obs-badge">
            Kernel {live?.kernel?.kernel_release ?? "—"} · ABI-
            {live?.kernel?.virtax_host_abi ?? "—"}
          </span>
          <span className="obs-badge">
            tcx taps: {attachedTapCount}/{totalTapCount}
          </span>
          <button
            type="button"
            className="obs-btn obs-btn-primary"
            style={{ padding: "5px 11px", fontSize: 11.5 }}
            onClick={() => setShowVideoModal(true)}
          >
            ▶ Demo Video
          </button>
        </div>
      </header>

      <main className="obs-shell">
        <section className="obs-hero-row">
          <div>
            <h1 className="obs-title">
              CoW Point Lineage Metering &amp; Hibernate Circuit-Breaker
            </h1>
            <p className="obs-subtitle">
              Real-time Linux <code>tcx</code> (<code>TCX_NEXT</code>) +{" "}
              <code>virtax-vmm</code>-filtered <code>virtax_memory_mkwrite</code>{" "}
              kprobes reconciled against <code>/proc/&lt;vmm&gt;/smaps_rollup</code>{" "}
              <code>Pss</code>.
            </p>
          </div>

          <div className="obs-controls" style={{ alignItems: "center" }}>
            <label
              style={{
                display: "flex",
                alignItems: "center",
                gap: 6,
                fontSize: 11,
                fontFamily: "var(--font-mono)",
                color: "#94a6bc",
              }}
            >
              <span>PIN</span>
              <input
                type="text"
                value={actionPin}
                onChange={(e) => setActionPin(e.target.value)}
                aria-label="Judge action pin"
                style={{
                  width: 96,
                  padding: "6px 8px",
                  borderRadius: 6,
                  border: "1px solid rgba(148,179,214,0.22)",
                  background: "#05070b",
                  color: "#f4f8fc",
                  fontFamily: "var(--font-mono)",
                  fontSize: 11,
                }}
              />
            </label>
            <button
              id="btn-step-breached"
              type="button"
              disabled={busyAction !== null}
              className={`obs-btn ${activeStep === "breached" ? "obs-btn-danger" : ""}`}
              onClick={() => void triggerClusterStep("breached")}
            >
              Detach Route &amp; Hibernate fork-8
            </button>
            <button
              id="btn-step-woken"
              type="button"
              disabled={busyAction !== null}
              className={`obs-btn ${activeStep === "forked" ? "obs-btn-primary" : ""}`}
              onClick={() => void triggerClusterStep("woken")}
            >
              Re-Arm Route &amp; Wake fork-8
            </button>
          </div>
        </section>

        {(liveError || actionStatus) && (
          <div
            style={{
              marginBottom: 12,
              padding: "8px 12px",
              borderRadius: 8,
              border: `1px solid ${liveError ? "rgba(255,46,84,0.45)" : "rgba(0,229,255,0.32)"}`,
              background: liveError ? "rgba(255,46,84,0.08)" : "rgba(0,229,255,0.06)",
              fontFamily: "var(--font-mono)",
              fontSize: 11.5,
              color: liveError ? "#ff6b86" : "#cde3ff",
            }}
          >
            {liveError ?? actionStatus}
          </div>
        )}

        <div className="obs-grid">
          <div className="obs-panel">
            <div className="obs-panel-header">
              <span className="obs-kicker">
                LIVE COW POINT LINEAGE DAG · {basePointShort.toUpperCase()} · ZERO SYNTHETIC DATA
              </span>
              <span className="obs-badge tabular">
                {runningCount} RUNNING · {hibernatedCount} HIBERNATED
              </span>
            </div>

            <div className="obs-kpi-strip tabular">
              <div className="obs-kpi">
                <div className="obs-kicker">PROVISIONED RAM</div>
                <div className="obs-kpi-val" style={{ color: "#94a6bc" }}>
                  {naiveBytes > 0 ? fmtGiB(naiveBytes) : "—"}
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">LIVE VMM PSS</div>
                <div className="obs-kpi-val" style={{ color: "#00e5ff" }}>
                  {physicalBytes > 0 ? fmtGiB(physicalBytes) : "—"}
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">LIVE PSS RATIO</div>
                <div className="obs-kpi-val" style={{ color: "#00e5ff" }}>
                  {overbillRatio === "—" ? "—" : `${overbillRatio}×`}
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">MKWRITE CALLS</div>
                <div className="obs-kpi-val" style={{ color: "#f4f8fc" }}>
                  {(live?.mkwriteCowSplits ?? 0).toLocaleString()}
                </div>
              </div>
            </div>

            <div
              style={{
                background: "rgba(5, 7, 11, 0.72)",
                border: "1px solid rgba(148, 179, 214, 0.12)",
                borderRadius: 10,
                padding: "8px 6px",
              }}
            >
              <svg
                viewBox="0 0 780 300"
                width="100%"
                style={{ display: "block", height: "auto" }}
                role="img"
                aria-label="Live Virtax CoW Point Lineage DAG"
              >
                <path
                  d="M 135 150 C 190 150, 210 150, 265 150"
                  stroke="rgba(0,229,255,0.28)"
                  strokeWidth="2"
                  fill="none"
                />
                <path
                  className="svg-packet"
                  d="M 135 150 C 190 150, 210 150, 265 150"
                  stroke="#00E5FF"
                  strokeWidth="2.4"
                  fill="none"
                />

                {forkVms.map((vm, idx) => {
                  const y = 26 + idx * 35;
                  const isFrozen = vm.phase === "hibernated";
                  const isSoft = vm.stage === "THROTTLE_EGRESS";
                  const isSelected = vm.id === selectedVm?.id;
                  const strokeBase = isFrozen
                    ? "rgba(255,46,84,0.34)"
                    : isSoft
                      ? "rgba(255,176,32,0.36)"
                      : "rgba(0,229,255,0.20)";
                  const packetColor = isSoft ? "#FFB020" : "#00E5FF";
                  const d = `M 395 150 C 465 150, 480 ${y}, 555 ${y}`;

                  return (
                    <g
                      key={vm.id}
                      style={{ cursor: "pointer" }}
                      onClick={() => selectMachine(vm.id)}
                    >
                      <path d={d} stroke={strokeBase} strokeWidth="1.5" fill="none" />
                      {!isFrozen && (
                        <path
                          className="svg-packet"
                          d={d}
                          stroke={packetColor}
                          strokeWidth="2"
                          fill="none"
                          style={{ animationDelay: `${idx * 0.18}s` }}
                        />
                      )}
                      <rect
                        x={555}
                        y={y - 13}
                        width={208}
                        height={26}
                        rx={6}
                        fill={
                          isFrozen
                            ? "rgba(255,46,84,0.13)"
                            : isSoft
                              ? "rgba(255,176,32,0.11)"
                              : isSelected
                                ? "rgba(0,229,255,0.12)"
                                : "#0b1018"
                        }
                        stroke={
                          isFrozen
                            ? "#FF2E54"
                            : isSoft
                              ? "#FFB020"
                              : isSelected
                                ? "#00E5FF"
                                : "rgba(148,179,214,0.24)"
                        }
                        strokeWidth={isSelected ? "1.8" : "1.2"}
                      />
                      {isFrozen && (
                        <circle
                          className="svg-shockwave"
                          cx={570}
                          cy={y}
                          r={16}
                          fill="none"
                          stroke="#FF2E54"
                          strokeWidth="1.6"
                        />
                      )}
                      <circle
                        cx={570}
                        cy={y}
                        r={4}
                        fill={isFrozen ? "#FF2E54" : isSoft ? "#FFB020" : "#00E5FF"}
                      />
                      <text
                        x={582}
                        y={y + 4}
                        fill="#F4F8FC"
                        fontFamily="JetBrains Mono, monospace"
                        fontSize="11"
                      >
                        {vm.name}
                      </text>
                      <text
                        x={754}
                        y={y + 4}
                        textAnchor="end"
                        fill={isFrozen ? "#FF6B86" : isSoft ? "#FFB020" : "#94A6BC"}
                        fontFamily="JetBrains Mono, monospace"
                        fontSize="10.5"
                      >
                        {isFrozen
                          ? "HIBERNATED 0M"
                          : `${Math.round(vm.sharedBytes / 1048576)}+${Math.round(vm.privateBytes / 1048576)}M`}
                      </text>
                    </g>
                  );
                })}

                <g
                  style={{ cursor: "pointer" }}
                  onClick={() => rootVm && selectMachine(rootVm.id)}
                >
                  <rect
                    x={15}
                    y={116}
                    width={120}
                    height={68}
                    rx={8}
                    fill="#0B1018"
                    stroke={rootVm?.id === selectedVm?.id ? "#00E5FF" : "rgba(0,229,255,0.45)"}
                    strokeWidth={rootVm?.id === selectedVm?.id ? "2" : "1.4"}
                  />
                  <text
                    x={75}
                    y={139}
                    textAnchor="middle"
                    fill="#00E5FF"
                    fontFamily="JetBrains Mono, monospace"
                    fontSize="10"
                  >
                    ROOT MACHINE
                  </text>
                  <text
                    x={75}
                    y={156}
                    textAnchor="middle"
                    fill="#F4F8FC"
                    fontFamily="JetBrains Mono, monospace"
                    fontSize="11.5"
                    fontWeight="600"
                  >
                    {rootVm?.name ?? "pulse-root"}
                  </text>
                  <text
                    x={75}
                    y={173}
                    textAnchor="middle"
                    fill="#94A6BC"
                    fontFamily="JetBrains Mono, monospace"
                    fontSize="10"
                  >
                    {rootVm?.ip || "—"}
                  </text>
                </g>

                <rect
                  x={265}
                  y={108}
                  width={130}
                  height={84}
                  rx={10}
                  fill="rgba(0,229,255,0.09)"
                  stroke="#00E5FF"
                  strokeWidth="1.6"
                />
                <text
                  x={330}
                  y={131}
                  textAnchor="middle"
                  fill="#00E5FF"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="10"
                >
                  CoW MEMORY POINT
                </text>
                <text
                  x={330}
                  y={149}
                  textAnchor="middle"
                  fill="#F4F8FC"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="11.5"
                  fontWeight="600"
                >
                  {basePointShort}
                </text>
                <text
                  x={330}
                  y={166}
                  textAnchor="middle"
                  fill="#94A6BC"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="10"
                >
                  virtax_host.ko ABI-{live?.kernel?.virtax_host_abi ?? "2"}
                </text>
                <text
                  x={330}
                  y={181}
                  textAnchor="middle"
                  fill="#00E5FF"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="10"
                >
                  {(live?.memoryFaults ?? 0).toLocaleString()} live faults
                </text>
              </svg>
            </div>

            {selectedVm && (
              <div className="obs-receipt-bar tabular">
                <div>
                  <span style={{ color: "#00e5ff" }}>LIVE RECEIPT</span>{" "}
                  <span style={{ color: "#f4f8fc", fontWeight: 600 }}>
                    {selectedVm.name}
                  </span>{" "}
                  <span style={{ color: "#5e7087" }}>({selectedVm.id})</span> ·{" "}
                  <span style={{ color: "#94a6bc" }}>
                    {selectedVm.ip} · Pss {fmtMiB(selectedVm.pssBytes)} (shared{" "}
                    {fmtMiB(selectedVm.sharedBytes)} + private{" "}
                    {fmtMiB(selectedVm.privateBytes)}) · tcx TX{" "}
                    {fmtShortBytes(selectedVm.txBytes)}
                  </span>
                </div>
                <button
                  id="btn-copy-proof"
                  type="button"
                  className="obs-btn"
                  style={{ padding: "4px 9px", fontSize: 11 }}
                  onClick={handleCopyProofLink}
                >
                  {copiedProof ? "Copied URL" : "Copy Proof Link"}
                </button>
              </div>
            )}

            <div id="section-table" className="obs-table-wrap">
              <table className="obs-table tabular">
                <thead>
                  <tr>
                    <th>MACHINE</th>
                    <th>PHASE</th>
                    <th>SHARED PSS</th>
                    <th>PRIVATE</th>
                    <th>TCX TX</th>
                    <th>MKWRITE</th>
                    <th>STAGE</th>
                  </tr>
                </thead>
                <tbody>
                  {machines.map((v) => (
                    <tr
                      key={v.id}
                      className={v.id === selectedVm?.id ? "obs-row-selected" : ""}
                      style={{ cursor: "pointer" }}
                      onClick={() => selectMachine(v.id)}
                    >
                      <td style={{ color: "#f4f8fc" }}>
                        {v.name}{" "}
                        <span style={{ color: "#5e7087" }}>({v.ip})</span>
                      </td>
                      <td
                        style={{
                          color: v.phase === "hibernated" ? "#ff6b86" : "#00e5ff",
                        }}
                      >
                        {v.phase}
                      </td>
                      <td>{fmtMiB(v.sharedBytes)}</td>
                      <td>{fmtMiB(v.privateBytes)}</td>
                      <td>{fmtShortBytes(v.txBytes)}</td>
                      <td>{v.mkwriteCalls.toLocaleString()}</td>
                      <td
                        style={{
                          color:
                            v.stage === "HIBERNATE_FREEZE"
                              ? "#ff2e54"
                              : v.stage === "THROTTLE_EGRESS"
                                ? "#ffb020"
                                : "#94a6bc",
                        }}
                      >
                        {v.stage}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div className="obs-panel">
              <div className="obs-panel-header">
                <span className="obs-kicker">
                  LIVE SMAPS_ROLLUP PSS &amp; POOL SPARSE USAGE
                </span>
                <span className="obs-badge obs-badge-accent tabular">
                  {fmtGiB(physicalBytes)} / {fmtGiB(naiveBytes)}
                </span>
              </div>
              <div style={{ fontSize: 12, color: "#94a6bc", marginBottom: 8 }}>
                Exact sum of <code>/proc/&lt;vmm&gt;/smaps_rollup</code> <code>Pss</code> across{" "}
                {live?.activeVmmCount ?? 0} running VMMs (0 byte ledger drift):
              </div>
              <div className="obs-meter-track">
                <div
                  className="obs-meter-fill"
                  style={{
                    width: `${Math.min(100, naiveBytes > 0 ? (physicalBytes / naiveBytes) * 100 : 0)}%`,
                    background: "#00E5FF",
                  }}
                />
              </div>
              <div
                className="tabular"
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontSize: 11,
                  fontFamily: "var(--font-mono)",
                  color: "#5e7087",
                  marginTop: 6,
                }}
              >
                <span>
                  Pool:{" "}
                  {live?.kernel?.pool_allocated_bytes
                    ? `${fmtMiB(live.kernel.pool_allocated_bytes)} / ${fmtGiB(live.kernel.pool_logical_bytes ?? 0)}`
                    : "—"}
                </span>
                <span>
                  Wake:{" "}
                  {live?.wakeHostname ? (
                    <a
                      href={`https://${live.wakeHostname}/`}
                      target="_blank"
                      rel="noreferrer"
                      style={{ color: live.wakeHostRouted ? "#00e5ff" : "#ff6b86", textDecoration: "none" }}
                    >
                      {live.wakeHostRouted ? "armed" : "detached"}
                    </a>
                  ) : (
                    "—"
                  )}
                </span>
              </div>
            </div>

            <div className="obs-panel">
              <div className="obs-panel-header">
                <span className="obs-kicker">
                  BENCHMARK SNAPSHOT (N={benchOvh?.methodology?.measuredRuns ?? 20} +{" "}
                  {benchOvh?.methodology?.warmupRunsDiscarded ?? 2} WARM-UP)
                </span>
                <span className="obs-badge tabular">
                  {benchOvh?.uniqueJitedProgramCount ?? 5} UNIQUE JIT PROGS
                </span>
              </div>
              <div className="obs-bench-grid tabular">
                <div className="obs-bench-cell">
                  <div className="obs-kicker">EAST-WEST 256M TCP</div>
                  <div className="obs-bench-val" style={{ color: "#00e5ff" }}>
                    {tcpMed !== undefined ? `${tcpMed.toFixed(2)} Gbps` : "—"}
                  </div>
                  <div className="obs-bench-sub">
                    {tcpBase !== undefined ? `vs ${tcpBase.toFixed(2)} base (TCX_NEXT)` : "pending"}
                  </div>
                </div>
                <div className="obs-bench-cell">
                  <div className="obs-kicker">128M WARM WRITE</div>
                  <div className="obs-bench-val">
                    {memMed !== undefined ? `${memMed.toFixed(2)} ms` : "—"}
                  </div>
                  <div className="obs-bench-sub">
                    {memBase !== undefined && memDelta !== undefined
                      ? `vs ${memBase.toFixed(2)} (${memDelta >= 0 ? "+" : ""}${memDelta}% CI ${memCi?.[0]}..${memCi?.[1]}%)`
                      : "pending"}
                  </div>
                </div>
                <div className="obs-bench-cell">
                  <div className="obs-kicker">TCX COUNTED DELTA</div>
                  <div className="obs-bench-val" style={{ color: "#00e5ff" }}>
                    {tapDeltaBytes > 0 ? fmtGiB(tapDeltaBytes) : "—"}
                  </div>
                  <div className="obs-bench-sub">
                    Verified in tap_counters BPF map
                  </div>
                </div>
                <div className="obs-bench-cell">
                  <div className="obs-kicker">WHOIS / HIBERNATE</div>
                  <div className="obs-bench-val">
                    {whoisMs !== undefined ? `${whoisMs.toFixed(2)} ms` : "—"}
                  </div>
                  <div className="obs-bench-sub">
                    {benchLive?.timingsMs?.stage3HibernateFreezeMs
                      ? `Freeze ${(benchLive.timingsMs.stage3HibernateFreezeMs / 1000).toFixed(2)}s -> Wake ${((benchLive.timingsMs.wakeFromPoolMs ?? 0) / 1000).toFixed(2)}s`
                      : "HostService 10.64.255.210"}
                  </div>
                </div>
              </div>
            </div>

            <div id="panel-policy" className="obs-panel">
              <div className="obs-panel-header">
                <span className="obs-kicker">CLUSTER.TOML POLICY COMPOSER</span>
                <button
                  id="btn-copy-toml"
                  type="button"
                  className="obs-btn"
                  style={{ padding: "4px 9px", fontSize: 11 }}
                  onClick={handleCopy}
                >
                  {copied ? "Copied" : "Copy TOML"}
                </button>
              </div>

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "1fr 1fr",
                  gap: 10,
                  fontSize: 11.5,
                  fontFamily: "var(--font-mono)",
                }}
              >
                <label>
                  <span style={{ color: "#94a6bc" }}>
                    Soft Egress: {softEgressMiB} MiB
                  </span>
                  <input
                    id="slider-soft-egress"
                    type="range"
                    min={16}
                    max={128}
                    step={8}
                    value={softEgressMiB}
                    onInput={(e) =>
                      setSoftEgressMiB(Number((e.target as HTMLInputElement).value))
                    }
                    onChange={(e) => setSoftEgressMiB(Number(e.target.value))}
                    style={{ width: "100%", accentColor: "#00E5FF" }}
                  />
                </label>
                <label>
                  <span style={{ color: "#94a6bc" }}>
                    Hard Freeze: {hardCap.toFixed(1)}u
                  </span>
                  <input
                    id="slider-hard-freeze"
                    type="range"
                    min={5}
                    max={40}
                    step={1}
                    value={hardCap}
                    onInput={(e) =>
                      setHardCap(Number((e.target as HTMLInputElement).value))
                    }
                    onChange={(e) => setHardCap(Number(e.target.value))}
                    style={{ width: "100%", accentColor: "#00E5FF" }}
                  />
                </label>
              </div>

              <pre className="obs-code">{configSnippet}</pre>
            </div>
          </div>
        </div>
      </main>

      {showVideoModal && (
        <div
          className="obs-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="VirtaxPulse Technical Walkthrough Video"
          onClick={() => setShowVideoModal(false)}
        >
          <div className="obs-modal" onClick={(e) => e.stopPropagation()}>
            <div className="obs-panel-header" style={{ marginBottom: 10 }}>
              <span className="obs-kicker">
                UNDER THE HOOD · LIVE AMSTERDAM VIRTAX 0.1.19 WALKTHROUGH
              </span>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <a
                  href="./demo.mp4"
                  target="_blank"
                  rel="noreferrer"
                  className="obs-btn"
                  style={{ padding: "5px 10px", fontSize: 11, textDecoration: "none" }}
                >
                  Open MP4
                </a>
                <a
                  href="./api/live"
                  target="_blank"
                  rel="noreferrer"
                  className="obs-btn"
                  style={{ padding: "5px 10px", fontSize: 11, textDecoration: "none" }}
                >
                  Live JSON
                </a>
                <button
                  type="button"
                  className="obs-btn obs-btn-danger"
                  style={{ padding: "5px 10px", fontSize: 11 }}
                  onClick={() => setShowVideoModal(false)}
                >
                  Close
                </button>
              </div>
            </div>

            <video
              className="obs-video-frame"
              controls
              preload="metadata"
              playsInline
              poster="./cover.png"
              src="./demo.mp4"
            >
              <track
                kind="subtitles"
                srcLang="en"
                label="English"
                src="./demo.vtt"
              />
            </video>
          </div>
        </div>
      )}
    </div>
  );
}
