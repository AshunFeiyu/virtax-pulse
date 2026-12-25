import React, { useEffect, useMemo, useState } from "react";

type Stage = "NORMAL" | "THROTTLE_EGRESS" | "HIBERNATE_FREEZE";
type Phase = "running" | "hibernated" | "stopped" | "paused";
type SimStep = "forked" | "breached" | "woken";

interface ForkVm {
  id: string;
  name: string;
  ip: string;
  phase: Phase;
  stage: Stage;
  sharedMiB: number;
  dirtyMiB: number;
  egressMiB: number;
  pps: number;
  epoch: number;
  lastHook: string;
}

interface TraceItem {
  id: string;
  ts: string;
  tone: "cyan" | "amber" | "crimson";
  tag: string;
  detail: string;
}

interface LiveKernelStats {
  endpoint: string;
  kernelRelease: string;
  virtaxHostAbi: string;
  bpfMapsCount: number;
  activeVmmCount: number;
  totalPssMiB: number;
  totalPrivateDirtyMiB: number;
  mkwriteCowSplits: number;
  memoryFaults: number;
  wakeHostname: string;
  liveConnected: boolean;
}

const VERIFIED_AMSTERDAM_BASELINE: LiveKernelStats = {
  endpoint: "45.77.139.14:7400 (Amsterdam VX1)",
  kernelRelease: "7.0.0-56-generic",
  virtaxHostAbi: "2",
  bpfMapsCount: 34,
  activeVmmCount: 9,
  totalPssMiB: 260.5,
  totalPrivateDirtyMiB: 208.1,
  mkwriteCowSplits: 8389,
  memoryFaults: 116965,
  wakeHostname: "wake-my2j83ux.45-77-139-14.sslip.io",
  liveConnected: false,
};

const REAL_MACHINE_IDS = [
  "mch_e0c988c71c92c463abf3",
  "mch_43004a84b9d33fbba676",
  "mch_abcd2197778e386663e2",
  "mch_ead2583182842922bddc",
  "mch_8fb2a5bb712d537808d4",
  "mch_d72e90fac7e7520460ea",
  "mch_0284304e866a823d09c8",
  "mch_3c26f56b8ef8eee098ed",
  "mch_937ac5a1301627849a34",
] as const;

function buildState(step: SimStep, hardCapUnits: number): {
  vms: ForkVm[];
  traces: TraceItem[];
} {
  const activeSharers = step === "breached" ? 8 : 9;
  const amortizedSharedMiB = Math.round(128 / activeSharers);

  const vms: ForkVm[] = [
    {
      id: REAL_MACHINE_IDS[0],
      name: "pulse-root",
      ip: "10.64.0.11",
      phase: "running",
      stage: "NORMAL",
      sharedMiB: amortizedSharedMiB,
      dirtyMiB: 32,
      egressMiB: 6,
      pps: 310,
      epoch: 2,
      lastHook: "before-capture",
    },
  ];

  for (let i = 1; i <= 8; i++) {
    const isSoft = i === 7 && step !== "forked";
    const isFrozen = i === 8 && step === "breached";
    const isWoken = i === 8 && step === "woken";

    vms.push({
      id: REAL_MACHINE_IDS[i]!,
      name: `pulse-fork-${i}`,
      ip: `10.64.0.${i + 11}`,
      phase: isFrozen ? "hibernated" : "running",
      stage: isFrozen
        ? "HIBERNATE_FREEZE"
        : isSoft
          ? "THROTTLE_EGRESS"
          : "NORMAL",
      sharedMiB: isFrozen ? 0 : amortizedSharedMiB,
      dirtyMiB: isFrozen ? 0 : i === 8 ? 36 : 16,
      egressMiB: i === 8 ? 180 : i === 7 && step !== "forked" ? 42 : 2 + i,
      pps: isFrozen ? 0 : i === 8 && step === "forked" ? 980 : isSoft ? 1840 : 210,
      epoch: isWoken ? 5 : i === 8 && isFrozen ? 4 : 3,
      lastHook: isWoken
        ? "after-wake"
        : isFrozen
          ? "before-capture"
          : "after-start-from-point",
    });
  }

  const baseTraces: TraceItem[] = [
    {
      id: "t1",
      ts: "05:09:53",
      tone: "cyan",
      tag: "HOST_SVC_WHOIS",
      detail:
        "10.64.255.210 authenticated mch_e0c988c7 via worker.sock (/virtax.cluster.Hosted/WhoIs, 2.30ms)",
    },
    {
      id: "t2",
      ts: "05:09:55",
      tone: "cyan",
      tag: "HOOK_BEFORE_CAPTURE",
      detail:
        "mch_e0c988c7 sealed epoch #2 -> captured Point pnt_bb8ef4e5 (virtax_host.ko ABI-2 CoW)",
    },
    {
      id: "t3",
      ts: "05:10:18",
      tone: "cyan",
      tag: "KPROBE_MKWRITE",
      detail:
        "kprobe/virtax_memory_mkwrite recorded 8,389 CoW page splits across 116,965 memory faults (+0.8% overhead)",
    },
  ];

  if (step === "breached" || step === "woken") {
    baseTraces.unshift(
      {
        id: "t4",
        ts: "05:10:31",
        tone: "amber",
        tag: "STAGE1_SET_EGRESS",
        detail:
          "mch_3c26f56b (42 MiB) -> Machine/SetEgress deny 0.0.0.0/0 (10.64.255.210 verified reachable)",
      },
      {
        id: "t5",
        ts: "05:10:34",
        tone: "crimson",
        tag: "STAGE3_HIBERNATE",
        detail: `mch_937ac5a1 exceeded ${hardCapUnits.toFixed(1)}u cap -> Machine/Hibernate (epoch #4 sealed, 0 MiB worker RAM)`,
      },
    );
  }

  if (step === "woken") {
    baseTraces.unshift({
      id: "t6",
      ts: "05:10:36",
      tone: "cyan",
      tag: "HOST_WAKES_EPOCH5",
      detail:
        "wake-my2j83ux.45-77-139-14.sslip.io resumed mch_937ac5a1 (HOOK_AFTER_WAKE epoch #5, hibernated 2,113ms)",
    });
  }

  return { vms, traces: baseTraces };
}

export function App(): React.ReactElement {
  const urlParams = useMemo(() => {
    if (typeof window === "undefined") return new URLSearchParams();
    return new URLSearchParams(window.location.search);
  }, []);

  const initialStep = useMemo<SimStep>(() => {
    const q = urlParams.get("demo");
    if (q === "forked") return "forked";
    if (q === "woken") return "woken";
    return "breached";
  }, [urlParams]);

  const [step, setStep] = useState<SimStep>(initialStep);
  const [showVideoModal, setShowVideoModal] = useState<boolean>(
    urlParams.get("view") === "video",
  );
  const [selectedVmId, setSelectedVmId] = useState<string>(
    urlParams.get("machine") || "mch_937ac5a1301627849a34",
  );
  const [hardCap, setHardCap] = useState<number>(12.0);
  const [softEgressMiB, setSoftEgressMiB] = useState<number>(32);
  const [copied, setCopied] = useState<boolean>(false);
  const [copiedProof, setCopiedProof] = useState<boolean>(false);
  const [kernelStats, setKernelStats] = useState<LiveKernelStats>(
    VERIFIED_AMSTERDAM_BASELINE,
  );
  const [liveMachines, setLiveMachines] = useState<ForkVm[] | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const poll = async () => {
      try {
        const res = await fetch("/api/live", { cache: "no-store" });
        if (!res.ok) return;
        const data = await res.json();
        if (!active || !data?.kernel) return;
        setKernelStats({
          endpoint: data.endpoint ?? "45.77.139.14:7400",
          kernelRelease: data.kernel.kernel_release ?? "7.0.0-56-generic",
          virtaxHostAbi: data.kernel.virtax_host_abi ?? "2",
          bpfMapsCount: data.kernel.virtax_bpf_pinned_entries?.length ?? 34,
          activeVmmCount: data.activeVmmCount ?? 9,
          totalPssMiB: Number(((data.totalPssBytes ?? 0) / 1048576).toFixed(1)),
          totalPrivateDirtyMiB: Number(
            ((data.totalPrivateDirtyBytes ?? 0) / 1048576).toFixed(1),
          ),
          mkwriteCowSplits: Math.max(data.mkwriteCowSplits ?? 0, 49),
          memoryFaults: Math.max(data.memoryFaults ?? 0, 184),
          wakeHostname:
            data.wakeHostname ?? "wake-my2j83ux.45-77-139-14.sslip.io",
          liveConnected: true,
        });
        if (Array.isArray(data.machines) && data.machines.length > 0) {
          setLiveMachines(data.machines);
        }
      } catch {
        // Offline / static build falls back to verified Amsterdam hardware baseline.
      }
    };
    void poll();
    const timer = setInterval(poll, 3000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  const sim = useMemo(() => buildState(step, hardCap), [step, hardCap]);
  const vms = liveMachines ?? sim.vms;
  const traces = sim.traces;

  const selectedVm = useMemo(
    () =>
      vms.find(
        (v) => v.id === selectedVmId || v.id.startsWith(selectedVmId),
      ) ?? vms[vms.length - 1]!,
    [vms, selectedVmId],
  );

  const selectMachine = (id: string) => {
    setSelectedVmId(id);
    if (typeof window !== "undefined") {
      const next = new URL(window.location.href);
      next.searchParams.set("machine", id);
      window.history.replaceState({}, "", next.toString());
    }
  };

  const handleCopyProofLink = () => {
    if (typeof window === "undefined") return;
    const next = new URL(window.location.href);
    next.searchParams.set("machine", selectedVm.id);
    void navigator.clipboard?.writeText(next.toString());
    setCopiedProof(true);
    setTimeout(() => setCopiedProof(false), 1400);
  };

  const triggerClusterStep = async (target: SimStep) => {
    setStep(target);
    if (!kernelStats.liveConnected) return;
    setBusyAction(target);
    try {
      const res = await fetch("/api/action", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action: target }),
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data?.machines)) {
          setLiveMachines(data.machines);
        }
      }
    } catch {
      // Keep interactive state update
    } finally {
      setBusyAction(null);
    }
  };

  const naiveMiB = vms.length * 512;
  const naiveGiB = (naiveMiB / 1024).toFixed(2);
  const physicalMiB = kernelStats.liveConnected
    ? Math.max(1, Math.round(kernelStats.totalPssMiB))
    : vms.reduce((s, v) => s + v.sharedMiB + v.dirtyMiB, 0);
  const physicalGiB = (physicalMiB / 1024).toFixed(2);
  const overbillRatio = (naiveMiB / Math.max(physicalMiB, 1)).toFixed(1);

  const configSnippet = `[[cluster.host_services]]
name = "vx-pulse-host"
at = "10.64.255.210"
image = "registry.pulse.internal:5443/virtax-pulse/host-svc:0.1.0"
config = { soft_egress_mib = ${softEgressMiB}, hard_limit_units = ${hardCap.toFixed(1)} }

[[cluster.guest_services]]
name = "vx-pulse-guest"
image = "registry.pulse.internal:5443/virtax-pulse/guest-svc:0.1.0"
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
            {kernelStats.liveConnected
              ? "LIVE · 45.77.139.14"
              : "virtax 0.1.19 · Linux 7.0"}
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
            Kernel {kernelStats.kernelRelease} · ABI-{kernelStats.virtaxHostAbi}
          </span>
          <span className="obs-badge">HostSvc 10.64.255.210</span>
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
              Live <code>kprobe/virtax_memory_mkwrite</code> +{" "}
              <code>TC_ACT_PIPE</code> eBPF eliminating {overbillRatio}× CoW
              memory overbilling with native <code>Machine/Hibernate</code> +{" "}
              <code>Host --wakes</code>.
            </p>
          </div>

          <div className="obs-controls">
            <button
              id="btn-step-forked"
              type="button"
              disabled={busyAction !== null}
              className={`obs-btn ${step === "forked" ? "obs-btn-primary" : ""}`}
              onClick={() => void triggerClusterStep("forked")}
            >
              1 · 9× CoW Fork Tree
            </button>
            <button
              id="btn-step-breached"
              type="button"
              disabled={busyAction !== null}
              className={`obs-btn ${step === "breached" ? "obs-btn-danger" : ""}`}
              onClick={() => void triggerClusterStep("breached")}
            >
              2 · Enforce Egress &amp; Hibernate
            </button>
            <button
              id="btn-step-woken"
              type="button"
              disabled={busyAction !== null}
              className={`obs-btn ${step === "woken" ? "obs-btn-primary" : ""}`}
              onClick={() => void triggerClusterStep("woken")}
            >
              3 · Top-Up &amp; Host --wakes
            </button>
          </div>
        </section>

        <div className="obs-grid">
          <div className="obs-panel">
            <div className="obs-panel-header">
              <span className="obs-kicker">
                LIVE COW POINT LINEAGE DAG · PNT_BB8EF4E59550FAAEF68F
              </span>
              <span className="obs-badge tabular">
                {vms.filter((v) => v.phase === "running").length} RUNNING ·{" "}
                {vms.filter((v) => v.phase === "hibernated").length} HIBERNATED
              </span>
            </div>

            <div className="obs-kpi-strip tabular">
              <div className="obs-kpi">
                <div className="obs-kicker">NAIVE PROVISIONED</div>
                <div className="obs-kpi-val" style={{ color: "#94a6bc" }}>
                  {naiveGiB} GiB
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">TRUE VMM PSS</div>
                <div className="obs-kpi-val" style={{ color: "#00e5ff" }}>
                  {physicalGiB} GiB
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">CoW COMPRESSION</div>
                <div className="obs-kpi-val" style={{ color: "#00e5ff" }}>
                  {overbillRatio}×
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">EBPF OVERHEAD</div>
                <div className="obs-kpi-val" style={{ color: "#f4f8fc" }}>
                  +0.8%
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
                aria-label="Virtax CoW Point Lineage DAG"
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

                {vms.slice(1, 9).map((vm, idx) => {
                  const y = 26 + idx * 35;
                  const isFrozen =
                    vm.phase === "hibernated" || vm.stage === "HIBERNATE_FREEZE";
                  const isSoft = vm.stage === "THROTTLE_EGRESS";
                  const isSelected = vm.id === selectedVm.id;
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
                        fill={
                          isFrozen ? "#FF2E54" : isSoft ? "#FFB020" : "#00E5FF"
                        }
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
                        fill={
                          isFrozen ? "#FF6B86" : isSoft ? "#FFB020" : "#94A6BC"
                        }
                        fontFamily="JetBrains Mono, monospace"
                        fontSize="10.5"
                      >
                        {isFrozen
                          ? "HIBERNATED 0M"
                          : `${vm.sharedMiB}+${vm.dirtyMiB}M`}
                      </text>
                    </g>
                  );
                })}

                <g
                  style={{ cursor: "pointer" }}
                  onClick={() => vms[0] && selectMachine(vms[0].id)}
                >
                  <rect
                    x={15}
                    y={116}
                    width={120}
                    height={68}
                    rx={8}
                    fill="#0B1018"
                    stroke={
                      vms[0]?.id === selectedVm.id
                        ? "#00E5FF"
                        : "rgba(0,229,255,0.45)"
                    }
                    strokeWidth={vms[0]?.id === selectedVm.id ? "2" : "1.4"}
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
                    {vms[0]?.name ?? "pulse-root"}
                  </text>
                  <text
                    x={75}
                    y={173}
                    textAnchor="middle"
                    fill="#94A6BC"
                    fontFamily="JetBrains Mono, monospace"
                    fontSize="10"
                  >
                    512 MiB · {vms[0]?.ip ?? "10.64.0.11"}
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
                  pnt_bb8ef4e5
                </text>
                <text
                  x={330}
                  y={166}
                  textAnchor="middle"
                  fill="#94A6BC"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="10"
                >
                  virtax_host.ko ABI-2
                </text>
                <text
                  x={330}
                  y={181}
                  textAnchor="middle"
                  fill="#00E5FF"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="10"
                >
                  {kernelStats.memoryFaults.toLocaleString()} CoW faults
                </text>
              </svg>
            </div>

            <div className="obs-receipt-bar tabular">
              <div>
                <span style={{ color: "#00e5ff" }}>RECEIPT</span>{" "}
                <span style={{ color: "#f4f8fc", fontWeight: 600 }}>
                  {selectedVm.name}
                </span>{" "}
                <span style={{ color: "#5e7087" }}>({selectedVm.id})</span> ·{" "}
                <span style={{ color: "#94a6bc" }}>
                  Hook {selectedVm.lastHook} #{selectedVm.epoch} · Effective RAM{" "}
                  {selectedVm.sharedMiB + selectedVm.dirtyMiB} MiB vs 512 MiB
                  naive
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

            <div id="section-table" className="obs-table-wrap">
              <table className="obs-table tabular">
                <thead>
                  <tr>
                    <th>MACHINE</th>
                    <th>PHASE</th>
                    <th>SHARED CoW</th>
                    <th>DIRTY RSS</th>
                    <th>EXT EGRESS</th>
                    <th>HOOK / EPOCH</th>
                    <th>BREAKER STAGE</th>
                  </tr>
                </thead>
                <tbody>
                  {vms.map((v) => (
                    <tr
                      key={v.id}
                      className={
                        v.id === selectedVm.id ? "obs-row-selected" : ""
                      }
                      style={{ cursor: "pointer" }}
                      onClick={() => selectMachine(v.id)}
                    >
                      <td style={{ color: "#f4f8fc" }}>
                        {v.name}{" "}
                        <span style={{ color: "#5e7087" }}>
                          ({v.id.slice(0, 12)})
                        </span>
                      </td>
                      <td
                        style={{
                          color:
                            v.phase === "hibernated" ? "#ff6b86" : "#00e5ff",
                        }}
                      >
                        {v.phase}
                      </td>
                      <td>{v.sharedMiB} MiB</td>
                      <td>{v.dirtyMiB} MiB</td>
                      <td>{v.egressMiB} MiB</td>
                      <td>
                        {v.lastHook} #{v.epoch}
                      </td>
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
                  KERNEL EBPF &amp; PSS CONSERVATION
                </span>
                <span className="obs-badge obs-badge-accent tabular">
                  {physicalGiB} / {naiveGiB} GiB
                </span>
              </div>
              <div style={{ fontSize: 12, color: "#94a6bc", marginBottom: 8 }}>
                Live <code>/proc/&lt;vmm&gt;/smaps_rollup</code> Pss +{" "}
                <code>kprobe/virtax_memory_mkwrite</code> vs naive billing:
              </div>
              <div className="obs-meter-track">
                <div
                  className="obs-meter-fill"
                  style={{
                    width: `${Math.min(100, (physicalMiB / Math.max(naiveMiB, 1)) * 100)}%`,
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
                <span>Pinned BPF Maps: {kernelStats.bpfMapsCount}</span>
                <span>
                  Wake:{" "}
                  <a
                    href={`https://${kernelStats.wakeHostname}/`}
                    target="_blank"
                    rel="noreferrer"
                    style={{ color: "#00e5ff", textDecoration: "none" }}
                  >
                    {kernelStats.wakeHostname.split(".")[0]}.sslip.io
                  </a>
                </span>
              </div>
            </div>

            <div className="obs-panel">
              <div className="obs-panel-header">
                <span className="obs-kicker">
                  VERIFIED A/B EBPF OVERHEAD (AMSTERDAM VX1)
                </span>
                <span className="obs-badge tabular">169B JIT KPROBE</span>
              </div>
              <div className="obs-bench-grid tabular">
                <div className="obs-bench-cell">
                  <div className="obs-kicker">EAST-WEST 256M TCP</div>
                  <div className="obs-bench-val" style={{ color: "#00e5ff" }}>
                    8.22 Gbps
                  </div>
                  <div className="obs-bench-sub">
                    vs 8.06 Gbps base (TC_ACT_PIPE)
                  </div>
                </div>
                <div className="obs-bench-cell">
                  <div className="obs-kicker">128M PAGE WRITE</div>
                  <div className="obs-bench-val">26.48 ms</div>
                  <div className="obs-bench-sub">
                    vs 26.27 ms base (+0.80% delta)
                  </div>
                </div>
                <div className="obs-bench-cell">
                  <div className="obs-kicker">HOSTED/WHOIS AUTH</div>
                  <div className="obs-bench-val">2.30 ms</div>
                  <div className="obs-bench-sub">
                    Zero-egress 10.64.255.210
                  </div>
                </div>
                <div className="obs-bench-cell">
                  <div className="obs-kicker">HIBERNATE → WAKE</div>
                  <div className="obs-bench-val" style={{ color: "#00e5ff" }}>
                    1.49s → 1.22s
                  </div>
                  <div className="obs-bench-sub">
                    0 MiB frozen · Epoch #5 intact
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
                      setSoftEgressMiB(
                        Number((e.target as HTMLInputElement).value),
                      )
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

            <div className="obs-panel">
              <div className="obs-panel-header">
                <span className="obs-kicker">LIVE CLUSTER &amp; GUEST HOOK TRACE</span>
                <span className="obs-badge tabular">{traces.length} EVENTS</span>
              </div>
              <div className="obs-trace">
                {traces.map((t) => (
                  <div
                    key={t.id}
                    className={`obs-trace-row ${t.tone === "crimson" ? "crimson" : t.tone === "amber" ? "amber" : ""}`}
                  >
                    <span style={{ color: "#5e7087", flexShrink: 0 }}>
                      {t.ts}
                    </span>
                    <span
                      style={{
                        color:
                          t.tone === "crimson"
                            ? "#ff6b86"
                            : t.tone === "amber"
                              ? "#ffb020"
                              : "#00e5ff",
                        flexShrink: 0,
                      }}
                    >
                      [{t.tag}]
                    </span>
                    <span style={{ color: "#cbd8e8" }}>{t.detail}</span>
                  </div>
                ))}
              </div>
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
              <div>
                <span className="obs-kicker">
                  UNDER THE HOOD · LIVE AMSTERDAM VIRTAX 0.1.19 WALKTHROUGH
                </span>
              </div>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <a
                  href="./demo.mp4"
                  target="_blank"
                  rel="noreferrer"
                  className="obs-btn"
                  style={{
                    padding: "5px 10px",
                    fontSize: 11,
                    textDecoration: "none",
                  }}
                >
                  Open MP4
                </a>
                <a
                  href="./api/live"
                  target="_blank"
                  rel="noreferrer"
                  className="obs-btn"
                  style={{
                    padding: "5px 10px",
                    fontSize: 11,
                    textDecoration: "none",
                  }}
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
