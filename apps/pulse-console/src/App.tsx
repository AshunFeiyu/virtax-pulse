import React, { useMemo, useState } from "react";

type Stage = "NORMAL" | "THROTTLE_EGRESS" | "HIBERNATE_FREEZE";
type Phase = "running" | "hibernated";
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

function buildState(step: SimStep, hardCapUnits: number): {
  vms: ForkVm[];
  traces: TraceItem[];
} {
  // 1 root (2048 MiB Point captured) + 8 forks = 9 VMs sharing 2048 MiB frozen Point layer in virtax_host.ko
  const activeSharers = step === "breached" ? 8 : 9;
  const amortizedSharedMiB = Math.round(2048 / activeSharers);

  const vms: ForkVm[] = [
    {
      id: "mch_4e2d81f6",
      name: "agent-root",
      ip: "10.64.0.2",
      phase: "running",
      stage: "NORMAL",
      sharedMiB: amortizedSharedMiB,
      dirtyMiB: 128,
      egressMiB: 6,
      pps: 310,
      epoch: 1,
      lastHook: "before-capture",
    },
  ];

  for (let i = 1; i <= 8; i++) {
    const isSoft = i === 7 && step === "breached";
    const isFrozen = i === 8 && step === "breached";
    const isWoken = i === 8 && step === "woken";

    vms.push({
      id: `mch_fork_0${i}`,
      name: `agent-fork-${i}`,
      ip: `10.64.0.${i + 2}`,
      phase: isFrozen ? "hibernated" : "running",
      stage: isFrozen
        ? "HIBERNATE_FREEZE"
        : isSoft
          ? "THROTTLE_EGRESS"
          : "NORMAL",
      sharedMiB: isFrozen ? 0 : amortizedSharedMiB,
      dirtyMiB: isFrozen ? 0 : i === 8 ? 320 : 96,
      egressMiB: i === 8 ? 220 : i === 7 && step !== "forked" ? 45 : 4 + i,
      pps: isFrozen ? 0 : i === 8 && step === "forked" ? 980 : isSoft ? 1840 : 410,
      epoch: isWoken ? 2 : 1,
      lastHook: isWoken ? "after-wake" : "after-start-from-point",
    });
  }

  const baseTraces: TraceItem[] = [
    {
      id: "t1",
      ts: "00:00.118",
      tone: "cyan",
      tag: "HOOK_BEFORE_CAPTURE",
      detail: "mch_4e2d81f6 flushed 24 MiB -> captured Point pnt_a83c0e6d (2.00 GiB zero-copy)",
    },
    {
      id: "t2",
      ts: "00:00.205",
      tone: "cyan",
      tag: "POINT_FORK_8X",
      detail: "8 warm microVMs booted from pnt_a83c0e6d in 87ms median; PRNG reseeded via GuestService",
    },
    {
      id: "t3",
      ts: "00:00.410",
      tone: "cyan",
      tag: "HOST_SVC_WHOIS",
      detail: "10.64.255.210 authenticated 9/9 VMs over worker.sock (virtax.cluster.Hosted/WhoIs)",
    },
  ];

  if (step === "breached" || step === "woken") {
    baseTraces.unshift(
      {
        id: "t4",
        ts: "00:01.140",
        tone: "amber",
        tag: "STAGE1_SET_EGRESS",
        detail: "agent-fork-7 (45 MiB egress) -> Machine/SetEgress deny 0.0.0.0/0 (10.64.255.210 kept open)",
      },
      {
        id: "t5",
        ts: "00:01.295",
        tone: "crimson",
        tag: "STAGE3_HIBERNATE",
        detail: `agent-fork-8 exceeded ${hardCapUnits.toFixed(1)}u cap -> Machine/Hibernate (155ms to pool, 0 MiB worker RAM)`,
      },
    );
  }

  if (step === "woken") {
    baseTraces.unshift({
      id: "t6",
      ts: "00:02.088",
      tone: "cyan",
      tag: "HOST_WAKES_RESUME",
      detail: "Quota topped up to 50.0u -> Host --wakes resumed agent-fork-8 in 93ms (HOOK_AFTER_WAKE epoch #2)",
    });
  }

  return { vms, traces: baseTraces };
}

export function App(): React.ReactElement {
  const initialStep = useMemo<SimStep>(() => {
    if (typeof window !== "undefined") {
      const q = new URLSearchParams(window.location.search).get("demo");
      if (q === "freeze" || q === "breached") return "breached";
      if (q === "woken") return "woken";
    }
    return "forked";
  }, []);

  const [step, setStep] = useState<SimStep>(initialStep);
  const [hardCap, setHardCap] = useState<number>(12.0);
  const [softEgressMiB, setSoftEgressMiB] = useState<number>(32);
  const [copied, setCopied] = useState<boolean>(false);

  const { vms, traces } = useMemo(
    () => buildState(step, hardCap),
    [step, hardCap],
  );

  const naiveGiB = (vms.length * 2.0).toFixed(2);
  const physicalMiB = vms.reduce((s, v) => s + v.sharedMiB + v.dirtyMiB, 0);
  const physicalGiB = (physicalMiB / 1024).toFixed(2);
  const overbillRatio = (
    (vms.length * 2048) /
    Math.max(physicalMiB, 1)
  ).toFixed(2);

  const configSnippet = `[[cluster.host_services]]
name = "vx-pulse-host"
at = "10.64.255.210"
image = "ghcr.io/ashunfeiyu/vx-pulse-host:0.1.0"
config = { soft_egress_mib = ${softEgressMiB}, hard_limit_units = ${hardCap.toFixed(1)} }

[[cluster.guest_services]]
name = "vx-pulse-guest"
image = "ghcr.io/ashunfeiyu/vx-pulse-guest:0.1.0"
command = ["/bin/pulse-guest-svc"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]`;

  const handleCopy = () => {
    void navigator.clipboard?.writeText(configSnippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  return (
    <div className="obs-canvas">
      <header className="obs-topbar">
        <div className="obs-brand">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
            <polygon
              points="12,2 22,7.5 22,16.5 12,22 2,16.5 2,7.5"
              stroke="#00E5FF"
              strokeWidth="1.75"
              fill="rgba(0,229,255,0.12)"
            />
            <circle cx="12" cy="12" r="3.2" fill="#00E5FF" />
          </svg>
          <span>VIRTAXPULSE</span>
          <span className="obs-badge obs-badge-accent">virtax 0.1.19</span>
        </div>

        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <span className="obs-badge">virtax_host.ko CoW ABI-2</span>
          <span className="obs-badge">eBPF TC_ACT_PIPE</span>
          <span className="obs-badge">HostService 10.64.255.210</span>
        </div>
      </header>

      <main className="obs-shell">
        <section className="obs-hero-row">
          <div>
            <h1 className="obs-title">
              CoW Point Lineage Metering &amp; Sub-200ms Hibernate Circuit-Breaker
            </h1>
            <p className="obs-subtitle">
              Eliminates {overbillRatio}× memory overbilling across forked microVMs and freezes runaway sandboxes via native{" "}
              <code>Machine/Hibernate</code> + <code>Host --wakes</code>.
            </p>
          </div>

          <div className="obs-controls">
            <button
              type="button"
              className={`obs-btn ${step === "forked" ? "obs-btn-primary" : ""}`}
              onClick={() => setStep("forked")}
            >
              1 · Fork 8× Warm VMs (87ms)
            </button>
            <button
              type="button"
              className={`obs-btn ${step === "breached" ? "obs-btn-danger" : ""}`}
              onClick={() => setStep("breached")}
            >
              2 · Trigger Egress Breach &amp; Hibernate
            </button>
            <button
              type="button"
              className={`obs-btn ${step === "woken" ? "obs-btn-primary" : ""}`}
              onClick={() => setStep("woken")}
            >
              3 · Top-Up &amp; Host --wakes (93ms)
            </button>
          </div>
        </section>

        <div className="obs-grid">
          {/* LEFT STAGE: Kinetic CoW Point Lineage DAG + Machine Table */}
          <div className="obs-panel">
            <div className="obs-panel-header">
              <span className="obs-kicker">
                LIVE COW POINT LINEAGE TOPOLOGY · /sys/fs/bpf/virtax-net
              </span>
              <span className="obs-badge tabular">
                {vms.filter((v) => v.phase === "running").length} RUNNING ·{" "}
                {vms.filter((v) => v.phase === "hibernated").length} HIBERNATED
              </span>
            </div>

            <div className="obs-kpi-strip tabular">
              <div className="obs-kpi">
                <div className="obs-kicker">NAIVE VPS BILLING</div>
                <div className="obs-kpi-val" style={{ color: "#94a6bc" }}>
                  {naiveGiB} GiB
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">TRUE COW PHYSICAL</div>
                <div className="obs-kpi-val" style={{ color: "#00e5ff" }}>
                  {physicalGiB} GiB
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">OVERBILLING SAVED</div>
                <div className="obs-kpi-val" style={{ color: "#00e5ff" }}>
                  {overbillRatio}×
                </div>
              </div>
              <div className="obs-kpi">
                <div className="obs-kicker">BREAKER LATENCY</div>
                <div
                  className="obs-kpi-val"
                  style={{
                    color: step === "breached" ? "#ff2e54" : "#f4f8fc",
                  }}
                >
                  {step === "breached" ? "155 ms" : step === "woken" ? "93 ms" : "0.0 ms"}
                </div>
              </div>
            </div>

            {/* SVG Kinetic Topology */}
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
                {/* Root -> Point conduit */}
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

                {/* Point -> 8 Fork Conduits */}
                {vms.slice(1).map((vm, idx) => {
                  const y = 26 + idx * 35;
                  const isFrozen = vm.stage === "HIBERNATE_FREEZE";
                  const isSoft = vm.stage === "THROTTLE_EGRESS";
                  const strokeBase = isFrozen
                    ? "rgba(255,46,84,0.34)"
                    : isSoft
                      ? "rgba(255,176,32,0.36)"
                      : "rgba(0,229,255,0.20)";
                  const packetColor = isSoft ? "#FFB020" : "#00E5FF";
                  const d = `M 395 150 C 465 150, 480 ${y}, 555 ${y}`;

                  return (
                    <g key={vm.id}>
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
                              : "#0b1018"
                        }
                        stroke={
                          isFrozen
                            ? "#FF2E54"
                            : isSoft
                              ? "#FFB020"
                              : "rgba(148,179,214,0.24)"
                        }
                        strokeWidth="1.2"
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

                {/* Root Machine Node */}
                <rect
                  x={15}
                  y={116}
                  width={120}
                  height={68}
                  rx={8}
                  fill="#0B1018"
                  stroke="rgba(0,229,255,0.45)"
                  strokeWidth="1.4"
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
                  agent-root
                </text>
                <text
                  x={75}
                  y={173}
                  textAnchor="middle"
                  fill="#94A6BC"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="10"
                >
                  2 GiB · 10.64.0.2
                </text>

                {/* CoW Point Node */}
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
                  pnt_a83c0e6d
                </text>
                <text
                  x={330}
                  y={166}
                  textAnchor="middle"
                  fill="#94A6BC"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="10"
                >
                  2048 MiB frozen
                </text>
                <text
                  x={330}
                  y={181}
                  textAnchor="middle"
                  fill="#00E5FF"
                  fontFamily="JetBrains Mono, monospace"
                  fontSize="10"
                >
                  {vms[0]!.sharedMiB} MiB / active VM
                </text>
              </svg>
            </div>

            {/* Per-Machine Attribution Table */}
            <div className="obs-table-wrap">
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
                    <tr key={v.id}>
                      <td style={{ color: "#f4f8fc" }}>{v.name}</td>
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

          {/* RIGHT RAIL: Conservation Gauge + Policy Composer + Execution Trace */}
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div className="obs-panel">
              <div className="obs-panel-header">
                <span className="obs-kicker">PHYSICAL MEMORY CONSERVATION</span>
                <span className="obs-badge obs-badge-accent tabular">
                  {physicalGiB} / {naiveGiB} GiB
                </span>
              </div>
              <div style={{ fontSize: 12, color: "#94a6bc", marginBottom: 8 }}>
                Amortized <code>virtax_host.ko</code> CoW pages + per-VMM{" "}
                <code>Private_Dirty</code> vs naive per-VM billing:
              </div>
              <div className="obs-meter-track">
                <div
                  className="obs-meter-fill"
                  style={{
                    width: `${Math.min(100, (physicalMiB / (vms.length * 2048)) * 100)}%`,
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
                <span>Shared Point: 2048 MiB</span>
                <span>
                  Dirty Delta:{" "}
                  {vms.reduce((s, v) => s + v.dirtyMiB, 0)} MiB
                </span>
              </div>
            </div>

            <div className="obs-panel">
              <div className="obs-panel-header">
                <span className="obs-kicker">CLUSTER.TOML POLICY COMPOSER</span>
                <button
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
                    type="range"
                    min={16}
                    max={128}
                    step={8}
                    value={softEgressMiB}
                    onChange={(e) => setSoftEgressMiB(Number(e.target.value))}
                    style={{ width: "100%", accentColor: "#00E5FF" }}
                  />
                </label>
                <label>
                  <span style={{ color: "#94a6bc" }}>
                    Hard Freeze: {hardCap.toFixed(1)}u
                  </span>
                  <input
                    type="range"
                    min={5}
                    max={40}
                    step={1}
                    value={hardCap}
                    onChange={(e) => setHardCap(Number(e.target.value))}
                    style={{ width: "100%", accentColor: "#00E5FF" }}
                  />
                </label>
              </div>

              <pre className="obs-code">{configSnippet}</pre>
            </div>

            <div className="obs-panel">
              <div className="obs-panel-header">
                <span className="obs-kicker">RAFT &amp; GUEST HOOK TRACE</span>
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
    </div>
  );
}
