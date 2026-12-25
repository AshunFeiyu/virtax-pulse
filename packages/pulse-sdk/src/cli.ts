#!/usr/bin/env node
import { control } from "virtax/testing";
import { ClusterPulseEngine, runForkStormVerification } from "./engine.js";
import { runLiveHardwareBenchmark } from "./live_bench.js";

function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

async function cmdVerify(args: readonly string[]): Promise<void> {
  const isLive = args.includes("--live");
  const forksArg = args.find((a) => a.startsWith("--forks="));
  const forkCount = forksArg ? Number(forksArg.split("=")[1]) : 8;
  const jsonOut = args.includes("--json");

  let fakeCtl: Awaited<ReturnType<typeof control>> | undefined;
  if (!isLive) {
    fakeCtl = await control();
  }

  try {
    const engine = await ClusterPulseEngine.connect(
      isLive
        ? undefined
        : { endpoint: "127.0.0.1", apiKey: "vx_pulse_fake_test_key" },
    );

    const result = await runForkStormVerification({
      engine,
      forkCount,
    });

    if (jsonOut) {
      console.log(JSON.stringify(result, null, 2));
      await engine.client.close();
      return;
    }

    const s0 = result.beforeBreakerSummary;
    const s1 = result.afterHibernateSummary;

    console.log(
      `\n[VirtaxPulse] Mode: ${isLive ? "LIVE VIRTAX CLUSTER" : "VIRTAX 0.1.19 WIRE CONTROL PLANE (virtax/testing)"}`,
    );
    console.log(
      `Root Machine: ${result.rootMachineId} -> Captured CoW Point: ${result.basePointId} -> Forked ${result.forkMachineIds.length} warm VMs`,
    );
    console.log("─".repeat(96));
    console.log(
      `Naive Per-VM RAM Billing : ${formatBytes(s0.naiveTotalMemoryBytes).padEnd(12)} | Naive Cost Units : ${s0.naiveTotalCostUnits.toFixed(3)}`,
    );
    console.log(
      `True CoW Physical RAM    : ${formatBytes(s0.truePhysicalMemoryBytes).padEnd(12)} | Fair Cost Units  : ${s0.totalCostUnits.toFixed(3)} (${s0.memoryOverbillingFactor}x overbilling eliminated)`,
    );
    console.log("─".repeat(96));
    console.log(
      "MACHINE".padEnd(16) +
        "PHASE".padEnd(13) +
        "SHARED CoW".padEnd(13) +
        "DIRTY RSS".padEnd(13) +
        "EGRESS".padEnd(12) +
        "FAIR COST".padEnd(12) +
        "STAGE",
    );
    for (const m of s1.machines) {
      console.log(
        (m.name ?? m.machineId).slice(0, 15).padEnd(16) +
          m.phase.padEnd(13) +
          formatBytes(m.sharedMemoryAmortizedBytes).padEnd(13) +
          formatBytes(m.exclusiveMemoryDirtyBytes).padEnd(13) +
          formatBytes(m.externalEgressBytes).padEnd(12) +
          m.costUnits.toFixed(3).padEnd(12) +
          m.stage,
      );
    }
    console.log("─".repeat(96));
    console.log("Circuit-Breaker Transitions:");
    for (const act of [...result.triggeredActions, result.wakeAction]) {
      console.log(
        `  [${act.id}] ${act.machineName ?? act.machineId}: ${act.fromStage} -> ${act.toStage} (${act.reason}) | API: ${act.virtaxApiCalls.join(", ")}`,
      );
    }
    console.log("");
    await engine.client.close();
  } finally {
    await fakeCtl?.close();
  }
}

async function cmdStatus(args: readonly string[]): Promise<void> {
  const jsonOut = args.includes("--json");
  const engine = await ClusterPulseEngine.connect();
  try {
    const summary = await engine.reconcile();
    if (jsonOut) {
      console.log(JSON.stringify(summary, null, 2));
      return;
    }
    console.log(
      `VirtaxPulse Cluster Summary — ${summary.totalMachines} machines (${summary.runningMachines} running, ${summary.hibernatedMachines} hibernated), ${summary.totalPoints} CoW points`,
    );
    console.log(
      `Physical CoW Memory: ${formatBytes(summary.truePhysicalMemoryBytes)} vs Naive: ${formatBytes(summary.naiveTotalMemoryBytes)} (${summary.memoryOverbillingFactor}x)`,
    );
    for (const m of summary.machines) {
      console.log(
        `  ${m.machineId} (${m.name ?? "-"}) [${m.phase}] worker=${m.worker} shared=${formatBytes(m.sharedMemoryAmortizedBytes)} dirty=${formatBytes(m.exclusiveMemoryDirtyBytes)} cost=${m.costUnits} stage=${m.stage}`,
      );
    }
  } finally {
    await engine.client.close();
  }
}

async function main(): Promise<void> {
  const [sub = "verify", ...rest] = process.argv.slice(2);
  if (sub === "verify") {
    await cmdVerify(rest);
  } else if (sub === "status") {
    await cmdStatus(rest);
  } else if (sub === "live-bench") {
    const host = process.env["VIRTAX_API"] ?? "45.77.139.14";
    const apiKey = process.env["VIRTAX_API_KEY"];
    if (!apiKey) {
      throw new Error("VIRTAX_API_KEY environment variable is required for live-bench");
    }
    const keepLive = rest.includes("--keep-live");
    const report = await runLiveHardwareBenchmark({
      sshHost: host,
      apiKey,
      forkCount: 8,
      keepLive,
    });
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      "Usage:\n  vx-pulse verify [--live] [--forks=8] [--json]\n  vx-pulse status [--json]\n  vx-pulse live-bench [--keep-live]",
    );
  }
}

main().catch((err: unknown) => {
  console.error("[vx-pulse] error:", err);
  process.exitCode = 1;
});
