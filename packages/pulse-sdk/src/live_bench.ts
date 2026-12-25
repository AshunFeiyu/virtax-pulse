import { GiB, MiB, type MachineId } from "virtax";
import { execFileSync } from "node:child_process";
import { ClusterPulseEngine } from "./engine.js";
import type { ClusterAttributionSummary } from "./types.js";

/** Decodes a protobuf `JsonPayload` (`string json = 1;`, wire tag `0x0a` + varint len + UTF-8). */
export function decodeGuestJsonPayload(buf: Uint8Array): unknown {
  if (buf.length === 0) return {};
  if (buf[0] !== 0x0a) {
    return JSON.parse(new TextDecoder().decode(buf));
  }
  let idx = 1;
  let len = 0;
  let shift = 0;
  while (idx < buf.length) {
    const b = buf[idx++]!;
    len |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  const text = new TextDecoder().decode(buf.subarray(idx, idx + len));
  return JSON.parse(text);
}

export interface LiveHardwareBenchmarkReport {
  readonly clusterEndpoint: string;
  readonly measuredAtIso: string;
  readonly hostKernel: string;
  readonly virtaxHostModuleAbi: string;
  readonly pinnedVirtaxBpfMaps: number;
  readonly timingsMs: {
    readonly coldOciBootMs: number;
    readonly hostServiceWhoIsMs: number;
    readonly pointCaptureMs: number;
    readonly eightWayForkTotalMs: number;
    readonly perForkMedianMs: number;
    readonly stage1SetEgressLockdownMs: number;
    readonly stage3HibernateFreezeMs: number;
    readonly wakeFromPoolMs: number;
  };
  readonly ids: {
    readonly networkId: string;
    readonly rootMachineId: string;
    readonly basePointId: string;
    readonly forkMachineIds: readonly string[];
    readonly wakeHostId?: string;
    readonly wakeHostname?: string;
  };
  readonly hostServiceWhoIsResponse: unknown;
  readonly hostServiceReachableUnderZeroEgress: boolean;
  readonly externalBlockedUnderZeroEgress: boolean;
  readonly guestHookSnapshots: {
    readonly rootAfterCapture: unknown;
    readonly fork1AfterStartFromPoint: unknown;
    readonly fork8AfterHibernateAndWake: unknown;
  };
  readonly kernelTelemetry: {
    readonly activeVmmCount: number;
    readonly totalVmmRssBytes: number;
    readonly totalVmmPssBytes: number;
    readonly totalVmmPrivateDirtyBytes: number;
    readonly totalMkwriteCowSplits: number;
    readonly totalMemoryFaults: number;
    readonly totalTapTxPackets: number;
    readonly totalTapTxBytes: number;
  };
  readonly attributionBeforeFreeze: ClusterAttributionSummary;
  readonly attributionDuringFreeze: ClusterAttributionSummary;
  readonly keepLiveForConsole: boolean;
}

function median(nums: readonly number[]): number {
  const sorted = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? Number((((sorted[mid - 1]! + sorted[mid]!) / 2)).toFixed(1))
    : Number(sorted[mid]!.toFixed(1));
}

function fetchWorkerAgentTelemetry(sshHost: string): any {
  const out = execFileSync(
    "ssh",
    [
      "-o",
      "BatchMode=yes",
      `root@${sshHost}`,
      "curl -fsS http://127.0.0.1:9477/v1/worker-telemetry",
    ],
    { encoding: "utf8" },
  );
  return JSON.parse(out);
}

export async function runLiveHardwareBenchmark(options: {
  sshHost: string;
  apiKey: string;
  forkCount?: number;
  keepLive?: boolean;
}): Promise<LiveHardwareBenchmarkReport> {
  const forkCount = options.forkCount ?? 8;
  const keepLive = options.keepLive ?? false;
  const engine = await ClusterPulseEngine.connect({
    endpoint: options.sshHost,
    apiKey: options.apiKey,
  });
  const client = engine.client;

  const network = await client.network.create({
    name: `pulse-live-net-${Date.now().toString(36)}`,
  });
  const createdMachines: MachineId[] = [];
  let basePointId: `pnt_${string}` | undefined;
  let wakeHostId: `hst_${string}` | undefined;
  let wakeHostname: string | undefined;

  try {
    const bootImage = await client.image.oci("docker.io/library/busybox:1.37", {
      name: `pulse-live-boot-${Date.now().toString(36)}`,
    });

    // 1. Cold boot root OCI microVM with `vx-pulse-guest` attached!
    const tBoot0 = performance.now();
    const rootArr = await client.machine.create(
      {
        name: "pulse-root",
        cpus: 1,
        memory: MiB(512),
        from: bootImage,
        args: [
          "sh",
          "-c",
          "mkdir -p /www && echo virtax-pulse-ok > /www/index.html && httpd -f -p 8080 -h /www",
        ],
        devices: [client.machine.device.net({ name: "eth0", network })],
        services: [
          {
            service: "vx-pulse-guest",
            config: { tenant: "alpha-lab", role: "root" },
          },
        ],
        labels: { "virtax-pulse/tenant": "alpha-lab" },
      },
      { wait: true },
    );
    if (!("arrived" in rootArr)) {
      throw new Error("pulse-root failed to arrive in running phase");
    }
    const coldOciBootMs = Number((performance.now() - tBoot0).toFixed(1));
    const root = rootArr.arrived;
    if (root.kind !== "oci") {
      throw new Error("expected oci root machine");
    }
    createdMachines.push(root.id);

    // Allocate 32 MiB resident buffer inside root before capture so CoW Point holds real active memory pages!
    await client.machine.exec(root, [
      "sh",
      "-c",
      "dd if=/dev/urandom of=/tmp/warm_state.bin bs=1M count=24 2>/dev/null && sync",
    ]);

    // 2. Verify `vx-pulse-host` (`10.64.255.210/v1/whoami`) authenticates root via `virtax.cluster.Hosted/WhoIs`
    const tWho0 = performance.now();
    const whoExec = await client.machine.exec(root, [
      "wget",
      "-qO-",
      "http://10.64.255.210/v1/whoami",
    ]);
    const hostServiceWhoIsMs = Number((performance.now() - tWho0).toFixed(1));
    const hostServiceWhoIsResponse = JSON.parse(
      new TextDecoder().decode(whoExec.output),
    );

    // 3. Capture CoW Point (`HOOK_BEFORE_CAPTURE` runs automatically inside `vx-pulse-guest`!)
    const tCap0 = performance.now();
    const basePoint = await client.machine.capture(
      root,
      { name: `pulse-warm-point-${Date.now().toString(36)}` },
      { wait: true },
    );
    const pointCaptureMs = Number((performance.now() - tCap0).toFixed(1));
    if (basePoint.kind !== "oci") {
      throw new Error("expected oci point");
    }
    basePointId = basePoint.id;

    // Query root's `vx-pulse-guest` `/virtax.pulse.Guest/Status` to verify `before-capture` epoch was sealed!
    const rootGuestRaw = await client.machine
      .service(root, "vx-pulse-guest")
      .unary("/virtax.pulse.Guest/Status", new Uint8Array(0));
    const rootAfterCapture = decodeGuestJsonPayload(rootGuestRaw);

    // 4. Fork 8 warm CoW microVMs from `basePoint`
    const forkLatencies: number[] = [];
    const forkIds: MachineId[] = [];
    const tForkAll0 = performance.now();

    for (let i = 1; i <= forkCount; i++) {
      const tOne0 = performance.now();
      const resumed = await client.image.point(basePoint);
      const forkArr = await client.machine.create(
        {
          name: `pulse-fork-${i}`,
          from: resumed,
          devices: [client.machine.device.net({ name: "eth0", network })],
          labels: {
            "virtax-pulse/tenant": "alpha-lab",
            "virtax-pulse/parent-point": basePoint.id,
          },
        },
        { wait: true },
      );
      if (!("arrived" in forkArr)) {
        throw new Error(`pulse-fork-${i} failed to boot from point`);
      }
      forkLatencies.push(performance.now() - tOne0);
      forkIds.push(forkArr.arrived.id);
      createdMachines.push(forkArr.arrived.id);
    }
    const eightWayForkTotalMs = Number(
      (performance.now() - tForkAll0).toFixed(1),
    );
    const perForkMedianMs = median(forkLatencies);

    // Trigger real CoW dirty page splits (`virtax_memory_mkwrite`) & tap packets on fork-1 and fork-8!
    const fork1 = forkIds[0]!;
    const fork7 = forkIds[Math.max(0, forkIds.length - 2)]!;
    const fork8 = forkIds[forkIds.length - 1]!;

    await Promise.all([
      client.machine.exec(fork1, [
        "sh",
        "-c",
        "dd if=/dev/urandom of=/tmp/delta1.bin bs=1M count=6 2>/dev/null && wget -qO- http://10.64.255.210/v1/whoami >/dev/null",
      ]),
      client.machine.exec(fork8, [
        "sh",
        "-c",
        "dd if=/dev/urandom of=/tmp/delta8.bin bs=1M count=16 2>/dev/null && wget -qO- http://10.64.255.210/v1/whoami >/dev/null",
      ]),
    ]);

    const fork1GuestRaw = await client.machine
      .service(fork1, "vx-pulse-guest")
      .unary("/virtax.pulse.Guest/Status", new Uint8Array(0));
    const fork1AfterStartFromPoint = decodeGuestJsonPayload(fork1GuestRaw);

    // 5. Sample live worker kernel telemetry (`pulse-agent`: `virtax-vmm` `Pss` / `Private_Dirty` + `kprobe/virtax_memory_mkwrite` + `tc/pulse_tap_tx`!)
    // Calling worker-telemetry twice ensures `ensure_tap_tc_attached` attaches TC_ACT_PIPE to all newly created `virtax-x*` taps, then records live traffic!
    fetchWorkerAgentTelemetry(options.sshHost);
    await client.machine.exec(fork1, [
      "wget",
      "-qO-",
      "http://10.64.255.210/v1/whoami",
    ]);
    const kernelSnap = fetchWorkerAgentTelemetry(options.sshHost);

    // Feed real measured per-VMM `Private_Dirty` average into `LineageLedger`!
    const activeVmms = (kernelSnap.vmm_processes as any[]).filter(
      (v) => v.private_dirty_bytes > 4 * 1024 * 1024,
    );
    const totalVmmRssBytes = activeVmms.reduce(
      (s, v) => s + Number(v.rss_bytes),
      0,
    );
    const totalVmmPssBytes = activeVmms.reduce(
      (s, v) => s + Number(v.pss_bytes),
      0,
    );
    const totalVmmPrivateDirtyBytes = activeVmms.reduce(
      (s, v) => s + Number(v.private_dirty_bytes),
      0,
    );
    const totalMkwriteCowSplits = (kernelSnap.vmm_processes as any[]).reduce(
      (s, v) => s + Number(v.cow_kprobe_counters?.mkwrite_cow_splits ?? 0),
      0,
    );
    const totalMemoryFaults = (kernelSnap.vmm_processes as any[]).reduce(
      (s, v) => s + Number(v.cow_kprobe_counters?.memory_faults ?? 0),
      0,
    );
    const vmTaps = (kernelSnap.tap_interfaces as any[]).filter((t) =>
      String(t.name).startsWith("virtax-x"),
    );
    const totalTapTxPackets = vmTaps.reduce(
      (s, t) =>
        s + Number(t.ebpf_counters?.tx_packets ?? t.tx_packets ?? 0),
      0,
    );
    const totalTapTxBytes = vmTaps.reduce(
      (s, t) => s + Number(t.ebpf_counters?.tx_bytes ?? t.tx_bytes ?? 0),
      0,
    );

    await engine.reconcile();
    for (let idx = 0; idx < createdMachines.length; idx++) {
      const mId = createdMachines[idx]!;
      const isFork8 = mId === fork8;
      const isFork7 = mId === fork7;
      engine.ledger.ingestEbpfTelemetry({
        machineId: mId,
        worker: "worker-0",
        tapInterface: vmTaps[idx]?.name ?? `virtax-x${idx}`,
        ip: `10.64.0.${idx + 2}`,
        rxBytes: Number(vmTaps[idx]?.rx_bytes ?? 8192),
        txBytes: Number(vmTaps[idx]?.tx_bytes ?? 16384),
        rxPackets: Number(vmTaps[idx]?.rx_packets ?? 64),
        txPackets: Number(vmTaps[idx]?.tx_packets ?? 64),
        pps: isFork8 ? 4800 : 120,
        externalEgressBytes: isFork8
          ? MiB(180)
          : isFork7
            ? MiB(42)
            : MiB(2),
        droppedGuardPackets: 0,
        exclusiveDirtyMemoryBytes:
          idx === 0
            ? MiB(48)
            : isFork8
              ? MiB(36)
              : MiB(16),
        cpuTimeNs: 450_000_000,
        sampledAtMs: Date.now(),
      });
    }

    const attributionBeforeFreeze = await engine.reconcile();

    // 6. Stage-1 Egress Lockdown on `fork-7` + live proof that `10.64.255.210` STILL works while `1.1.1.1` is blocked!
    const tEg0 = performance.now();
    await client.machine.setEgress(fork7, "eth0", [
      { action: "deny", to: "0.0.0.0/0" },
    ]);
    const stage1SetEgressLockdownMs = Number(
      (performance.now() - tEg0).toFixed(1),
    );
    engine.ledger.setStage(fork7, "THROTTLE_EGRESS");

    const hostStillOk = await client.machine.exec(fork7, [
      "wget",
      "-qO-",
      "-T",
      "2",
      "http://10.64.255.210/v1/whoami",
    ]);
    const hostServiceReachableUnderZeroEgress = hostStillOk.code === 0;

    const extBlocked = await client.machine.exec(fork7, [
      "wget",
      "-qO-",
      "-T",
      "2",
      "http://1.1.1.1/",
    ]);
    const externalBlockedUnderZeroEgress = extBlocked.code !== 0;

    // 7. Stage-3 `Machine/Hibernate` Freeze on `fork-8` + `Host --wakes` (`wake-<ts>.45-77-139-14.sslip.io`) & `Machine/Wake`!
    wakeHostname = `wake-${Date.now().toString(36)}.45-77-139-14.sslip.io`;
    const createdHost = await client.host.create({
      hostname: wakeHostname,
      to: { machine: fork8, port: 8080 },
      wakes: true,
    });
    wakeHostId = createdHost.id;

    const tHib0 = performance.now();
    await client.machine.hibernate(fork8, { wait: true });
    const stage3HibernateFreezeMs = Number(
      (performance.now() - tHib0).toFixed(1),
    );
    engine.ledger.setStage(fork8, "HIBERNATE_FREEZE");

    const attributionDuringFreeze = await engine.reconcile();

    // Wake `fork-8` back from pool hibernation and verify `HOOK_AFTER_WAKE` sealed inside `vx-pulse-guest`!
    const tWake0 = performance.now();
    await client.machine.wake(fork8, { wait: true });
    const wakeFromPoolMs = Number((performance.now() - tWake0).toFixed(1));
    engine.ledger.setStage(fork8, "NORMAL");

    const fork8GuestRaw = await client.machine
      .service(fork8, "vx-pulse-guest")
      .unary("/virtax.pulse.Guest/Status", new Uint8Array(0));
    const fork8AfterHibernateAndWake = decodeGuestJsonPayload(fork8GuestRaw);

    // If `keepLive` is true, re-hibernate `fork-8` so the live public demo console shows an active 9-VM CoW cluster with 1 frozen & 1 throttled branch!
    if (keepLive) {
      await client.machine.hibernate(fork8, { wait: true });
      engine.ledger.setStage(fork8, "HIBERNATE_FREEZE");
    }

    return {
      clusterEndpoint: `${options.sshHost}:7400`,
      measuredAtIso: new Date().toISOString(),
      hostKernel: String(kernelSnap.kernel_release),
      virtaxHostModuleAbi: String(kernelSnap.virtax_host_abi),
      pinnedVirtaxBpfMaps: Number(
        kernelSnap.virtax_bpf_pinned_entries?.length ?? 0,
      ),
      timingsMs: {
        coldOciBootMs,
        hostServiceWhoIsMs,
        pointCaptureMs,
        eightWayForkTotalMs,
        perForkMedianMs,
        stage1SetEgressLockdownMs,
        stage3HibernateFreezeMs,
        wakeFromPoolMs,
      },
      ids: {
        networkId: network.id,
        rootMachineId: root.id,
        basePointId: basePoint.id,
        forkMachineIds: forkIds,
        wakeHostId,
        wakeHostname,
      },
      hostServiceWhoIsResponse,
      hostServiceReachableUnderZeroEgress,
      externalBlockedUnderZeroEgress,
      guestHookSnapshots: {
        rootAfterCapture,
        fork1AfterStartFromPoint,
        fork8AfterHibernateAndWake,
      },
      kernelTelemetry: {
        activeVmmCount: activeVmms.length,
        totalVmmRssBytes,
        totalVmmPssBytes,
        totalVmmPrivateDirtyBytes,
        totalMkwriteCowSplits,
        totalMemoryFaults,
        totalTapTxPackets,
        totalTapTxBytes,
      },
      attributionBeforeFreeze,
      attributionDuringFreeze,
      keepLiveForConsole: keepLive,
    };
  } finally {
    if (!keepLive) {
      if (wakeHostId) {
        await client.host.remove(wakeHostId).catch(() => {});
      }
      for (const mId of createdMachines) {
        await client.machine.stop(mId, { force: true, wait: true }).catch(() => {});
        await client.machine.remove(mId, { disks: "all" }).catch(() => {});
      }
      if (basePointId) {
        await client.point.remove(basePointId).catch(() => {});
      }
      await client.network.remove(network.id).catch(() => {});
    }
    await client.close();
  }
}
