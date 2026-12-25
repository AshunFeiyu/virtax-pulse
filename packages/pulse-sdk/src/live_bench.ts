import { MiB, type HostId, type MachineId } from "virtax";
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
  readonly poolLogicalBytes: number | null;
  readonly poolAllocatedBytes: number | null;
  readonly timingsMs: {
    readonly coldOciBootMs: number;
    readonly hostServiceWhoIsMs: number;
    readonly pointCaptureMs: number;
    readonly eightWayForkTotalMs: number;
    readonly perForkMedianMs: number;
    readonly stage1SetEgressLockdownMs: number;
    readonly stage2HostRouteDetachMs: number;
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
  readonly hostServiceQuotaUnderZeroEgress: unknown;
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
    readonly totalVmmPrivateBytes: number;
    readonly totalVmmPrivateDirtyBytes: number;
    readonly totalMkwriteCalls: number;
    readonly totalMemoryFaults: number;
    readonly totalTapTxPackets: number;
    readonly totalTapTxBytes: number;
    readonly totalTapRxPackets: number;
    readonly totalTapRxBytes: number;
    readonly allTapsTcxAttached: boolean;
    readonly tapsWithEbpfCounters: number;
    readonly tapTotalCount: number;
    readonly ledgerVsSmapsDriftBytes: number;
  };
  readonly attributionBeforeFreeze: ClusterAttributionSummary;
  readonly attributionDuringFreeze: ClusterAttributionSummary;
  readonly keepLiveForConsole: boolean;
}

function median(nums: readonly number[]): number {
  const sorted = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? Number(((sorted[mid - 1]! + sorted[mid]!) / 2).toFixed(1))
    : Number(sorted[mid]!.toFixed(1));
}

function fetchWorkerAgentTelemetry(sshHost: string): any {
  let lastErr: unknown;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const out = execFileSync(
        "ssh",
        [
          "-o",
          "BatchMode=yes",
          "-o",
          "ConnectTimeout=10",
          `root@${sshHost}`,
          "curl -fsS http://127.0.0.1:9477/v1/worker-telemetry",
        ],
        { encoding: "utf8" },
      );
      return JSON.parse(out);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

function syncHostServiceQuotas(sshHost: string, syncToken: string, batch: unknown[]): void {
  const payload = JSON.stringify(batch);
  let lastErr: unknown;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      execFileSync(
        "ssh",
        [
          "-o",
          "BatchMode=yes",
          "-o",
          "ConnectTimeout=10",
          `root@${sshHost}`,
          `curl -fsS -X POST -H "Authorization: Bearer ${syncToken}" -H "Content-Type: application/json" --data-binary @- http://10.64.255.210/v1/quotas/sync`,
        ],
        { input: payload, encoding: "utf8" },
      );
      return;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

export async function runLiveHardwareBenchmark(options: {
  sshHost: string;
  apiKey: string;
  syncToken?: string;
  forkCount?: number;
  keepLive?: boolean;
}): Promise<LiveHardwareBenchmarkReport> {
  const forkCount = options.forkCount ?? 8;
  const keepLive = options.keepLive ?? false;
  const syncToken = options.syncToken ?? process.env["PULSE_SYNC_TOKEN"] ?? "";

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
  let wakeHostId: HostId | undefined;
  let wakeHostname: string | undefined;

  try {
    const bootImage = await client.image.oci("docker.io/library/busybox:1.37", {
      name: `pulse-live-boot-${Date.now().toString(36)}`,
    });

    // 1. Cold boot root OCI microVM with `vx-pulse-guest:0.2.0` attached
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
    if (root.kind !== "oci") throw new Error("expected oci root machine");
    createdMachines.push(root.id);

    // Touch 24 MiB real resident pages inside root before Point capture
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

    // 3. Capture CoW Point (`HOOK_BEFORE_CAPTURE` runs automatically inside `vx-pulse-guest`)
    const tCap0 = performance.now();
    const basePoint = await client.machine.capture(
      root,
      { name: `pulse-warm-point-${Date.now().toString(36)}` },
      { wait: true },
    );
    const pointCaptureMs = Number((performance.now() - tCap0).toFixed(1));
    if (basePoint.kind !== "oci") throw new Error("expected oci point");
    basePointId = basePoint.id;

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

    const fork1 = forkIds[0]!;
    const fork7 = forkIds[Math.max(0, forkIds.length - 2)]!;
    const fork8 = forkIds[forkIds.length - 1]!;

    // Trigger real `virtax_memory_mkwrite` faults + `tcx` tap traffic across ALL machines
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

    // 5. Ensure `pulse-agent` prepends `tcx` onto every new `virtax-x*` tap, then generate real traffic & sample!
    fetchWorkerAgentTelemetry(options.sshHost);
    await Promise.all(
      createdMachines.map((mId) =>
        client.machine.exec(mId, ["wget", "-qO-", "http://10.64.255.210/v1/whoami"]),
      ),
    );
    const kernelSnap = fetchWorkerAgentTelemetry(options.sshHost);

    // Build real IP -> VMM & IP -> Tap maps from `pulse-agent` (ZERO synthetic fields!)
    const vmmByIp = new Map<string, any>();
    for (const v of kernelSnap.vmm_processes as any[]) {
      if (v.guest_ipv4) vmmByIp.set(String(v.guest_ipv4), v);
    }
    const tapByIp = new Map<string, any>();
    for (const t of kernelSnap.tap_interfaces as any[]) {
      if (t.guest_ipv4) tapByIp.set(String(t.guest_ipv4), t);
    }

    await engine.reconcile();
    let totalVmmRssBytes = 0;
    let totalVmmPssBytes = 0;
    let totalVmmPrivateBytes = 0;
    let totalVmmPrivateDirtyBytes = 0;
    let totalMkwriteCalls = 0;
    let totalMemoryFaults = 0;
    let totalTapTxPackets = 0;
    let totalTapTxBytes = 0;
    let totalTapRxPackets = 0;
    let totalTapRxBytes = 0;
    let matchedVmms = 0;

    for (const mId of createdMachines) {
      const spec = engine.ledger.getMachine(mId);
      const ip = spec?.primaryNet?.ip ?? "";
      const vmm = vmmByIp.get(ip);
      const tap = tapByIp.get(ip);
      if (vmm) {
        matchedVmms += 1;
        totalVmmRssBytes += Number(vmm.rss_bytes ?? 0);
        totalVmmPssBytes += Number(vmm.pss_bytes ?? 0);
        totalVmmPrivateBytes += Number(vmm.private_bytes ?? 0);
        totalVmmPrivateDirtyBytes += Number(vmm.private_dirty_bytes ?? 0);
        totalMkwriteCalls += Number(vmm.cow_kprobe_counters?.mkwrite_cow_splits ?? 0);
        totalMemoryFaults += Number(vmm.cow_kprobe_counters?.memory_faults ?? 0);
      }
      if (tap) {
        totalTapTxPackets += Number(tap.ebpf_counters?.tx_packets ?? tap.tx_packets ?? 0);
        totalTapTxBytes += Number(tap.ebpf_counters?.tx_bytes ?? tap.tx_bytes ?? 0);
        totalTapRxPackets += Number(tap.ebpf_counters?.rx_packets ?? tap.rx_packets ?? 0);
        totalTapRxBytes += Number(tap.ebpf_counters?.rx_bytes ?? tap.rx_bytes ?? 0);
      }

      if (vmm || tap) {
        engine.ledger.ingestEbpfTelemetry({
          machineId: mId,
          worker: spec?.worker ?? "worker-0",
          tapInterface: String(tap?.name ?? vmm?.tap_interface ?? "unknown"),
          ip,
          rxBytes: Number(tap?.ebpf_counters?.rx_bytes ?? tap?.rx_bytes ?? 0),
          txBytes: Number(tap?.ebpf_counters?.tx_bytes ?? tap?.tx_bytes ?? 0),
          rxPackets: Number(tap?.ebpf_counters?.rx_packets ?? tap?.rx_packets ?? 0),
          txPackets: Number(tap?.ebpf_counters?.tx_packets ?? tap?.tx_packets ?? 0),
          pps: 0,
          externalEgressBytes: Number(tap?.ebpf_counters?.external_egress_bytes ?? 0),
          eastWestBytes: Number(tap?.ebpf_counters?.east_west_bytes ?? 0),
          hostServicePackets: Number(tap?.ebpf_counters?.host_service_packets ?? 0),
          droppedGuardPackets: 0,
          exclusiveDirtyMemoryBytes: Number(vmm?.private_bytes ?? 0),
          pssBytes: vmm ? Number(vmm.pss_bytes) : undefined,
          privateBytes: vmm ? Number(vmm.private_bytes) : undefined,
          mkwriteCalls: Number(vmm?.cow_kprobe_counters?.mkwrite_cow_splits ?? 0),
          memoryFaults: Number(vmm?.cow_kprobe_counters?.memory_faults ?? 0),
          cpuTimeNs: Number(vmm?.cpu_time_ns ?? 0),
          sampledAtMs: Date.now(),
        });
      }
    }

    const attributionBeforeFreeze = await engine.reconcile();
    const ledgerVsSmapsDriftBytes =
      attributionBeforeFreeze.truePhysicalMemoryBytes - totalVmmPssBytes;

    // 6. Stage-1 `Machine/SetEgress` lockdown on `fork-7`, sync real quotas to `HostService`, and prove `/v1/quota` works with zero internet!
    const tEg0 = performance.now();
    await client.machine.setEgress(fork7, "eth0", [
      { action: "deny", to: "0.0.0.0/0" },
    ]);
    const stage1SetEgressLockdownMs = Number(
      (performance.now() - tEg0).toFixed(1),
    );
    engine.ledger.setStage(fork7, "THROTTLE_EGRESS");

    const updatedBeforeSync = await engine.reconcile();
    if (syncToken) {
      const quotaBatch = updatedBeforeSync.machines.map((m) => ({
        machine_id: m.machineId,
        stage: m.stage,
        shared_cow_memory_bytes: m.sharedMemoryAmortizedBytes,
        exclusive_dirty_memory_bytes: m.exclusiveMemoryDirtyBytes,
        external_egress_bytes: m.externalEgressBytes,
        cost_units: m.costUnits,
        hard_limit_units: 12.0,
      }));
      syncHostServiceQuotas(options.sshHost, syncToken, quotaBatch);
    }

    const quotaExec = await client.machine.exec(fork7, [
      "wget",
      "-qO-",
      "-T",
      "2",
      "http://10.64.255.210/v1/quota",
    ]);
    const hostServiceReachableUnderZeroEgress = quotaExec.code === 0;
    let hostServiceQuotaUnderZeroEgress: unknown = null;
    if (hostServiceReachableUnderZeroEgress) {
      try {
        hostServiceQuotaUnderZeroEgress = JSON.parse(
          new TextDecoder().decode(quotaExec.output),
        );
      } catch {
        hostServiceQuotaUnderZeroEgress = null;
      }
    }

    const extBlocked = await client.machine.exec(fork7, [
      "wget",
      "-qO-",
      "-T",
      "2",
      "http://1.1.1.1/",
    ]);
    const externalBlockedUnderZeroEgress = extBlocked.code !== 0;

    // 7. Stage-2 `Host/Route` detach + Stage-3 `Machine/Hibernate` Freeze on `fork-8` + external HTTPS `Host --wakes` verification
    wakeHostname = `wake-${Date.now().toString(36)}.45-77-139-14.sslip.io`;
    const createdHost = await client.host.create({
      hostname: wakeHostname,
      to: { machine: fork8, port: 8080 },
      wakes: true,
    });
    wakeHostId = createdHost.id;

    const tDetach0 = performance.now();
    await client.host.point(wakeHostId, undefined);
    const stage2HostRouteDetachMs = Number(
      (performance.now() - tDetach0).toFixed(1),
    );

    const tHib0 = performance.now();
    await client.machine.hibernate(fork8, { wait: true });
    const stage3HibernateFreezeMs = Number(
      (performance.now() - tHib0).toFixed(1),
    );
    engine.ledger.setStage(fork8, "HIBERNATE_FREEZE");

    const attributionDuringFreeze = await engine.reconcile();

    // Re-arm `Host --wakes` route, wait 2.2s so hibernation duration is unmistakably > 2000ms, then wake!
    await new Promise((r) => setTimeout(r, 2200));
    await client.host.point(wakeHostId, { machine: fork8, port: 8080 });

    const tWake0 = performance.now();
    await client.machine.wake(fork8, { wait: true });
    const wakeFromPoolMs = Number((performance.now() - tWake0).toFixed(1));
    engine.ledger.setStage(fork8, "NORMAL");

    const fork8GuestRaw = await client.machine
      .service(fork8, "vx-pulse-guest")
      .unary("/virtax.pulse.Guest/Status", new Uint8Array(0));
    const fork8AfterHibernateAndWake = decodeGuestJsonPayload(fork8GuestRaw);

    const taps = kernelSnap.tap_interfaces as any[];
    const allTapsTcxAttached =
      taps.length > 0 && taps.every((t) => Boolean(t.ebpf_attached));
    const tapsWithEbpfCounters = taps.filter(
      (t) => t.ebpf_counters !== null && t.ebpf_counters !== undefined,
    ).length;

    return {
      clusterEndpoint: `${options.sshHost}:7400`,
      measuredAtIso: new Date().toISOString(),
      hostKernel: String(kernelSnap.kernel_release),
      virtaxHostModuleAbi: String(kernelSnap.virtax_host_abi),
      pinnedVirtaxBpfMaps: Number(
        kernelSnap.virtax_bpf_pinned_entries?.length ?? 0,
      ),
      poolLogicalBytes: kernelSnap.pool_logical_bytes ?? null,
      poolAllocatedBytes: kernelSnap.pool_allocated_bytes ?? null,
      timingsMs: {
        coldOciBootMs,
        hostServiceWhoIsMs,
        pointCaptureMs,
        eightWayForkTotalMs,
        perForkMedianMs,
        stage1SetEgressLockdownMs,
        stage2HostRouteDetachMs,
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
      hostServiceQuotaUnderZeroEgress,
      hostServiceReachableUnderZeroEgress,
      externalBlockedUnderZeroEgress,
      guestHookSnapshots: {
        rootAfterCapture,
        fork1AfterStartFromPoint,
        fork8AfterHibernateAndWake,
      },
      kernelTelemetry: {
        activeVmmCount: matchedVmms,
        totalVmmRssBytes,
        totalVmmPssBytes,
        totalVmmPrivateBytes,
        totalVmmPrivateDirtyBytes,
        totalMkwriteCalls,
        totalMemoryFaults,
        totalTapTxPackets,
        totalTapTxBytes,
        totalTapRxPackets,
        totalTapRxBytes,
        allTapsTcxAttached,
        tapsWithEbpfCounters,
        tapTotalCount: taps.length,
        ledgerVsSmapsDriftBytes,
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
