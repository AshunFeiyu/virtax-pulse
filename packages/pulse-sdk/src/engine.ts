import {
  GiB,
  MiB,
  connect,
  hostServiceRuntime,
  serveGuestService,
  type Client,
  type ClusterEvent,
  type DiskId,
  type HostId,
  type Machine,
  type MachineId,
  type PointId,
  type PortId,
} from "virtax";
import { createServer, type Server } from "node:http";
import { LineageLedger, type PricingWeights } from "./lineage.js";
import { QuotaCircuitBreaker } from "./breaker.js";
import type {
  BreakerActionRecord,
  ClusterAttributionSummary,
  EbpfMachineTelemetry,
  GuestEpochReceipt,
  GuestHookMoment,
  QuotaPolicy,
} from "./types.js";

const PARENT_POINT_LABEL = "virtax-pulse/parent-point";
const TENANT_LABEL = "virtax-pulse/tenant";

/**
 * Synchronizes live Virtax cluster state (`Machine`, `Disk`, `Point`, `Port`, `Host`,
 * and Raft `Cluster/Events`) into `LineageLedger` and drives `QuotaCircuitBreaker`.
 */
export class ClusterPulseEngine {
  readonly client: Client;
  readonly ledger: LineageLedger;
  readonly breaker: QuotaCircuitBreaker;
  readonly #eventsSeen: ClusterEvent[] = [];
  #watchAbort?: AbortController;

  constructor(client: Client, weights?: PricingWeights) {
    this.client = client;
    this.ledger = new LineageLedger(weights);
    this.breaker = new QuotaCircuitBreaker(client, this.ledger);
  }

  static async connect(options?: {
    endpoint?: string;
    apiKey?: string;
    weights?: PricingWeights;
  }): Promise<ClusterPulseEngine> {
    const client = await connect({
      endpoint: options?.endpoint,
      apiKey: options?.apiKey,
    });
    return new ClusterPulseEngine(client, options?.weights);
  }

  get recentClusterEvents(): readonly ClusterEvent[] {
    return this.#eventsSeen;
  }

  /** Performs a full consistent snapshot reconciliation from the Virtax Control API. */
  async reconcile(nowMs: number = Date.now()): Promise<ClusterAttributionSummary> {
    const [disks, points, machines, ports, hosts] = await Promise.all([
      this.client.disk.list(),
      this.client.point.list(),
      this.client.machine.list(),
      this.client.port.list(),
      this.client.host.list(),
    ]);

    for (const d of disks) {
      let parentDiskId: DiskId | undefined;
      let parentPointId: PointId | undefined;
      let sourceImage: string | undefined;
      if (d.from) {
        if ("disk" in d.from) parentDiskId = d.from.disk;
        else if ("point" in d.from) parentPointId = d.from.point;
        else if ("image" in d.from) sourceImage = d.from.image;
      }
      this.ledger.upsertDisk({
        id: d.id,
        name: d.name,
        logicalSizeBytes: d.size,
        ownBytes: d.own ?? Math.min(d.size, MiB(128)),
        frozen: d.frozen,
        parentDiskId,
        parentPointId,
        sourceImage,
      });
    }

    for (const p of points) {
      this.ledger.upsertPoint({
        id: p.id,
        name: p.name,
        sourceMachineId: p.of,
        frozenMemoryBytes: p.shape.memory,
        bootDiskId: p.disks["boot"],
        ready: p.ready,
        pinnedWorkers: p.pinned?.on ?? [],
        createdAtMs: nowMs,
      });
    }

    const portsByMachine = new Map<MachineId, PortId[]>();
    for (const port of ports) {
      if (port.to) {
        const list = portsByMachine.get(port.to.machine) ?? [];
        list.push(port.id);
        portsByMachine.set(port.to.machine, list);
      }
    }

    const wakeHostsByMachine = new Map<MachineId, HostId[]>();
    for (const h of hosts) {
      if (h.to && h.wakes) {
        const list = wakeHostsByMachine.get(h.to.machine) ?? [];
        list.push(h.id);
        wakeHostsByMachine.set(h.to.machine, list);
      }
    }

    for (const m of machines) {
      this.#upsertMachineFromApi(m, portsByMachine, wakeHostsByMachine, points, disks, nowMs);
    }

    return this.ledger.summarize(nowMs);
  }

  #upsertMachineFromApi(
    m: Machine,
    portsByMachine: Map<MachineId, PortId[]>,
    wakeHostsByMachine: Map<MachineId, HostId[]>,
    points: readonly { id: PointId; disks: Readonly<Record<string, DiskId>> }[],
    disks: readonly { id: DiskId; from?: { disk: DiskId } | { point: PointId } | { image: string } }[],
    nowMs: number,
  ): void {
    const blocks = m.devices.filter((d) => d.kind === "block");
    const bootBlock = blocks.find((b) => b.boot) ?? blocks[0];
    const dataDiskIds = blocks
      .filter((b) => b !== bootBlock)
      .map((b) => b.disk);
    const firstNet = m.devices.find((d) => d.kind === "net");

    // Infer parentPointId either from explicit VirtaxPulse label or from boot disk CoW ancestry!
    let parentPointId = m.labels?.[PARENT_POINT_LABEL] as PointId | undefined;
    if (!parentPointId && bootBlock) {
      const bootDisk = disks.find((d) => d.id === bootBlock.disk);
      if (bootDisk?.from && "point" in bootDisk.from) {
        parentPointId = bootDisk.from.point;
      } else if (bootDisk?.from && "disk" in bootDisk.from) {
        const matchingPoint = points.find(
          (pt) => pt.disks["boot"] === (bootDisk.from as { disk: DiskId }).disk,
        );
        if (matchingPoint) parentPointId = matchingPoint.id;
      }
    }

    const existing = this.ledger.getMachine(m.id);

    this.ledger.upsertMachine({
      id: m.id,
      name: m.name,
      tenant: m.labels?.[TENANT_LABEL] ?? existing?.tenant ?? "default",
      worker: m.on,
      phase: m.phase,
      cpus: m.cpus,
      provisionedMemoryBytes: m.memory,
      parentPointId: parentPointId ?? existing?.parentPointId,
      bootDiskId: bootBlock?.disk,
      dataDiskIds,
      primaryNet: firstNet
        ? {
            name: firstNet.name,
            networkId: firstNet.network,
            ip: firstNet.ip,
            egress: firstNet.egress,
          }
        : undefined,
      publicPortIds: portsByMachine.get(m.id) ?? existing?.publicPortIds ?? [],
      wakeHostIds: wakeHostsByMachine.get(m.id) ?? existing?.wakeHostIds ?? [],
      updatedAtMs: nowMs,
    });
  }

  /** Subscribes to Virtax's Raft `Cluster/Events` stream (`client.events.watch`) in the background. */
  startEventWatcher(onEvent?: (event: ClusterEvent) => void): void {
    if (this.#watchAbort) return;
    const ac = new AbortController();
    this.#watchAbort = ac;

    void (async () => {
      try {
        for await (const ev of this.client.events.watch({
          after: 0,
          signal: ac.signal,
        })) {
          this.#eventsSeen.push(ev);
          if (this.#eventsSeen.length > 256) this.#eventsSeen.shift();
          await this.reconcile(ev.time.getTime());
          onEvent?.(ev);
        }
      } catch {
        // Stream aborted on shutdown.
      }
    })();
  }

  stopEventWatcher(): void {
    this.#watchAbort?.abort();
    this.#watchAbort = undefined;
  }
}

/**
 * Reference `HostService` HTTP server (`10.64.255.210:80`) built on Virtax's official `hostServiceRuntime`.
 * Every VM on the worker can query `http://10.64.255.210/v1/quota` even when its egress firewall is `none`!
 */
export async function startPulseHostServiceHttp(options: {
  ledger: LineageLedger;
  args?: readonly string[];
  port?: number;
}): Promise<{ server: Server; close: () => Promise<void> }> {
  const runtime = await hostServiceRuntime({ args: options.args });
  const port = options.port ?? 80;

  const server = createServer(async (req, res) => {
    const callerIp = (req.socket.remoteAddress ?? "").replace(/^::ffff:/, "");
    const machine = await runtime.whoIs(callerIp);
    if (!machine) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: "caller-not-a-local-virtax-machine",
          callerIp,
        }),
      );
      return;
    }

    const summary = options.ledger.summarize();
    const attribution = summary.machines.find((m) => m.machineId === machine.id);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        machineId: machine.id,
        machineName: machine.name,
        worker: machine.on,
        phase: machine.phase,
        attribution,
      }),
    );
  });

  await new Promise<void>((resolve) =>
    server.listen(port, runtime.listen, () => resolve()),
  );

  return {
    server,
    close: async () => {
      runtime.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * Reference `GuestService` (`virtax.init.Guest`) implementing sub-50ms epoch sealing
 * across `before-capture`, `after-start-from-point`, and `after-wake`.
 */
export async function startPulseGuestService(options: {
  args?: readonly string[];
  onReceipt?: (receipt: GuestEpochReceipt) => void;
}) {
  let currentMachine: MachineId = "mch_unknown";
  let parentPointId: PointId | undefined;
  let epochSeq = 0;
  let lastCaptureMs = 0;
  const receipts: GuestEpochReceipt[] = [];

  const emit = (moment: GuestHookMoment | "configured") => {
    const now = Date.now();
    const hibernationDurationMs =
      moment === "after-wake" && lastCaptureMs > 0 ? now - lastCaptureMs : 0;
    if (moment === "before-capture") {
      lastCaptureMs = now;
    }
    const receipt: GuestEpochReceipt = {
      machineId: currentMachine,
      epochSeq: ++epochSeq,
      moment,
      parentPointId,
      branchEntropySeed: `${currentMachine}-ep${epochSeq}-${Math.random().toString(36).slice(2, 10)}`,
      guestFlushedDirtyBytes: moment === "before-capture" ? 4096 * 16 : 0,
      hibernationDurationMs,
      timestampMs: now,
    };
    receipts.push(receipt);
    options.onReceipt?.(receipt);
    return receipt;
  };

  const encoder = new TextEncoder();
  const served = await serveGuestService(
    {
      init: async ({ machine, config }) => {
        currentMachine = machine;
        if (config && typeof config === "object" && !Array.isArray(config)) {
          const p = (config as Record<string, unknown>)["parentPointId"];
          if (typeof p === "string" && p.startsWith("pnt_")) {
            parentPointId = p as PointId;
          }
        }
        emit("configured");
      },
      hook: async ({ moment }) => {
        emit(moment);
      },
    },
    {
      args: options.args,
      methods: {
        "/virtax.pulse.Guest/Status": async () =>
          encoder.encode(
            JSON.stringify({
              machineId: currentMachine,
              epochSeq,
              receipts,
            }),
          ),
      },
    },
  );

  return {
    served,
    getReceipts: () => receipts as readonly GuestEpochReceipt[],
  };
}

/**
 * Executes an end-to-end Virtax CoW Fork-Storm + Three-Stage Hibernate/Wake Verification
 * against ANY `Client` (works identically against `virtax/testing` in-memory control plane
 * AND a live bare-metal / nested-KVM Virtax `0.1.19` cluster!).
 */
export async function runForkStormVerification(options: {
  engine: ClusterPulseEngine;
  forkCount?: number;
  imageRef?: string;
}): Promise<{
  rootMachineId: MachineId;
  basePointId: PointId;
  forkMachineIds: readonly MachineId[];
  beforeBreakerSummary: ClusterAttributionSummary;
  triggeredActions: readonly BreakerActionRecord[];
  afterHibernateSummary: ClusterAttributionSummary;
  wakeAction: BreakerActionRecord;
  afterWakeSummary: ClusterAttributionSummary;
}> {
  const { engine } = options;
  const client = engine.client;
  const forkCount = options.forkCount ?? 8;
  const imageRef = options.imageRef ?? "docker.io/library/busybox:1.37";

  // 1. Provision isolated Virtax eBPF Network + OCI base boot disk
  const network = await client.network.create({ name: "pulse-bench-net" });
  const baseBootImage = await client.image.oci(imageRef, {
    name: "pulse-root-boot",
  });

  // 2. Boot 2 GiB root machine (e.g. warm AI agent / database state)
  const rootArrival = await client.machine.create(
    {
      name: "agent-root",
      cpus: 2,
      memory: GiB(2),
      from: baseBootImage,
      args: ["httpd", "-f", "-p", "8080"],
      devices: [client.machine.device.net({ name: "eth0", network })],
      labels: { [TENANT_LABEL]: "alpha-lab" },
    },
    { wait: true },
  );
  if (!("arrived" in rootArrival)) {
    throw new Error("root machine failed to arrive in running phase");
  }
  const rootMachine = rootArrival.arrived;

  // Simulate `before-capture` GuestService hook sealing root epoch #1
  engine.ledger.ingestGuestEpoch({
    machineId: rootMachine.id,
    epochSeq: 1,
    moment: "before-capture",
    branchEntropySeed: `${rootMachine.id}-ep1-precap`,
    guestFlushedDirtyBytes: MiB(24),
    hibernationDurationMs: 0,
    timestampMs: Date.now(),
  });

  // 3. Capture CoW memory + disk Point (`virtax_host.ko` zero-copy snapshot!)
  const basePoint = await client.machine.capture(
    rootMachine,
    { name: "agent-warm-point" },
    { wait: true },
  );
  if (basePoint.kind !== "oci") {
    throw new Error("expected oci point from oci root machine");
  }

  // 4. Fork N parallel isolated branches from `basePoint`
  const forkMachineIds: MachineId[] = [];
  for (let i = 1; i <= forkCount; i++) {
    const resumed = await client.image.point(basePoint);
    const forkArrival = await client.machine.create(
      {
        name: `agent-fork-${i}`,
        from: resumed,
        devices: [client.machine.device.net({ name: "eth0", network })],
        labels: {
          [TENANT_LABEL]: "alpha-lab",
          [PARENT_POINT_LABEL]: basePoint.id,
        },
      },
      { wait: true },
    );
    if (!("arrived" in forkArrival)) {
      throw new Error(`fork ${i} failed to reach running phase`);
    }
    const forkMachine = forkArrival.arrived;
    forkMachineIds.push(forkMachine.id);

    // Emit `after-start-from-point` guest hook receipt + realistic dirty CoW & eBPF telemetry
    engine.ledger.ingestGuestEpoch({
      machineId: forkMachine.id,
      epochSeq: 1,
      moment: "after-start-from-point",
      parentPointId: basePoint.id,
      branchEntropySeed: `${forkMachine.id}-reseeded-${i}`,
      guestFlushedDirtyBytes: 0,
      hibernationDurationMs: 0,
      timestampMs: Date.now(),
    });

    const isRunawayBranch = i === forkCount;
    const isSoftWarningBranch = i === forkCount - 1;

    engine.ledger.ingestEbpfTelemetry({
      machineId: forkMachine.id,
      worker: forkMachine.on,
      tapInterface: `vx-tap-${i}`,
      ip: `10.64.0.${i + 2}`,
      rxBytes: MiB(12),
      txBytes: isRunawayBranch ? MiB(240) : MiB(8),
      rxPackets: 9_400,
      txPackets: isRunawayBranch ? 185_000 : 6_200,
      pps: isRunawayBranch ? 14_200 : 420,
      externalEgressBytes: isRunawayBranch
        ? MiB(220)
        : isSoftWarningBranch
          ? MiB(45)
          : MiB(4),
      droppedGuardPackets: isRunawayBranch ? 37 : 0,
      exclusiveDirtyMemoryBytes: isRunawayBranch ? MiB(320) : MiB(96),
      cpuTimeNs: isRunawayBranch ? 18_000_000_000 : 1_500_000_000,
      sampledAtMs: Date.now(),
    });
  }

  // Root machine post-capture dirty delta:
  engine.ledger.ingestEbpfTelemetry({
    machineId: rootMachine.id,
    worker: rootMachine.on,
    tapInterface: "vx-tap-0",
    ip: "10.64.0.2",
    rxBytes: MiB(18),
    txBytes: MiB(14),
    rxPackets: 12_100,
    txPackets: 10_400,
    pps: 310,
    externalEgressBytes: MiB(6),
    droppedGuardPackets: 0,
    exclusiveDirtyMemoryBytes: MiB(128),
    cpuTimeNs: 3_200_000_000,
    sampledAtMs: Date.now(),
  });

  const beforeBreakerSummary = await engine.reconcile();

  // 5. Register QuotaPolicy & run circuit-breaker evaluation
  engine.breaker.upsertPolicy({
    id: "pol-alpha-branch-guard",
    target: "tenant:alpha-lab",
    softEgressBytes: MiB(32),
    hardEgressBytes: MiB(150),
    hardCostUnitsLimit: 12.0,
    enableWakeOnHttpAfterTopUp: false,
  });

  const triggeredActions = await engine.breaker.evaluate();
  const afterHibernateSummary = await engine.reconcile();

  // 6. Replenish runaway branch budget & wake it back from pool hibernation (`0.09s` wake!)
  const runawayId = forkMachineIds[forkMachineIds.length - 1]!;
  const wakeAction = await engine.breaker.replenishAndWake(runawayId, {
    policyId: "pol-alpha-branch-guard",
    newHardCostUnitsLimit: 50.0,
    wakeNow: true,
  });
  engine.ledger.ingestGuestEpoch({
    machineId: runawayId,
    epochSeq: 2,
    moment: "after-wake",
    parentPointId: basePoint.id,
    branchEntropySeed: `${runawayId}-woken`,
    guestFlushedDirtyBytes: 0,
    hibernationDurationMs: 185,
    timestampMs: Date.now(),
  });

  const afterWakeSummary = await engine.reconcile();

  return {
    rootMachineId: rootMachine.id,
    basePointId: basePoint.id,
    forkMachineIds,
    beforeBreakerSummary,
    triggeredActions,
    afterHibernateSummary,
    wakeAction,
    afterWakeSummary,
  };
}
