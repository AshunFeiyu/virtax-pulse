import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http2 from "node:http2";
import net from "node:net";
import { GiB, MiB } from "virtax";
import { control } from "virtax/testing";
import {
  ClusterPulseEngine,
  LineageLedger,
  runForkStormVerification,
  startPulseGuestService,
} from "../src/index.js";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Minimal protobuf varint encoder for raw HTTP/2 gRPC wire calls in tests. */
function encodeVarint(val: number): Buffer {
  const out: number[] = [];
  let v = val >>> 0;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return Buffer.from(out);
}

function encodeStringField(tag: number, str: string): Buffer {
  const bytes = Buffer.from(str, "utf8");
  return Buffer.concat([
    encodeVarint((tag << 3) | 2),
    encodeVarint(bytes.length),
    bytes,
  ]);
}

function grpcFrame(payload: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header[0] = 0; // uncompressed
  header.writeUInt32BE(payload.length, 1);
  return Buffer.concat([header, payload]);
}

async function grpcUnaryUnix(
  socketPath: string,
  path: string,
  payload: Buffer,
): Promise<{ status: string | undefined; data: Buffer }> {
  const client = http2.connect("http://localhost", {
    createConnection: () => net.connect(socketPath),
  });
  try {
    return await new Promise((resolve, reject) => {
      const req = client.request({
        ":method": "POST",
        ":path": path,
        "content-type": "application/grpc",
        te: "trailers",
      });
      const chunks: Buffer[] = [];
      let grpcStatus: string | undefined;
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("trailers", (trailers) => {
        grpcStatus = trailers["grpc-status"] as string | undefined;
      });
      req.on("response", (headers) => {
        if (headers["grpc-status"] !== undefined) {
          grpcStatus = String(headers["grpc-status"]);
        }
      });
      req.on("end", () => {
        const raw = Buffer.concat(chunks);
        const body = raw.length >= 5 ? raw.subarray(5, 5 + raw.readUInt32BE(1)) : Buffer.alloc(0);
        resolve({ status: grpcStatus, data: body });
      });
      req.on("error", reject);
      req.write(grpcFrame(payload));
      req.end();
    });
  } finally {
    client.close();
  }
}

describe("VirtaxPulse CoW Lineage Attribution & Native Hibernate Circuit-Breaker", () => {
  it("enforces exact physical memory & disk conservation across 16-way single-level and depth-2 nested CoW Point trees", () => {
    const ledger = new LineageLedger();

    // Base disk (512 MiB frozen) -> Point pnt_base (2 GiB frozen RAM)
    ledger.upsertDisk({
      id: "dsk_root_frozen",
      logicalSizeBytes: GiB(10),
      ownBytes: MiB(512),
      ownBytesReported: true,
      frozen: true,
    });
    ledger.upsertPoint({
      id: "pnt_base",
      name: "warm-template",
      sourceMachineId: "mch_root",
      frozenMemoryBytes: GiB(2),
      bootDiskId: "dsk_root_frozen",
      ready: true,
      pinnedWorkers: ["worker-0"],
      createdAtMs: 1_000,
    });

    // Root writes 64 MiB own disk delta + 128 MiB dirty RAM
    ledger.upsertDisk({
      id: "dsk_root_live",
      logicalSizeBytes: GiB(10),
      ownBytes: MiB(64),
      ownBytesReported: true,
      frozen: false,
      parentDiskId: "dsk_root_frozen",
    });
    ledger.upsertMachine({
      id: "mch_root",
      name: "root",
      tenant: "quant",
      worker: "worker-0",
      phase: "running",
      cpus: 2,
      provisionedMemoryBytes: GiB(2),
      bootDiskId: "dsk_root_live",
      dataDiskIds: [],
      publicPortIds: [],
      wakeHostIds: [],
      updatedAtMs: 1_000,
    });
    ledger.ingestEbpfTelemetry({
      machineId: "mch_root",
      worker: "worker-0",
      tapInterface: "tap0",
      ip: "10.64.0.2",
      rxBytes: 0,
      txBytes: 0,
      rxPackets: 0,
      txPackets: 0,
      pps: 0,
      externalEgressBytes: 0,
      droppedGuardPackets: 0,
      exclusiveDirtyMemoryBytes: MiB(128),
      cpuTimeNs: 0,
      sampledAtMs: 1_000,
    });

    // 16 forks from pnt_base (each 32 MiB dirty RAM, 16 MiB disk delta)
    for (let i = 1; i <= 16; i++) {
      const dId = `dsk_fork_${i}` as const;
      const mId = `mch_fork_${i}` as const;
      ledger.upsertDisk({
        id: dId,
        logicalSizeBytes: GiB(10),
        ownBytes: MiB(16),
        ownBytesReported: true,
        frozen: false,
        parentDiskId: "dsk_root_frozen",
      });
      ledger.upsertMachine({
        id: mId,
        name: `fork-${i}`,
        tenant: "quant",
        worker: "worker-0",
        phase: "running",
        cpus: 2,
        provisionedMemoryBytes: GiB(2),
        parentPointId: "pnt_base",
        bootDiskId: dId,
        dataDiskIds: [],
        publicPortIds: [],
        wakeHostIds: [],
        updatedAtMs: 1_000,
      });
      ledger.ingestEbpfTelemetry({
        machineId: mId,
        worker: "worker-0",
        tapInterface: `tap${i}`,
        ip: `10.64.0.${i + 2}`,
        rxBytes: 0,
        txBytes: 0,
        rxPackets: 0,
        txPackets: 0,
        pps: 0,
        externalEgressBytes: 0,
        droppedGuardPackets: 0,
        exclusiveDirtyMemoryBytes: MiB(32),
        cpuTimeNs: 0,
        sampledAtMs: 1_000,
      });
    }

    // Add depth-2 nested Point captured from mch_fork_1 (+512 MiB incremental frozen layer) with grandchild mch_grandchild
    ledger.upsertPoint({
      id: "pnt_child",
      name: "fork1-snapshot",
      sourceMachineId: "mch_fork_1",
      frozenMemoryBytes: GiB(2) + MiB(512),
      ready: true,
      pinnedWorkers: ["worker-0"],
      createdAtMs: 1_500,
    });
    ledger.upsertMachine({
      id: "mch_grandchild",
      name: "grandchild-1",
      tenant: "quant",
      worker: "worker-0",
      phase: "running",
      cpus: 2,
      provisionedMemoryBytes: GiB(2) + MiB(512),
      parentPointId: "pnt_child",
      dataDiskIds: [],
      publicPortIds: [],
      wakeHostIds: [],
      updatedAtMs: 1_500,
    });
    ledger.ingestEbpfTelemetry({
      machineId: "mch_grandchild",
      worker: "worker-0",
      tapInterface: "tap17",
      ip: "10.64.0.19",
      rxBytes: 0,
      txBytes: 0,
      rxPackets: 0,
      txPackets: 0,
      pps: 0,
      externalEgressBytes: 0,
      droppedGuardPackets: 0,
      exclusiveDirtyMemoryBytes: MiB(10),
      cpuTimeNs: 0,
      sampledAtMs: 1_500,
    });

    const summary = ledger.summarize(2_000);
    // True physical RAM = 2 GiB base (shared by all 18 active VMs) + 512 MiB nested delta (shared by fork-1 + grandchild-1) + 128 + 16*32 + 10
    const expectedPhysicalRam = GiB(2) + MiB(512) + MiB(128) + 16 * MiB(32) + MiB(10);
    assert.equal(summary.truePhysicalMemoryBytes, expectedPhysicalRam);
    assert.equal(summary.attributionSource, "analytical-cow-dag");
    const sumIndividualMem = summary.machines.reduce(
      (acc, m) => acc + m.effectiveMemoryBytes,
      0,
    );
    assert.ok(
      Math.abs(sumIndividualMem - expectedPhysicalRam) <= 18,
      `sumIndividualMem=${sumIndividualMem} vs expected=${expectedPhysicalRam}`,
    );
    assert.ok(summary.memoryOverbillingFactor > 11.0);
  });

  it("reconciles directly against Linux /proc/<vmm>/smaps_rollup Pss with zero byte drift", () => {
    const ledger = new LineageLedger();
    for (let i = 0; i < 9; i++) {
      const id = `mch_live_${i}` as const;
      ledger.upsertMachine({
        id,
        name: `vm-${i}`,
        tenant: "alpha",
        worker: "worker-0",
        phase: "running",
        cpus: 1,
        provisionedMemoryBytes: MiB(512),
        dataDiskIds: [],
        publicPortIds: [],
        wakeHostIds: [],
        updatedAtMs: 1_000,
      });
      ledger.ingestEbpfTelemetry({
        machineId: id,
        worker: "worker-0",
        tapInterface: `virtax-x${i}`,
        ip: `10.64.0.${11 + i}`,
        rxBytes: 0,
        txBytes: 0,
        rxPackets: 0,
        txPackets: 0,
        pps: 0,
        externalEgressBytes: 0,
        droppedGuardPackets: 0,
        exclusiveDirtyMemoryBytes: MiB(24),
        privateBytes: MiB(24),
        pssBytes: MiB(36),
        cpuTimeNs: 0,
        sampledAtMs: 1_000,
      });
    }
    const summary = ledger.summarize(2_000);
    assert.equal(summary.attributionSource, "kernel-smaps-pss");
    assert.equal(summary.truePhysicalMemoryBytes, 9 * MiB(36));
    assert.equal(summary.machines[0]!.sharedMemoryAmortizedBytes, MiB(12));
    assert.equal(summary.machines[0]!.exclusiveMemoryDirtyBytes, MiB(24));
    assert.equal(
      summary.machines.reduce((s, m) => s + m.effectiveMemoryBytes, 0),
      summary.truePhysicalMemoryBytes,
    );
  });

  it("executes cumulative SetEgress + Host/Route detach on NORMAL -> HIBERNATE_FREEZE and restores after restart", async () => {
    const fake = await control();
    try {
      const engine = await ClusterPulseEngine.connect({
        endpoint: "127.0.0.1",
        apiKey: "test-key",
      });
      const net = await engine.client.network.create({ name: "brk-net" });
      const img = await engine.client.image.oci("docker.io/library/busybox:1.37");
      const arr = await engine.client.machine.create(
        {
          name: "wake-victim",
          cpus: 1,
          memory: MiB(512),
          from: img,
          devices: [engine.client.machine.device.net({ name: "eth0", network: net })],
          labels: { "virtax-pulse/tenant": "beta" },
        },
        { wait: true },
      );
      if (!("arrived" in arr)) throw new Error("machine failed to start");
      const m = arr.arrived;

      const host = await engine.client.host.create({
        hostname: "victim.pulse.test",
        to: { machine: m.id, port: 8080 },
        wakes: true,
      });

      await engine.reconcile();
      engine.ledger.ingestEbpfTelemetry({
        machineId: m.id,
        worker: m.on,
        tapInterface: "virtax-x0",
        ip: "10.64.0.11",
        rxBytes: 0,
        txBytes: 1000,
        rxPackets: 10,
        txPackets: 10,
        pps: 100,
        externalEgressBytes: MiB(500),
        droppedGuardPackets: 0,
        exclusiveDirtyMemoryBytes: MiB(20),
        pssBytes: MiB(32),
        privateBytes: MiB(20),
        cpuTimeNs: 0,
        sampledAtMs: Date.now(),
      });
      engine.breaker.upsertPolicy({
        id: "pol-hard",
        target: "tenant:beta",
        hardCostUnitsLimit: 5,
        hardEgressBytes: MiB(100),
      });

      // Jump directly from NORMAL -> HIBERNATE_FREEZE: MUST detach Host route BEFORE hibernating!
      const actions = await engine.breaker.evaluate();
      assert.equal(actions.length, 1);
      assert.equal(actions[0]!.fromStage, "NORMAL");
      assert.equal(actions[0]!.toStage, "HIBERNATE_FREEZE");
      assert.ok(
        actions[0]!.virtaxApiCalls.some((c) => c.startsWith("Machine/SetEgress")),
      );
      assert.ok(
        actions[0]!.virtaxApiCalls.some((c) => c.startsWith(`Host/Route(${host.id}`)),
      );

      const detachedHost = await engine.client.host.get(host.id);
      assert.equal(detachedHost.to, undefined, "Host --wakes route must be detached while frozen");
      const frozenMachine = await engine.client.machine.get(m.id);
      assert.equal(frozenMachine.phase, "hibernated");

      // Simulate controller restart (wipe volatile in-memory Map) and replenish/wake!
      engine.breaker.clearVolatileState();
      await engine.breaker.replenishAndWake(m.id, {
        policyId: "pol-hard",
        newHardCostUnitsLimit: 100,
        wakeNow: true,
      });

      const restoredHost = await engine.client.host.get(host.id);
      assert.equal(restoredHost.to?.machine, m.id);
      assert.equal(restoredHost.to?.port, 8080);
      const wokenMachine = await engine.client.machine.get(m.id);
      assert.equal(wokenMachine.phase, "running");

      await engine.client.close();
    } finally {
      await fake.close();
    }
  });

  it("triggers standalone Stage-2 ISOLATE_INGRESS on PPS anomaly without hibernating", async () => {
    const fake = await control();
    try {
      const engine = await ClusterPulseEngine.connect({
        endpoint: "127.0.0.1",
        apiKey: "test-key",
      });
      const net = await engine.client.network.create({ name: "pps-net" });
      const img = await engine.client.image.oci("docker.io/library/busybox:1.37");
      const arr = await engine.client.machine.create(
        {
          name: "pps-vm",
          cpus: 1,
          memory: MiB(512),
          from: img,
          devices: [engine.client.machine.device.net({ name: "eth0", network: net })],
        },
        { wait: true },
      );
      if (!("arrived" in arr)) throw new Error("machine failed to start");
      const m = arr.arrived;
      const host = await engine.client.host.create({
        hostname: "pps.pulse.test",
        to: { machine: m.id, port: 8080 },
      });

      await engine.reconcile();
      engine.ledger.ingestEbpfTelemetry({
        machineId: m.id,
        worker: m.on,
        tapInterface: "virtax-x1",
        ip: "10.64.0.12",
        rxBytes: 0,
        txBytes: 1000,
        rxPackets: 0,
        txPackets: 1000,
        pps: 5000,
        externalEgressBytes: MiB(1),
        droppedGuardPackets: 0,
        exclusiveDirtyMemoryBytes: MiB(16),
        pssBytes: MiB(24),
        privateBytes: MiB(16),
        cpuTimeNs: 0,
        sampledAtMs: Date.now(),
      });
      engine.breaker.upsertPolicy({
        id: "pol-pps",
        target: m.id,
        maxPps: 2000,
        hardCostUnitsLimit: 50,
      });

      const actions = await engine.breaker.evaluate();
      assert.equal(actions.length, 1);
      assert.equal(actions[0]!.toStage, "ISOLATE_INGRESS");
      assert.equal((await engine.client.host.get(host.id)).to, undefined);
      assert.equal((await engine.client.machine.get(m.id)).phase, "running");

      await engine.client.close();
    } finally {
      await fake.close();
    }
  });

  it("enforces point:<id> subtree aggregate cost policies across descendants", async () => {
    const fake = await control();
    try {
      const engine = await ClusterPulseEngine.connect({
        endpoint: "127.0.0.1",
        apiKey: "test-key",
      });
      const net = await engine.client.network.create({ name: "sub-net" });
      const img = await engine.client.image.oci("docker.io/library/busybox:1.37");
      const rootArr = await engine.client.machine.create(
        {
          name: "sub-root",
          cpus: 1,
          memory: MiB(512),
          from: img,
          devices: [engine.client.machine.device.net({ name: "eth0", network: net })],
        },
        { wait: true },
      );
      if (!("arrived" in rootArr)) throw new Error("root failed");
      const pt = await engine.client.machine.capture(rootArr.arrived, { name: "sub-pt" }, { wait: true });
      if (pt.kind !== "oci") throw new Error("expected oci point");

      const c1Arr = await engine.client.machine.create(
        {
          name: "child-1",
          from: await engine.client.image.point(pt),
          devices: [engine.client.machine.device.net({ name: "eth0", network: net })],
          labels: { "virtax-pulse/parent-point": pt.id },
        },
        { wait: true },
      );
      const c2Arr = await engine.client.machine.create(
        {
          name: "child-2",
          from: await engine.client.image.point(pt),
          devices: [engine.client.machine.device.net({ name: "eth0", network: net })],
          labels: { "virtax-pulse/parent-point": pt.id },
        },
        { wait: true },
      );
      if (!("arrived" in c1Arr) || !("arrived" in c2Arr)) throw new Error("child failed");

      await engine.reconcile();
      for (const m of [c1Arr.arrived, c2Arr.arrived]) {
        engine.ledger.ingestEbpfTelemetry({
          machineId: m.id,
          worker: m.on,
          tapInterface: "tap",
          ip: "10.64.0.20",
          rxBytes: 0,
          txBytes: 0,
          rxPackets: 0,
          txPackets: 0,
          pps: 10,
          externalEgressBytes: MiB(40), // 40 MiB * 0.08 = 3.2u each -> 6.4u aggregate!
          droppedGuardPackets: 0,
          exclusiveDirtyMemoryBytes: MiB(10),
          pssBytes: MiB(20),
          privateBytes: MiB(10),
          cpuTimeNs: 0,
          sampledAtMs: Date.now(),
        });
      }
      engine.breaker.upsertPolicy({
        id: "pol-subtree",
        target: `point:${pt.id}`,
        hardCostUnitsLimit: 6.0,
      });

      const actions = await engine.breaker.evaluate();
      assert.equal(actions.length, 2);
      assert.ok(actions.every((a) => a.toStage === "HIBERNATE_FREEZE"));
      await engine.client.close();
    } finally {
      await fake.close();
    }
  });

  it("executes full 8-way Point fork storm, Stage-1 Egress Lockdown, Stage-3 Hibernate Freeze, and Wake recovery on virtax/testing", async () => {
    const fake = await control();
    try {
      const engine = await ClusterPulseEngine.connect({
        endpoint: "127.0.0.1",
        apiKey: "test-key",
      });
      const res = await runForkStormVerification({ engine, forkCount: 8 });
      assert.equal(res.forkMachineIds.length, 8);
      assert.equal(res.beforeBreakerSummary.totalMachines, 9);
      assert.equal(res.beforeBreakerSummary.runningMachines, 9);
      assert.ok(res.beforeBreakerSummary.memoryOverbillingFactor > 5.0);

      const freezeAct = res.triggeredActions.find((a) => a.toStage === "HIBERNATE_FREEZE");
      const throttleAct = res.triggeredActions.find((a) => a.toStage === "THROTTLE_EGRESS");
      assert.ok(freezeAct);
      assert.ok(throttleAct);
      assert.equal(res.afterHibernateSummary.hibernatedMachines, 1);

      const wokenOnApi = await engine.client.machine.get(freezeAct.machineId);
      assert.equal(wokenOnApi.phase, "running");
      assert.equal(res.afterWakeSummary.hibernatedMachines, 0);
      await engine.client.close();
    } finally {
      await fake.close();
    }
  });

  it("serves real HTTP/2 gRPC Configure, Hook, and Status RPCs over Unix socket via startPulseGuestService", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vx-pulse-guest-"));
    const sock = join(dir, "vx-pulse-guest.sock");
    const guest = await startPulseGuestService({
      args: ["vx-pulse-guest", sock],
    });
    try {
      const cfgMsg = Buffer.concat([
        encodeStringField(1, JSON.stringify({ parentPointId: "pnt_test_01" })),
        encodeStringField(2, "mch_grpc_01"),
      ]);
      const cfgRes = await grpcUnaryUnix(sock, "/virtax.init.Guest/Configure", cfgMsg);
      assert.equal(cfgRes.status, "0");

      for (const moment of [0, 1, 2]) {
        const hookMsg = Buffer.concat([encodeVarint((1 << 3) | 0), encodeVarint(moment)]);
        const hookRes = await grpcUnaryUnix(sock, "/virtax.init.Guest/Hook", hookMsg);
        assert.equal(hookRes.status, "0");
      }

      const statusRes = await grpcUnaryUnix(sock, "/virtax.pulse.Guest/Status", Buffer.alloc(0));
      assert.equal(statusRes.status, "0");
      const parsed = JSON.parse(statusRes.data.toString("utf8")) as {
        machineId: string;
        epochSeq: number;
        receipts: { moment: string; parentPointId?: string }[];
      };
      assert.equal(parsed.machineId, "mch_grpc_01");
      assert.equal(parsed.epochSeq, 4);
      assert.deepEqual(
        parsed.receipts.map((r) => r.moment),
        ["configured", "before-capture", "after-start-from-point", "after-wake"],
      );
      assert.equal(parsed.receipts[2]!.parentPointId, "pnt_test_01");
    } finally {
      await guest.served.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
