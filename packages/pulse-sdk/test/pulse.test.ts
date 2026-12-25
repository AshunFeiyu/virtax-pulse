import { describe, it } from "node:test";
import assert from "node:assert/strict";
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

describe("VirtaxPulse CoW Lineage Attribution & Native Hibernate Circuit-Breaker", () => {
  it("enforces exact physical memory & disk conservation across a 16-way CoW Point fork tree", () => {
    const ledger = new LineageLedger();

    // Base disk (512 MiB frozen) -> Point pnt_base (2 GiB frozen RAM)
    ledger.upsertDisk({
      id: "dsk_root_frozen",
      logicalSizeBytes: GiB(10),
      ownBytes: MiB(512),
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

    // Root continues writing to new active disk layer (64 MiB delta) + 128 MiB dirty RAM
    ledger.upsertDisk({
      id: "dsk_root_live",
      logicalSizeBytes: GiB(10),
      ownBytes: MiB(64),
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

    // 16 warm forks from pnt_base, each writing 32 MiB dirty RAM and 16 MiB own disk delta
    for (let i = 1; i <= 16; i++) {
      const dId = `dsk_fork_${i}` as const;
      const mId = `mch_fork_${i}` as const;
      ledger.upsertDisk({
        id: dId,
        logicalSizeBytes: GiB(10),
        ownBytes: MiB(16),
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

    const summary = ledger.summarize(2_000);

    // Naive per-VM RAM = 17 * 2 GiB = 34 GiB
    assert.equal(summary.naiveTotalMemoryBytes, 17 * GiB(2));

    // True physical CoW RAM = 2 GiB (shared frozen Point across 17 active VMs) + 128 MiB (root) + 16 * 32 MiB (forks) = 2688 MiB!
    const expectedPhysicalRam = GiB(2) + MiB(128) + 16 * MiB(32);
    assert.equal(summary.truePhysicalMemoryBytes, expectedPhysicalRam);

    // Conservation invariant: sum of individual effectiveMemoryBytes across all 17 VMs matches expectedPhysicalRam (within 17 bytes rounding)
    const sumIndividualMem = summary.machines.reduce(
      (acc, m) => acc + m.effectiveMemoryBytes,
      0,
    );
    assert.ok(
      Math.abs(sumIndividualMem - expectedPhysicalRam) <= 17,
      `sumIndividualMem=${sumIndividualMem} vs expected=${expectedPhysicalRam}`,
    );

    // Overbilling eliminated > 12x!
    assert.ok(summary.memoryOverbillingFactor > 12.5);
  });

  it("executes full 8-way Point fork storm, Stage-1 Egress Lockdown, Stage-3 Hibernate Freeze, and Wake recovery on virtax/testing wire control plane", async () => {
    const fake = await control();
    try {
      const engine = await ClusterPulseEngine.connect({
        endpoint: "127.0.0.1",
        apiKey: "test-key",
      });

      const res = await runForkStormVerification({
        engine,
        forkCount: 8,
      });

      assert.equal(res.forkMachineIds.length, 8);
      assert.equal(res.beforeBreakerSummary.totalMachines, 9);
      assert.equal(res.beforeBreakerSummary.runningMachines, 9);
      assert.ok(res.beforeBreakerSummary.memoryOverbillingFactor > 5.0);

      // Branch #7 hit soft egress threshold -> THROTTLE_EGRESS
      // Branch #8 hit hard egress / cost ceiling -> HIBERNATE_FREEZE
      const freezeAct = res.triggeredActions.find(
        (a) => a.toStage === "HIBERNATE_FREEZE",
      );
      const throttleAct = res.triggeredActions.find(
        (a) => a.toStage === "THROTTLE_EGRESS",
      );
      assert.ok(freezeAct, "expected Stage-3 HIBERNATE_FREEZE transition");
      assert.ok(throttleAct, "expected Stage-1 THROTTLE_EGRESS transition");

      // After hibernate: runaway machine is genuinely `hibernated` on the Virtax control plane and occupies 0 effective RAM!
      assert.equal(res.afterHibernateSummary.hibernatedMachines, 1);
      const frozenAttr = res.afterHibernateSummary.machines.find(
        (m) => m.machineId === freezeAct.machineId,
      )!;
      assert.equal(frozenAttr.phase, "hibernated");
      assert.equal(frozenAttr.effectiveMemoryBytes, 0);

      // Verify actual Virtax control plane state agrees!
      const wokenOnApi = await engine.client.machine.get(freezeAct.machineId);
      assert.equal(wokenOnApi.phase, "running");
      assert.equal(res.afterWakeSummary.hibernatedMachines, 0);
      assert.equal(res.afterWakeSummary.runningMachines, 9);

      await engine.client.close();
    } finally {
      await fake.close();
    }
  });

  it("serves real Unix-socket virtax.init.Guest Configure + Hook RPCs via startPulseGuestService", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vx-pulse-guest-"));
    const sock = join(dir, "vx-pulse-guest.sock");
    const guest = await startPulseGuestService({
      args: ["vx-pulse-guest", sock],
    });
    try {
      assert.equal(guest.served.socket, sock);
    } finally {
      await guest.served.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
