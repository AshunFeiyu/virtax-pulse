import type { DiskId, MachineId, PointId } from "virtax";
import type {
  AttributionSource,
  ClusterAttributionSummary,
  DiskNode,
  EbpfMachineTelemetry,
  EnforcementStage,
  GuestEpochReceipt,
  MachineAttribution,
  MachineLineageSpec,
  PointNode,
} from "./types.js";

const GiB_FLOAT = 1024 ** 3;
const MiB_FLOAT = 1024 ** 2;

export interface PricingWeights {
  /** Cost units per GiB of effective physical RAM footprint. */
  readonly perGiBMemory: number;
  /** Cost units per GiB of effective CoW disk storage. */
  readonly perGiBDisk: number;
  /** Cost units per MiB of external outbound egress. */
  readonly perMiBEgress: number;
  /** Cost units per vCPU-second of host scheduler execution. */
  readonly perCpuSecond: number;
}

export const DEFAULT_PRICING_WEIGHTS: PricingWeights = {
  perGiBMemory: 1.2,
  perGiBDisk: 0.15,
  perMiBEgress: 0.08,
  perCpuSecond: 0.05,
};

/**
 * CoW Point & Disk Lineage Attribution Ledger.
 *
 * Enforces strict physical conservation across Virtax CoW `Point` forks, `Disk` copies,
 * `Machine/Hibernate` memory release, and `Machine/Move` live migrations:
 *
 *   Sum(AmortizedShared(m) + ExclusiveDelta(m)) === TruePhysicalClusterFootprint
 */
export class LineageLedger {
  readonly #machines = new Map<MachineId, MachineLineageSpec>();
  readonly #points = new Map<PointId, PointNode>();
  readonly #disks = new Map<DiskId, DiskNode>();
  readonly #telemetry = new Map<MachineId, EbpfMachineTelemetry>();
  readonly #epochs = new Map<MachineId, GuestEpochReceipt[]>();
  readonly #stages = new Map<MachineId, EnforcementStage>();
  readonly #weights: PricingWeights;

  constructor(weights: PricingWeights = DEFAULT_PRICING_WEIGHTS) {
    this.#weights = weights;
  }

  upsertPoint(point: PointNode): void {
    this.#points.set(point.id, point);
  }

  removePoint(pointId: PointId): void {
    this.#points.delete(pointId);
  }

  upsertDisk(disk: DiskNode): void {
    this.#disks.set(disk.id, disk);
  }

  removeDisk(diskId: DiskId): void {
    this.#disks.delete(diskId);
  }

  upsertMachine(machine: MachineLineageSpec): void {
    this.#machines.set(machine.id, machine);
    if (!this.#stages.has(machine.id)) {
      this.#stages.set(machine.id, "NORMAL");
    }
  }

  removeMachine(machineId: MachineId): void {
    this.#machines.delete(machineId);
    this.#telemetry.delete(machineId);
    this.#stages.delete(machineId);
  }

  ingestEbpfTelemetry(sample: EbpfMachineTelemetry): void {
    this.#telemetry.set(sample.machineId, sample);
  }

  ingestGuestEpoch(receipt: GuestEpochReceipt): void {
    const list = this.#epochs.get(receipt.machineId) ?? [];
    list.push(receipt);
    this.#epochs.set(receipt.machineId, list);
  }

  setStage(machineId: MachineId, stage: EnforcementStage): void {
    this.#stages.set(machineId, stage);
  }

  getStage(machineId: MachineId): EnforcementStage {
    return this.#stages.get(machineId) ?? "NORMAL";
  }

  getMachine(machineId: MachineId): MachineLineageSpec | undefined {
    return this.#machines.get(machineId);
  }

  getPoint(pointId: PointId): PointNode | undefined {
    return this.#points.get(pointId);
  }

  listMachines(): MachineLineageSpec[] {
    return [...this.#machines.values()];
  }

  listPoints(): PointNode[] {
    return [...this.#points.values()];
  }

  getEpochs(machineId: MachineId): readonly GuestEpochReceipt[] {
    return this.#epochs.get(machineId) ?? [];
  }

  /**
   * Walks the Point -> sourceMachine -> parentPoint DAG upward to collect
   * all ancestor `PointId`s in root-first order (cycle-safe).
   */
  ancestorPointsOf(machineId: MachineId): PointId[] {
    const chain: PointId[] = [];
    const seenPoints = new Set<PointId>();
    let current = this.#machines.get(machineId);
    while (current?.parentPointId && !seenPoints.has(current.parentPointId)) {
      const pid = current.parentPointId;
      seenPoints.add(pid);
      chain.unshift(pid);
      const pt = this.#points.get(pid);
      if (!pt) break;
      current = this.#machines.get(pt.sourceMachineId);
    }
    return chain;
  }

  /** Checks whether `machineId` belongs to the fork subtree rooted at `pointId`. */
  isDescendantOfPoint(machineId: MachineId, pointId: PointId): boolean {
    return this.ancestorPointsOf(machineId).includes(pointId);
  }

  /** Walks Disk CoW copy / Point lineage upward to collect frozen ancestor disks + own disk. */
  diskChainOf(diskId: DiskId | undefined): DiskNode[] {
    const chain: DiskNode[] = [];
    const seen = new Set<DiskId>();
    let curId = diskId;
    while (curId && !seen.has(curId)) {
      seen.add(curId);
      const node = this.#disks.get(curId);
      if (!node) break;
      chain.unshift(node);
      if (node.parentDiskId) {
        curId = node.parentDiskId;
      } else if (node.parentPointId) {
        curId = this.#points.get(node.parentPointId)?.bootDiskId;
      } else {
        break;
      }
    }
    return chain;
  }

  /**
   * Computes exact amortized CoW attribution across the entire cluster at `nowMs`.
   *
   * Memory model aligned with `virtax_host.ko`:
   * - Only `running` and `paused` machines hold pages in worker RAM (`virtax_host.ko`).
   * - `hibernated` and `stopped` machines occupy `0` worker RAM!
   * - When a `Point` P is captured from `mch_source`, P freezes a base memory layer of `P.frozenMemoryBytes`.
   *   While `mch_source` continues running alongside N forked children from P, all active machines sharing
   *   that frozen base layer split `baseLayerBytes` equally (`1 / activeSharers`), and each pays 100% of its
   *   own post-fork dirty delta (`exclusiveDirtyMemoryBytes`).
   * - If a machine was NOT forked from a Point and has NO captured Points shared by active forks, its active RAM
   *   is its physical resident pages (`exclusiveDirtyMemoryBytes` if sampled, else `provisionedMemoryBytes`).
   */
  summarize(nowMs: number = Date.now()): ClusterAttributionSummary {
    const machines = [...this.#machines.values()];
    const activeRamMachines = machines.filter(
      (m) => m.phase === "running" || m.phase === "paused",
    );

    // Map each Point memory layer to ALL active machines descending from it (multi-level safe).
    const pointMemorySharers = new Map<PointId, Set<MachineId>>();
    const activeSet = new Set(activeRamMachines.map((m) => m.id));
    for (const pt of this.#points.values()) {
      const sharers = new Set<MachineId>();
      if (activeSet.has(pt.sourceMachineId)) {
        sharers.add(pt.sourceMachineId);
      }
      for (const m of activeRamMachines) {
        if (this.ancestorPointsOf(m.id).includes(pt.id)) {
          sharers.add(m.id);
        }
      }
      if (sharers.size > 0) {
        pointMemorySharers.set(pt.id, sharers);
      }
    }

    // Incremental frozen layer bytes for nested Points so multi-depth fork trees do not double-count base layers.
    const pointIncrementalBytes = new Map<PointId, number>();
    for (const pt of this.#points.values()) {
      const src = this.#machines.get(pt.sourceMachineId);
      const parentPt = src?.parentPointId ? this.#points.get(src.parentPointId) : undefined;
      const inc = parentPt
        ? Math.max(0, pt.frozenMemoryBytes - parentPt.frozenMemoryBytes)
        : pt.frozenMemoryBytes;
      pointIncrementalBytes.set(pt.id, inc);
    }

    // Map each Disk layer to all existing machines referencing it in their CoW disk ancestry.
    const diskConsumers = new Map<DiskId, Set<MachineId>>();
    for (const m of machines) {
      const allDiskIds = [
        ...(m.bootDiskId ? [m.bootDiskId] : []),
        ...m.dataDiskIds,
      ];
      for (const dId of allDiskIds) {
        for (const ancestorDisk of this.diskChainOf(dId)) {
          let set = diskConsumers.get(ancestorDisk.id);
          if (!set) {
            set = new Set<MachineId>();
            diskConsumers.set(ancestorDisk.id, set);
          }
          set.add(m.id);
        }
      }
    }

    let naiveTotalMemoryBytes = 0;
    let truePhysicalMemoryBytes = 0;
    let naiveTotalDiskBytes = 0;
    let totalExternalEgressBytes = 0;
    let totalCostUnits = 0;
    let naiveTotalCostUnits = 0;
    let kernelSmapsCount = 0;

    // Track unique disk layers counted across cluster so truePhysicalDiskBytes has zero double-counting.
    const uniqueCountedDisks = new Map<DiskId, number>();

    const attributions: MachineAttribution[] = machines.map((m) => {
      const ebpf = this.#telemetry.get(m.id);
      const epochs = this.#epochs.get(m.id) ?? [];
      const ancestors = this.ancestorPointsOf(m.id);
      const isRamActive = m.phase === "running" || m.phase === "paused";

      // Naive cloud/VPS metering bills full provisioned RAM unless stopped.
      const naiveMemoryBytes =
        m.phase === "stopped" ? 0 : m.provisionedMemoryBytes;

      let sharedMemoryAmortizedBytes = 0;
      let exclusiveMemoryDirtyBytes = 0;
      let attributionSource: AttributionSource = "analytical-cow-dag";

      if (isRamActive && ebpf?.pssBytes !== undefined) {
        // Direct kernel `/proc/<vmm-pid>/smaps_rollup` Pss reconciliation: zero synthetic drift.
        attributionSource = "kernel-smaps-pss";
        kernelSmapsCount += 1;
        exclusiveMemoryDirtyBytes = Math.round(
          ebpf.privateBytes ?? ebpf.exclusiveDirtyMemoryBytes,
        );
        sharedMemoryAmortizedBytes = Math.max(
          0,
          Math.round(ebpf.pssBytes - exclusiveMemoryDirtyBytes),
        );
      } else if (isRamActive) {
        // Analytical CoW DAG attribution (used when kernel smaps_rollup is unavailable, e.g. `virtax/testing`).
        const participatingPointIds = new Set<PointId>(ancestors);
        for (const pt of this.#points.values()) {
          if (
            pt.sourceMachineId === m.id &&
            (pointMemorySharers.get(pt.id)?.size ?? 0) > 1
          ) {
            participatingPointIds.add(pt.id);
          }
        }

        if (participatingPointIds.size > 0) {
          for (const pid of participatingPointIds) {
            const sharerCount = pointMemorySharers.get(pid)?.size ?? 1;
            const layerBytes = pointIncrementalBytes.get(pid) ?? 0;
            sharedMemoryAmortizedBytes += layerBytes / sharerCount;
          }
          // Zero magic percentage fallback: report measured exclusive dirty delta or 0 if unsampled.
          exclusiveMemoryDirtyBytes = ebpf?.exclusiveDirtyMemoryBytes ?? 0;
        } else {
          sharedMemoryAmortizedBytes = 0;
          exclusiveMemoryDirtyBytes =
            ebpf?.exclusiveDirtyMemoryBytes ?? m.provisionedMemoryBytes;
        }
      }

      const effectiveMemoryBytes =
        sharedMemoryAmortizedBytes + exclusiveMemoryDirtyBytes;

      // Disk CoW attribution:
      let sharedDiskAmortizedBytes = 0;
      let exclusiveDiskOwnBytes = 0;
      let naiveDiskBytes = 0;

      const machineDiskIds = [
        ...(m.bootDiskId ? [m.bootDiskId] : []),
        ...m.dataDiskIds,
      ];
      for (const dId of machineDiskIds) {
        const chain = this.diskChainOf(dId);
        if (chain.length === 0) continue;
        // Naive billing charges full sum of ancestor + leaf bytes for every clone!
        for (const layer of chain) {
          naiveDiskBytes += layer.ownBytes;
          uniqueCountedDisks.set(layer.id, layer.ownBytes);
          const consumers = diskConsumers.get(layer.id)?.size ?? 1;
          if (layer.id === dId && !layer.frozen && consumers === 1) {
            exclusiveDiskOwnBytes += layer.ownBytes;
          } else {
            sharedDiskAmortizedBytes += layer.ownBytes / consumers;
          }
        }
      }

      const effectiveDiskBytes =
        sharedDiskAmortizedBytes + exclusiveDiskOwnBytes;

      const rxBytes = ebpf?.rxBytes ?? 0;
      const txBytes = ebpf?.txBytes ?? 0;
      const externalEgressBytes = ebpf?.externalEgressBytes ?? 0;
      const pps = ebpf?.pps ?? 0;
      const droppedGuardPackets = ebpf?.droppedGuardPackets ?? 0;
      const cpuTimeNs = ebpf?.cpuTimeNs ?? 0;

      const cpuSeconds = cpuTimeNs / 1e9;
      const costUnits = Number(
        (
          (effectiveMemoryBytes / GiB_FLOAT) * this.#weights.perGiBMemory +
          (effectiveDiskBytes / GiB_FLOAT) * this.#weights.perGiBDisk +
          (externalEgressBytes / MiB_FLOAT) * this.#weights.perMiBEgress +
          cpuSeconds * this.#weights.perCpuSecond
        ).toFixed(4),
      );

      const naiveCostUnits = Number(
        (
          (naiveMemoryBytes / GiB_FLOAT) * this.#weights.perGiBMemory +
          (naiveDiskBytes / GiB_FLOAT) * this.#weights.perGiBDisk +
          (externalEgressBytes / MiB_FLOAT) * this.#weights.perMiBEgress +
          cpuSeconds * this.#weights.perCpuSecond
        ).toFixed(4),
      );

      const savingsRatio =
        naiveCostUnits > 0
          ? Number(
              Math.max(0, 1 - costUnits / naiveCostUnits).toFixed(4),
            )
          : 0;

      naiveTotalMemoryBytes += naiveMemoryBytes;
      truePhysicalMemoryBytes += effectiveMemoryBytes;
      naiveTotalDiskBytes += naiveDiskBytes;
      totalExternalEgressBytes += externalEgressBytes;
      totalCostUnits += costUnits;
      naiveTotalCostUnits += naiveCostUnits;

      const lastReceipt = epochs.at(-1);

      return {
        machineId: m.id,
        name: m.name,
        tenant: m.tenant,
        worker: m.worker,
        phase: m.phase,
        parentPointId: m.parentPointId,
        lineageDepth: ancestors.length,
        attributionSource,
        naiveMemoryBytes,
        sharedMemoryAmortizedBytes: Math.round(sharedMemoryAmortizedBytes),
        exclusiveMemoryDirtyBytes: Math.round(exclusiveMemoryDirtyBytes),
        effectiveMemoryBytes: Math.round(effectiveMemoryBytes),
        naiveDiskBytes,
        sharedDiskAmortizedBytes: Math.round(sharedDiskAmortizedBytes),
        exclusiveDiskOwnBytes: Math.round(exclusiveDiskOwnBytes),
        effectiveDiskBytes: Math.round(effectiveDiskBytes),
        rxBytes,
        txBytes,
        externalEgressBytes,
        pps,
        droppedGuardPackets,
        cpuTimeNs,
        costUnits,
        naiveCostUnits,
        savingsRatio,
        stage: this.getStage(m.id),
        epochCount: epochs.length,
        lastHook: lastReceipt?.moment,
      };
    });

    let truePhysicalDiskBytes = 0;
    for (const bytes of uniqueCountedDisks.values()) {
      truePhysicalDiskBytes += bytes;
    }

    const runningMachines = machines.filter((m) => m.phase === "running").length;
    const hibernatedMachines = machines.filter(
      (m) => m.phase === "hibernated",
    ).length;

    const roundedPhysicalMem = Math.round(truePhysicalMemoryBytes);
    const memoryOverbillingFactor =
      roundedPhysicalMem > 0
        ? Number((naiveTotalMemoryBytes / roundedPhysicalMem).toFixed(2))
        : 1;

    return {
      timestampMs: nowMs,
      attributionSource:
        activeRamMachines.length > 0 && kernelSmapsCount === activeRamMachines.length
          ? "kernel-smaps-pss"
          : "analytical-cow-dag",
      totalMachines: machines.length,
      runningMachines,
      hibernatedMachines,
      totalPoints: this.#points.size,
      naiveTotalMemoryBytes,
      truePhysicalMemoryBytes: roundedPhysicalMem,
      memoryOverbillingFactor,
      naiveTotalDiskBytes,
      truePhysicalDiskBytes,
      totalExternalEgressBytes,
      totalCostUnits: Number(totalCostUnits.toFixed(4)),
      naiveTotalCostUnits: Number(naiveTotalCostUnits.toFixed(4)),
      machines: attributions,
      points: [...this.#points.values()],
    };
  }
}
