import type { Client, Egress, MachineId, PortId } from "virtax";
import type { LineageLedger } from "./lineage.js";
import type {
  BreakerActionRecord,
  EnforcementStage,
  MachineAttribution,
  QuotaPolicy,
} from "./types.js";

const STAGE_RANK: Record<EnforcementStage, number> = {
  NORMAL: 0,
  THROTTLE_EGRESS: 1,
  ISOLATE_INGRESS: 2,
  HIBERNATE_FREEZE: 3,
};

interface SavedMachineState {
  readonly originalEgress?: {
    readonly netName: string;
    readonly egress: Egress;
  };
  readonly unroutedPorts: readonly {
    readonly portId: PortId;
    readonly netName: string;
    readonly port: number;
  }[];
}

/**
 * Native Virtax Three-Stage Quota Circuit-Breaker:
 *
 *  1. `THROTTLE_EGRESS`: Rewrites per-tap eBPF outbound firewall (`client.machine.setEgress`)
 *     to deny `0.0.0.0/0` while preserving cluster-internal traffic and `HostService` (`10.64.255.210`)
 *     so the sandboxed guest can still read its quota depletion state!
 *  2. `ISOLATE_INGRESS`: Detaches public ingress port forwarding (`client.port.point(port, undefined)`)
 *     so abusive inbound packets drop at `virtax-ingress` eBPF before hitting Geneve or workers.
 *  3. `HIBERNATE_FREEZE`: Calls `client.machine.hibernate(machine, { wait: true })` (`~0.16s` memory-to-pool
 *     suspend, freeing 100% worker RAM & vCPU without killing process memory), paired with `Host --wakes`
 *     for zero-loss instant `0.09s` wake-up once budget is replenished!
 */
export class QuotaCircuitBreaker {
  readonly #client: Client;
  readonly #ledger: LineageLedger;
  readonly #policies = new Map<string, QuotaPolicy>();
  readonly #saved = new Map<MachineId, SavedMachineState>();
  readonly #history: BreakerActionRecord[] = [];
  #seq = 0;

  constructor(client: Client, ledger: LineageLedger) {
    this.#client = client;
    this.#ledger = ledger;
  }

  upsertPolicy(policy: QuotaPolicy): void {
    this.#policies.set(policy.id, policy);
  }

  removePolicy(policyId: string): void {
    this.#policies.delete(policyId);
  }

  listPolicies(): QuotaPolicy[] {
    return [...this.#policies.values()];
  }

  listActions(): readonly BreakerActionRecord[] {
    return this.#history;
  }

  #matches(policy: QuotaPolicy, attr: MachineAttribution): boolean {
    if (policy.target === "*") return true;
    if (policy.target.startsWith("mch_")) {
      return attr.machineId === policy.target;
    }
    if (policy.target.startsWith("tenant:")) {
      return attr.tenant === policy.target.slice("tenant:".length);
    }
    if (policy.target.startsWith("point:")) {
      const pointId = policy.target.slice("point:".length) as `pnt_${string}`;
      return this.#ledger.isDescendantOfPoint(attr.machineId, pointId);
    }
    return false;
  }

  /** Evaluates all active machines against registered quota policies and executes real Virtax Control API transitions. */
  async evaluate(nowMs: number = Date.now()): Promise<BreakerActionRecord[]> {
    const summary = this.#ledger.summarize(nowMs);
    const triggered: BreakerActionRecord[] = [];

    // Precompute subtree aggregate cost for `point:pnt_*` policies:
    const subtreeCost = new Map<string, number>();
    for (const policy of this.#policies.values()) {
      if (policy.target.startsWith("point:")) {
        const pid = policy.target.slice("point:".length) as `pnt_${string}`;
        let sum = 0;
        for (const m of summary.machines) {
          if (this.#ledger.isDescendantOfPoint(m.machineId, pid)) {
            sum += m.costUnits;
          }
        }
        subtreeCost.set(policy.id, sum);
      }
    }

    for (const attr of summary.machines) {
      if (attr.phase === "stopped" || attr.phase === "hibernated") continue;
      const spec = this.#ledger.getMachine(attr.machineId);
      if (!spec) continue;

      const currentStage = this.#ledger.getStage(attr.machineId);

      for (const policy of this.#policies.values()) {
        if (!this.#matches(policy, attr)) continue;

        const effectiveCost = policy.target.startsWith("point:")
          ? (subtreeCost.get(policy.id) ?? attr.costUnits)
          : attr.costUnits;

        let desiredStage: EnforcementStage = "NORMAL";
        let reason = "";

        if (
          effectiveCost >= policy.hardCostUnitsLimit ||
          (policy.hardEgressBytes !== undefined &&
            attr.externalEgressBytes >= policy.hardEgressBytes)
        ) {
          desiredStage = "HIBERNATE_FREEZE";
          reason =
            effectiveCost >= policy.hardCostUnitsLimit
              ? `cost ${effectiveCost.toFixed(3)} >= hard limit ${policy.hardCostUnitsLimit.toFixed(3)} units`
              : `external egress ${attr.externalEgressBytes} B >= hard cap ${policy.hardEgressBytes} B`;
        } else if (
          policy.maxPps !== undefined &&
          attr.pps >= policy.maxPps
        ) {
          desiredStage = "ISOLATE_INGRESS";
          reason = `packet rate ${attr.pps} pps >= anomaly cap ${policy.maxPps} pps`;
        } else if (
          (policy.softEgressBytes !== undefined &&
            attr.externalEgressBytes >= policy.softEgressBytes) ||
          effectiveCost >= policy.hardCostUnitsLimit * 0.8
        ) {
          desiredStage = "THROTTLE_EGRESS";
          reason =
            policy.softEgressBytes !== undefined &&
            attr.externalEgressBytes >= policy.softEgressBytes
              ? `external egress ${attr.externalEgressBytes} B >= soft threshold ${policy.softEgressBytes} B`
              : `cost ${effectiveCost.toFixed(3)} reached 80% warning threshold of ${policy.hardCostUnitsLimit}`;
        }

        if (STAGE_RANK[desiredStage] > STAGE_RANK[currentStage]) {
          const record = await this.#enforce(
            policy,
            attr,
            currentStage,
            desiredStage,
            reason,
            nowMs,
          );
          triggered.push(record);
          break;
        }
      }
    }

    return triggered;
  }

  async #enforce(
    policy: QuotaPolicy,
    attr: MachineAttribution,
    fromStage: EnforcementStage,
    toStage: EnforcementStage,
    reason: string,
    nowMs: number,
  ): Promise<BreakerActionRecord> {
    const t0 = performance.now();
    const spec = this.#ledger.getMachine(attr.machineId)!;
    const calls: string[] = [];

    if (toStage === "THROTTLE_EGRESS") {
      if (spec.primaryNet) {
        const prev = this.#saved.get(attr.machineId);
        if (!prev?.originalEgress) {
          this.#saved.set(attr.machineId, {
            originalEgress: {
              netName: spec.primaryNet.name,
              egress: spec.primaryNet.egress,
            },
            unroutedPorts: prev?.unroutedPorts ?? [],
          });
        }
        // Deny outbound internet while Virtax tap eBPF natively keeps intra-network & HostService 10.64.255.x open!
        await this.#client.machine.setEgress(
          attr.machineId,
          spec.primaryNet.name,
          [{ action: "deny", to: "0.0.0.0/0" }],
        );
        calls.push(
          `Machine/SetEgress(${attr.machineId}, ${spec.primaryNet.name}, deny 0.0.0.0/0)`,
        );
      }
    } else if (toStage === "ISOLATE_INGRESS") {
      const unrouted: { portId: PortId; netName: string; port: number }[] = [];
      for (const portId of spec.publicPortIds) {
        const p = await this.#client.port.get(portId);
        if (p.to) {
          unrouted.push({
            portId,
            netName: p.to.net,
            port: p.to.port,
          });
          await this.#client.port.point(portId, undefined);
          calls.push(`Port/Route(${portId} -> unrouted)`);
        }
      }
      const prev = this.#saved.get(attr.machineId);
      this.#saved.set(attr.machineId, {
        originalEgress: prev?.originalEgress,
        unroutedPorts: [...(prev?.unroutedPorts ?? []), ...unrouted],
      });
    } else if (toStage === "HIBERNATE_FREEZE") {
      if (policy.captureForensicPointOnFreeze) {
        const pt = await this.#client.machine.capture(
          attr.machineId,
          {
            name: `forensic-${attr.name ?? attr.machineId}-${nowMs}`,
            labels: { "virtax-pulse/forensic": "true", "virtax-pulse/policy": policy.id },
          },
          { wait: true },
        );
        calls.push(`Machine/Capture(${attr.machineId}) -> ${pt.id}`);
        this.#ledger.upsertPoint({
          id: pt.id,
          name: pt.name,
          sourceMachineId: attr.machineId,
          frozenMemoryBytes: spec.provisionedMemoryBytes,
          bootDiskId: pt.disks["boot"],
          ready: pt.ready,
          pinnedWorkers: pt.pinned?.on ?? [],
          createdAtMs: nowMs,
        });
      }

      await this.#client.machine.hibernate(attr.machineId, { wait: true });
      calls.push(`Machine/Hibernate(${attr.machineId}, wait=true)`);

      this.#ledger.upsertMachine({
        ...spec,
        phase: "hibernated",
        updatedAtMs: nowMs,
      });

      if (policy.enableWakeOnHttpAfterTopUp && spec.wakeHostIds.length === 0) {
        const hostname = `${(attr.name ?? attr.machineId).replace(/[^a-z0-9-]/gi, "-")}.pulse.internal`;
        const host = await this.#client.host.create({
          hostname,
          to: { machine: attr.machineId, port: 8080 },
          wakes: true,
          labels: { "virtax-pulse/wake-gate": "armed" },
        });
        calls.push(`Host/Create(${hostname}, wakes=true) -> ${host.id}`);
        this.#ledger.upsertMachine({
          ...this.#ledger.getMachine(attr.machineId)!,
          wakeHostIds: [host.id],
        });
      }
    }

    this.#ledger.setStage(attr.machineId, toStage);

    const record: BreakerActionRecord = {
      id: `brk_${++this.#seq}`,
      timestampMs: nowMs,
      policyId: policy.id,
      machineId: attr.machineId,
      machineName: attr.name,
      fromStage,
      toStage,
      reason,
      virtaxApiCalls: calls,
      durationMs: Number((performance.now() - t0).toFixed(2)),
    };
    this.#history.push(record);
    return record;
  }

  /**
   * Replenishes a frozen/throttled machine's quota: raises its policy ceiling,
   * wakes it from Virtax pool hibernation (`Machine/Wake`), and restores its original
   * tap eBPF egress rules and public ingress ports!
   */
  async replenishAndWake(
    machineId: MachineId,
    options: {
      policyId?: string;
      newHardCostUnitsLimit?: number;
      wakeNow?: boolean;
      nowMs?: number;
    } = {},
  ): Promise<BreakerActionRecord> {
    const t0 = performance.now();
    const nowMs = options.nowMs ?? Date.now();
    const fromStage = this.#ledger.getStage(machineId);
    const calls: string[] = [];

    if (options.policyId && options.newHardCostUnitsLimit !== undefined) {
      const existing = this.#policies.get(options.policyId);
      if (existing) {
        this.#policies.set(options.policyId, {
          ...existing,
          hardCostUnitsLimit: options.newHardCostUnitsLimit,
        });
      }
    }

    const spec = this.#ledger.getMachine(machineId);
    if (spec && spec.phase === "hibernated" && (options.wakeNow ?? true)) {
      await this.#client.machine.wake(machineId, { wait: true });
      calls.push(`Machine/Wake(${machineId}, wait=true)`);
      this.#ledger.upsertMachine({
        ...spec,
        phase: "running",
        updatedAtMs: nowMs,
      });
    }

    const saved = this.#saved.get(machineId);
    if (saved?.originalEgress) {
      await this.#client.machine.setEgress(
        machineId,
        saved.originalEgress.netName,
        saved.originalEgress.egress,
      );
      calls.push(
        `Machine/SetEgress(${machineId}, ${saved.originalEgress.netName}, restored)`,
      );
    }
    if (saved?.unroutedPorts) {
      for (const p of saved.unroutedPorts) {
        await this.#client.port.point(p.portId, {
          machine: machineId,
          net: p.netName,
          port: p.port,
        });
        calls.push(`Port/Route(${p.portId} -> ${machineId}:${p.port})`);
      }
    }
    this.#saved.delete(machineId);
    this.#ledger.setStage(machineId, "NORMAL");

    const record: BreakerActionRecord = {
      id: `brk_${++this.#seq}`,
      timestampMs: nowMs,
      policyId: options.policyId ?? "manual-topup",
      machineId,
      machineName: spec?.name,
      fromStage,
      toStage: "NORMAL",
      reason: `quota replenished${options.newHardCostUnitsLimit ? ` to ${options.newHardCostUnitsLimit} units` : ""}`,
      virtaxApiCalls: calls,
      durationMs: Number((performance.now() - t0).toFixed(2)),
    };
    this.#history.push(record);
    return record;
  }
}
