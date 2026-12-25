import type { Client, Egress, HostId, MachineId, PortId } from "virtax";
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

const UNROUTED_HOSTS_LABEL = "virtax-pulse/unrouted-hosts";
const UNROUTED_PORTS_LABEL = "virtax-pulse/unrouted-ports";

interface SavedHostRoute {
  readonly hostId: HostId;
  readonly port: number;
}

interface SavedPortRoute {
  readonly portId: PortId;
  readonly netName: string;
  readonly port: number;
}

interface SavedMachineState {
  readonly originalEgress?: {
    readonly netName: string;
    readonly egress: Egress;
  };
  readonly unroutedPorts: readonly SavedPortRoute[];
  readonly unroutedHosts: readonly SavedHostRoute[];
}

/**
 * Native Virtax Three-Stage Cumulative Quota Circuit-Breaker:
 *
 *  1. `THROTTLE_EGRESS`: Rewrites per-tap eBPF outbound firewall (`client.machine.setEgress`)
 *     to deny `0.0.0.0/0` while preserving cluster-internal traffic and `HostService` (`10.64.255.210`).
 *  2. `ISOLATE_INGRESS`: Detaches ALL public ingress `Port` forwards (`client.port.point(port, undefined)`)
 *     AND ALL `Host` routes (`client.host.point(host, undefined)`), persisting detached routes on machine
 *     labels so public TLS/CT crawlers cannot wake breached `Host --wakes` VMs even across controller restarts.
 *  3. `HIBERNATE_FREEZE`: Enforces Steps 1 & 2 cumulatively (even when jumping directly from `NORMAL`),
 *     then calls `client.machine.hibernate(machine, { wait: true })` to release worker RAM to `0 MiB`.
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

  /** Clears in-memory saved recovery map (useful for restart-recovery tests). */
  clearVolatileState(): void {
    this.#saved.clear();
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
    const targetRank = STAGE_RANK[toStage];

    let saved: SavedMachineState = this.#saved.get(attr.machineId) ?? {
      unroutedPorts: [],
      unroutedHosts: [],
    };

    // Step 1 (cumulative): SetEgress deny 0.0.0.0/0 if advancing to >= THROTTLE_EGRESS and not yet applied
    if (targetRank >= STAGE_RANK.THROTTLE_EGRESS && STAGE_RANK[fromStage] < STAGE_RANK.THROTTLE_EGRESS) {
      if (spec.primaryNet) {
        if (!saved.originalEgress) {
          saved = {
            ...saved,
            originalEgress: {
              netName: spec.primaryNet.name,
              egress: spec.primaryNet.egress,
            },
          };
        }
        await this.#client.machine.setEgress(
          attr.machineId,
          spec.primaryNet.name,
          [{ action: "deny", to: "0.0.0.0/0" }],
        );
        calls.push(
          `Machine/SetEgress(${attr.machineId}, ${spec.primaryNet.name}, deny 0.0.0.0/0)`,
        );
      }
    }

    // Step 2 (cumulative): Detach public Ports AND ALL Host routes (prevents public TLS crawlers waking hibernated VMs)
    if (targetRank >= STAGE_RANK.ISOLATE_INGRESS && STAGE_RANK[fromStage] < STAGE_RANK.ISOLATE_INGRESS) {
      const newlyUnroutedPorts: SavedPortRoute[] = [...saved.unroutedPorts];
      for (const portId of spec.publicPortIds) {
        const p = await this.#client.port.get(portId);
        if (p.to && p.to.machine === attr.machineId) {
          newlyUnroutedPorts.push({
            portId,
            netName: p.to.net,
            port: p.to.port,
          });
          await this.#client.port.point(portId, undefined);
          calls.push(`Port/Route(${portId} -> unrouted)`);
        }
      }

      const newlyUnroutedHosts: SavedHostRoute[] = [...saved.unroutedHosts];
      const hostIdsToCheck = new Set<HostId>(spec.wakeHostIds);
      const routedHosts = await this.#client.host.list({ machine: attr.machineId });
      for (const h of routedHosts) {
        hostIdsToCheck.add(h.id);
      }
      for (const hostId of hostIdsToCheck) {
        const h = await this.#client.host.get(hostId);
        if (h.to && h.to.machine === attr.machineId) {
          newlyUnroutedHosts.push({ hostId, port: h.to.port });
          await this.#client.host.point(hostId, undefined);
          calls.push(`Host/Route(${hostId} -> unrouted)`);
        }
      }

      saved = {
        ...saved,
        unroutedPorts: newlyUnroutedPorts,
        unroutedHosts: newlyUnroutedHosts,
      };

      // Persist detached ingress metadata in machine labels so recovery survives controller restarts.
      if (newlyUnroutedHosts.length > 0 || newlyUnroutedPorts.length > 0) {
        const currentMachine = await this.#client.machine.get(attr.machineId).catch(() => undefined);
        const labelsToPersist: Record<string, string> = { ...(currentMachine?.labels ?? {}) };
        if (newlyUnroutedHosts.length > 0) {
          labelsToPersist[UNROUTED_HOSTS_LABEL] = JSON.stringify(newlyUnroutedHosts);
        }
        if (newlyUnroutedPorts.length > 0) {
          labelsToPersist[UNROUTED_PORTS_LABEL] = JSON.stringify(newlyUnroutedPorts);
        }
        await this.#client.machine.update(attr.machineId, { labels: labelsToPersist });
        calls.push(`Machine/Update(${attr.machineId}, persisted detached routes)`);
      }
    }

    this.#saved.set(attr.machineId, saved);

    // Step 3: Optional forensic Point capture + native `Machine/Hibernate` freeze (`0 MiB` worker RAM)
    if (toStage === "HIBERNATE_FREEZE") {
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
   * wakes it from Virtax pool hibernation (`Machine/Wake`), and restores original
   * tap eBPF egress rules, detached public `Port` forwards, and detached `Host` routes
   * (falling back to persisted machine labels if the controller restarted).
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

    // Load detached hosts/ports from in-memory map OR durable machine labels if process restarted.
    let portsToRestore: readonly SavedPortRoute[] = saved?.unroutedPorts ?? [];
    let hostsToRestore: readonly SavedHostRoute[] = saved?.unroutedHosts ?? [];
    const liveMachine = await this.#client.machine.get(machineId).catch(() => undefined);
    if (portsToRestore.length === 0 && liveMachine?.labels?.[UNROUTED_PORTS_LABEL]) {
      try {
        portsToRestore = JSON.parse(liveMachine.labels[UNROUTED_PORTS_LABEL]) as SavedPortRoute[];
      } catch {
        // Malformed label ignored.
      }
    }
    if (hostsToRestore.length === 0 && liveMachine?.labels?.[UNROUTED_HOSTS_LABEL]) {
      try {
        hostsToRestore = JSON.parse(liveMachine.labels[UNROUTED_HOSTS_LABEL]) as SavedHostRoute[];
      } catch {
        // Malformed label ignored.
      }
    }

    for (const p of portsToRestore) {
      await this.#client.port.point(p.portId, {
        machine: machineId,
        net: p.netName,
        port: p.port,
      });
      calls.push(`Port/Route(${p.portId} -> ${machineId}:${p.port})`);
    }
    for (const h of hostsToRestore) {
      await this.#client.host.point(h.hostId, {
        machine: machineId,
        port: h.port,
      });
      calls.push(`Host/Route(${h.hostId} -> ${machineId}:${h.port})`);
    }

    if (
      liveMachine?.labels?.[UNROUTED_HOSTS_LABEL] !== undefined ||
      liveMachine?.labels?.[UNROUTED_PORTS_LABEL] !== undefined
    ) {
      const cleanedLabels: Record<string, string> = { ...liveMachine.labels };
      delete cleanedLabels[UNROUTED_HOSTS_LABEL];
      delete cleanedLabels[UNROUTED_PORTS_LABEL];
      await this.#client.machine.update(machineId, { labels: cleanedLabels });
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
