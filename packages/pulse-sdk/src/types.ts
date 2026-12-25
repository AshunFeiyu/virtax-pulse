import type {
  Bytes,
  DiskId,
  Egress,
  HostId,
  MachineId,
  NetworkId,
  NodeName,
  Phase,
  PointId,
  PortId,
} from "virtax";

export type EnforcementStage =
  | "NORMAL"
  | "THROTTLE_EGRESS"
  | "ISOLATE_INGRESS"
  | "HIBERNATE_FREEZE";

export type GuestHookMoment =
  | "before-capture"
  | "after-start-from-point"
  | "after-wake";

/** Kernel-level per-machine counters streamed from `pulse-agent` (`tcx` eBPF + `virtax_host.ko` kprobes + `smaps_rollup`). */
export interface EbpfMachineTelemetry {
  readonly machineId: MachineId;
  readonly worker: NodeName;
  readonly tapInterface: string;
  readonly ip: string;
  readonly rxBytes: number;
  readonly txBytes: number;
  readonly rxPackets: number;
  readonly txPackets: number;
  readonly pps: number;
  /** Outbound egress bytes (excluding cluster DNS & HostService 10.64.255.0/24). */
  readonly externalEgressBytes: number;
  /** East-west intra-cluster bytes (`10.64.0.0/10` excluding gateway & host services). */
  readonly eastWestBytes?: number;
  /** Packets addressed to worker-local HostService endpoints (`10.64.255.0/24` / `169.254.0.0/16`). */
  readonly hostServicePackets?: number;
  /** Connection attempts silently dropped by Virtax node-guard or egress rules. */
  readonly droppedGuardPackets: number;
  /** Physical exclusive dirty memory pages held in virtax_host.ko / virtax-vmm (bytes). */
  readonly exclusiveDirtyMemoryBytes: number;
  /** Measured Linux `/proc/<vmm-pid>/smaps_rollup` Proportional Set Size (`Pss`, bytes). */
  readonly pssBytes?: number;
  /** Measured Linux `/proc/<vmm-pid>/smaps_rollup` total private pages (`Private_Clean + Private_Dirty`). */
  readonly privateBytes?: number;
  /** Measured `virtax_memory_mkwrite` kprobe call count for this VMM TGID. */
  readonly mkwriteCalls?: number;
  /** Measured `virtax_memory_fault` kprobe call count for this VMM TGID. */
  readonly memoryFaults?: number;
  /** Cumulative vCPU runtime on host scheduler (nanoseconds). */
  readonly cpuTimeNs: number;
  readonly sampledAtMs: number;
}

/** Sub-50ms accounting epoch boundary emitted by `pulse-guest-svc` via virtax.init.Guest hooks. */
export interface GuestEpochReceipt {
  readonly machineId: MachineId;
  readonly epochSeq: number;
  readonly moment: GuestHookMoment | "configured";
  readonly parentPointId?: PointId;
  readonly branchEntropySeed: string;
  readonly guestFlushedDirtyBytes: number;
  readonly hibernationDurationMs: number;
  readonly timestampMs: number;
}

export interface PointNode {
  readonly id: PointId;
  readonly name?: string;
  readonly sourceMachineId: MachineId;
  /** Frozen memory snapshot size captured by virtax_host.ko (zero-copy). */
  readonly frozenMemoryBytes: Bytes;
  readonly bootDiskId?: DiskId;
  readonly ready: boolean;
  readonly pinnedWorkers: readonly NodeName[];
  readonly createdAtMs: number;
}

export interface DiskNode {
  readonly id: DiskId;
  readonly name?: string;
  readonly logicalSizeBytes: Bytes;
  /** Exclusive CoW bytes written to this disk's own layer (`Disk.own` in Virtax 0.1.19; `0` if API omits it). */
  readonly ownBytes: Bytes;
  /** True only when the Virtax API explicitly returned `Disk.own`. */
  readonly ownBytesReported?: boolean;
  readonly frozen: boolean;
  readonly parentDiskId?: DiskId;
  readonly parentPointId?: PointId;
  readonly sourceImage?: string;
}

export interface MachineLineageSpec {
  readonly id: MachineId;
  readonly name?: string;
  readonly tenant: string;
  readonly worker: NodeName;
  readonly phase: Phase;
  readonly cpus: number;
  readonly provisionedMemoryBytes: Bytes;
  /** If forked/resumed from a Virtax `Point`, links to that CoW memory ancestor. */
  readonly parentPointId?: PointId;
  readonly bootDiskId?: DiskId;
  readonly dataDiskIds: readonly DiskId[];
  readonly primaryNet?: {
    readonly name: string;
    readonly networkId: NetworkId;
    readonly ip: string;
    readonly egress: Egress;
  };
  readonly publicPortIds: readonly PortId[];
  readonly wakeHostIds: readonly HostId[];
  readonly updatedAtMs: number;
}

export type AttributionSource = "kernel-smaps-pss" | "analytical-cow-dag";

export interface MachineAttribution {
  readonly machineId: MachineId;
  readonly name?: string;
  readonly tenant: string;
  readonly worker: NodeName;
  readonly phase: Phase;
  readonly parentPointId?: PointId;
  readonly lineageDepth: number;
  /** Ground-truth source used for `effectiveMemoryBytes`. */
  readonly attributionSource: AttributionSource;
  /** Naive VPS/container billing: charges full provisioned RAM regardless of CoW Point sharing or hibernation. */
  readonly naiveMemoryBytes: number;
  /** True amortized CoW ancestor RAM share (`0` when hibernated/stopped!). */
  readonly sharedMemoryAmortizedBytes: number;
  /** Exclusive dirty memory delta pages (`0` when hibernated/stopped!). */
  readonly exclusiveMemoryDirtyBytes: number;
  /** Total fair physical RAM attributed (`sharedMemoryAmortizedBytes + exclusiveMemoryDirtyBytes`). */
  readonly effectiveMemoryBytes: number;
  /** Naive logical + duplicated base disk bytes. */
  readonly naiveDiskBytes: number;
  readonly sharedDiskAmortizedBytes: number;
  readonly exclusiveDiskOwnBytes: number;
  readonly effectiveDiskBytes: number;
  /** Live eBPF network & scheduler counters. */
  readonly rxBytes: number;
  readonly txBytes: number;
  readonly externalEgressBytes: number;
  readonly pps: number;
  readonly droppedGuardPackets: number;
  readonly cpuTimeNs: number;
  /** Composite normalized billing credit units consumed so far. */
  readonly costUnits: number;
  readonly naiveCostUnits: number;
  readonly savingsRatio: number;
  readonly stage: EnforcementStage;
  readonly epochCount: number;
  readonly lastHook?: GuestHookMoment | "configured";
}

export interface ClusterAttributionSummary {
  readonly timestampMs: number;
  readonly attributionSource: AttributionSource;
  readonly totalMachines: number;
  readonly runningMachines: number;
  readonly hibernatedMachines: number;
  readonly totalPoints: number;
  readonly naiveTotalMemoryBytes: number;
  readonly truePhysicalMemoryBytes: number;
  readonly memoryOverbillingFactor: number;
  readonly naiveTotalDiskBytes: number;
  readonly truePhysicalDiskBytes: number;
  readonly totalExternalEgressBytes: number;
  readonly totalCostUnits: number;
  readonly naiveTotalCostUnits: number;
  readonly machines: readonly MachineAttribution[];
  readonly points: readonly PointNode[];
}

export interface QuotaPolicy {
  readonly id: string;
  /** Target selector: specific machineId, `tenant:<name>`, or `point:<pnt_id>` (entire fork subtree). */
  readonly target: `mch_${string}` | `tenant:${string}` | `point:pnt_${string}` | "*";
  /** Stage-1 soft egress lockdown threshold (80% default if omitted). */
  readonly softEgressBytes?: number;
  /** Stage-2 public ingress port isolation threshold (packets/sec anomaly). */
  readonly maxPps?: number;
  /** Stage-3 sub-200ms `Machine/Hibernate` freeze ceiling on composite cost units. */
  readonly hardCostUnitsLimit: number;
  /** Hard external egress ceiling triggering immediate Hibernate freeze. */
  readonly hardEgressBytes?: number;
  /** Capture a forensic/checkpoint `Point` right before hibernating (`false` by default since Hibernate itself creates a hidden Point). */
  readonly captureForensicPointOnFreeze?: boolean;
  /** Automatically bind/verify a `Host --wakes` route so HTTP traffic wakes the VM once budget is topped up. */
  readonly enableWakeOnHttpAfterTopUp?: boolean;
}

export interface BreakerActionRecord {
  readonly id: string;
  readonly timestampMs: number;
  readonly policyId: string;
  readonly machineId: MachineId;
  readonly machineName?: string;
  readonly fromStage: EnforcementStage;
  readonly toStage: EnforcementStage;
  readonly reason: string;
  readonly virtaxApiCalls: readonly string[];
  readonly durationMs: number;
}
