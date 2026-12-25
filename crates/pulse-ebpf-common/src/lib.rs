#![cfg_attr(not(feature = "std"), no_std)]

/// Per-tap kernel packet & byte counters stored in BPF `BPF_MAP_TYPE_HASH<u32, TapFlowCounters>`.
///
/// Attached non-intrusively via Linux `tcx/ingress` & `tcx/egress` returning `TCX_NEXT` (`-1`)
/// prepended ahead of Virtax's pinned `at_the_machine` tap router (`/sys/fs/bpf/virtax-net`).
/// Total packet/byte fields cover all Ethernet frames; L3/L4 classification fields cover IPv4.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(serde::Serialize, serde::Deserialize))]
pub struct TapFlowCounters {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    /// Outbound packets leaving the Virtax `10.64.0.0/10` cluster block & `169.254.0.0/16` link-local range.
    pub external_egress_packets: u64,
    pub external_egress_bytes: u64,
    /// Packets addressed to Virtax `HostService` endpoints (`10.64.255.0/24` or `169.254.169.254`).
    pub host_service_packets: u64,
    /// Intra-network east-west VM-to-VM packets (`10.64.0.0/10` excluding gateway `10.64.0.1` and host services).
    pub east_west_bytes: u64,
    /// Outbound TCP SYN count for burst / port-scan anomaly detection.
    pub tcp_syn_packets: u64,
}

/// Per-`virtax-vmm` TGID fault counters hooked on `virtax_host.ko`
/// kernel functions (`virtax_memory_mkwrite`, `virtax_memory_fault`, `virtax_memory_map_pages`),
/// filtered in-kernel by `task->group_leader->comm == "virtax-vmm"`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(serde::Serialize, serde::Deserialize))]
pub struct VmmCowFaultCounters {
    /// Entry count of `virtax_memory_mkwrite` kprobe calls on `virtax-vmm` TGIDs.
    pub mkwrite_cow_splits: u64,
    /// Entry count of `virtax_memory_fault` kprobe calls on `virtax-vmm` TGIDs.
    pub memory_faults: u64,
    /// Entry count of `virtax_memory_map_pages` kprobe calls on `virtax-vmm` TGIDs.
    pub map_pages_calls: u64,
}

/// High-rate or anomalous flow sample pushed over BPF RingBuf (`FLOW_EVENTS`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(serde::Serialize, serde::Deserialize))]
pub struct FlowSampleEvent {
    pub ifindex: u32,
    pub src_ipv4_be: u32,
    pub dst_ipv4_be: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub flags: u8,
    pub pkt_len: u32,
    pub ktime_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtaxTrafficClass {
    /// Gateway ARP / DHCP / DNS (`10.64.0.1`)
    WorkerGateway,
    /// Worker-local `[[cluster.host_services]]` (`10.64.255.0/24` or `169.254.0.0/16`)
    HostService,
    /// East-west traffic within Virtax's default `10.64.0.0/10` machine block
    ClusterEastWest,
    /// Billable / quota-governed external internet egress
    ExternalEgress,
}

/// Classifies an IPv4 destination address (in host byte order, e.g. `0x0a40_0001` for `10.64.0.1`)
/// according to Virtax `0.1.19` machine-network semantics (`docs.virtax.dev/internals/machine-network`).
#[inline(always)]
pub const fn classify_virtax_dst_ipv4(dst_host_order: u32) -> VirtaxTrafficClass {
    // 10.64.0.1 default worker gateway
    if dst_host_order == 0x0A40_0001 {
        return VirtaxTrafficClass::WorkerGateway;
    }
    // 169.254.0.0/16 link-local (dropped unless a HostService owns it, e.g. 169.254.169.254)
    if (dst_host_order & 0xFFFF_0000) == 0xA9FE_0000 {
        return VirtaxTrafficClass::HostService;
    }
    // 10.64.255.0/24 dedicated HostService block (e.g. 10.64.255.200 / 10.64.255.210)
    if (dst_host_order & 0xFFFF_FF00) == 0x0A40_FF00 {
        return VirtaxTrafficClass::HostService;
    }
    // 10.64.0.0/10 Virtax machine address space (10.64.0.0 .. 10.127.255.255)
    if (dst_host_order & 0xFFC0_0000) == 0x0A40_0000 {
        return VirtaxTrafficClass::ClusterEastWest;
    }
    VirtaxTrafficClass::ExternalEgress
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn classifies_virtax_dataplane_destinations_accurately() {
        assert_eq!(
            classify_virtax_dst_ipv4(u32::from(Ipv4Addr::new(10, 64, 0, 1))),
            VirtaxTrafficClass::WorkerGateway
        );
        assert_eq!(
            classify_virtax_dst_ipv4(u32::from(Ipv4Addr::new(10, 64, 255, 210))),
            VirtaxTrafficClass::HostService
        );
        assert_eq!(
            classify_virtax_dst_ipv4(u32::from(Ipv4Addr::new(169, 254, 169, 254))),
            VirtaxTrafficClass::HostService
        );
        assert_eq!(
            classify_virtax_dst_ipv4(u32::from(Ipv4Addr::new(10, 64, 0, 12))),
            VirtaxTrafficClass::ClusterEastWest
        );
        assert_eq!(
            classify_virtax_dst_ipv4(u32::from(Ipv4Addr::new(1, 1, 1, 1))),
            VirtaxTrafficClass::ExternalEgress
        );
    }

    #[test]
    fn bpf_map_struct_layouts_match_c_ebpf_abi() {
        assert_eq!(core::mem::size_of::<TapFlowCounters>(), 72);
        assert_eq!(core::mem::size_of::<VmmCowFaultCounters>(), 24);
    }
}
