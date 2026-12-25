#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_PIPE,
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns},
    macros::{classifier, kprobe, map},
    maps::{HashMap, PerCpuHashMap, RingBuf},
    programs::{ProbeContext, TcContext},
};
use pulse_ebpf_common::{
    classify_virtax_dst_ipv4, FlowSampleEvent, TapFlowCounters, VirtaxTrafficClass,
    VmmCowFaultCounters,
};

const ETH_P_IP: u16 = 0x0800;
const ETH_HDR_LEN: usize = 14;
const IPV4_MIN_LEN: usize = 20;
const IPPROTO_TCP: u8 = 6;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

#[map]
static TAP_COUNTERS: PerCpuHashMap<u32, TapFlowCounters> =
    PerCpuHashMap::with_max_entries(4096, 0);

/// Keyed by `virtax-vmm` userspace TGID (`pid` in userspace `/proc/<pid>`), counting
/// exact CoW dirty page splits and shared `Point` page faults inside `virtax_host.ko`!
#[map]
static VMM_COW_COUNTERS: HashMap<u32, VmmCowFaultCounters> =
    HashMap::with_max_entries(2048, 0);

#[map]
static FLOW_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Fires inside `virtax_host.ko` whenever a running microVM writes to a read-only CoW
/// `Point` page, breaking sharing and allocating an exclusive 4 KiB dirty page!
#[kprobe]
pub fn pulse_virtax_mkwrite(_ctx: ProbeContext) -> u32 {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let mut cur = match unsafe { VMM_COW_COUNTERS.get(&tgid) } {
        Some(v) => *v,
        None => VmmCowFaultCounters::default(),
    };
    cur.mkwrite_cow_splits = cur.mkwrite_cow_splits.saturating_add(1);
    let _ = VMM_COW_COUNTERS.insert(&tgid, &cur, 0);
    0
}

/// Fires inside `virtax_host.ko` on guest memory page faults (`virtax_memory_fault`).
#[kprobe]
pub fn pulse_virtax_fault(_ctx: ProbeContext) -> u32 {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let mut cur = match unsafe { VMM_COW_COUNTERS.get(&tgid) } {
        Some(v) => *v,
        None => VmmCowFaultCounters::default(),
    };
    cur.memory_faults = cur.memory_faults.saturating_add(1);
    let _ = VMM_COW_COUNTERS.insert(&tgid, &cur, 0);
    0
}

/// Fires inside `virtax_host.ko` when mapping shared `Point` memory pages (`virtax_memory_map_pages`).
#[kprobe]
pub fn pulse_virtax_map_pages(_ctx: ProbeContext) -> u32 {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let mut cur = match unsafe { VMM_COW_COUNTERS.get(&tgid) } {
        Some(v) => *v,
        None => VmmCowFaultCounters::default(),
    };
    cur.map_pages_calls = cur.map_pages_calls.saturating_add(1);
    let _ = VMM_COW_COUNTERS.insert(&tgid, &cur, 0);
    0
}

#[inline(always)]
fn ptr_at<T>(ctx: &TcContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

/// Non-intrusive Virtax tap egress observer (from VM into worker tap).
/// Always returns `TC_ACT_PIPE` so Virtax's pinned `/sys/fs/bpf/virtax-net` program
/// and `node-guard` remain 100% authoritative for packet routing and security drops.
#[classifier]
pub fn pulse_tap_tx(ctx: TcContext) -> i32 {
    let _ = observe_packet(&ctx, true);
    TC_ACT_PIPE
}

/// Non-intrusive Virtax tap ingress observer (from worker tap into VM).
#[classifier]
pub fn pulse_tap_rx(ctx: TcContext) -> i32 {
    let _ = observe_packet(&ctx, false);
    TC_ACT_PIPE
}

#[inline(always)]
fn observe_packet(ctx: &TcContext, is_vm_tx: bool) -> Result<(), ()> {
    let ifindex = unsafe { (*ctx.skb.skb).ifindex };
    let pkt_len = ctx.len() as u64;

    let eth_proto_be = unsafe { *ptr_at::<u16>(ctx, 12)? };
    if u16::from_be(eth_proto_be) != ETH_P_IP {
        return Ok(());
    }

    let ver_ihl = unsafe { *ptr_at::<u8>(ctx, ETH_HDR_LEN)? };
    let ihl_bytes = ((ver_ihl & 0x0F) as usize) * 4;
    if ihl_bytes < IPV4_MIN_LEN {
        return Ok(());
    }

    let proto = unsafe { *ptr_at::<u8>(ctx, ETH_HDR_LEN + 9)? };
    let src_be = unsafe { *ptr_at::<u32>(ctx, ETH_HDR_LEN + 12)? };
    let dst_be = unsafe { *ptr_at::<u32>(ctx, ETH_HDR_LEN + 16)? };
    let dst_host = u32::from_be(dst_be);

    let mut is_pure_syn = false;
    let mut dst_port_host: u16 = 0;
    if proto == IPPROTO_TCP {
        if let (Ok(dp_ptr), Ok(flags_ptr)) = (
            ptr_at::<u16>(ctx, ETH_HDR_LEN + ihl_bytes + 2),
            ptr_at::<u8>(ctx, ETH_HDR_LEN + ihl_bytes + 13),
        ) {
            dst_port_host = u16::from_be(unsafe { *dp_ptr });
            let flags = unsafe { *flags_ptr };
            is_pure_syn = (flags & TCP_FLAG_SYN != 0) && (flags & TCP_FLAG_ACK == 0);
        }
    }

    let mut current = match unsafe { TAP_COUNTERS.get(&ifindex) } {
        Some(existing) => *existing,
        None => TapFlowCounters::default(),
    };

    if is_vm_tx {
        current.tx_packets = current.tx_packets.saturating_add(1);
        current.tx_bytes = current.tx_bytes.saturating_add(pkt_len);

        match classify_virtax_dst_ipv4(dst_host) {
            VirtaxTrafficClass::ExternalEgress => {
                current.external_egress_packets =
                    current.external_egress_packets.saturating_add(1);
                current.external_egress_bytes =
                    current.external_egress_bytes.saturating_add(pkt_len);
            }
            VirtaxTrafficClass::HostService => {
                current.host_service_packets = current.host_service_packets.saturating_add(1);
            }
            VirtaxTrafficClass::ClusterEastWest => {
                current.east_west_bytes = current.east_west_bytes.saturating_add(pkt_len);
            }
            VirtaxTrafficClass::WorkerGateway => {}
        }

        if is_pure_syn {
            current.tcp_syn_packets = current.tcp_syn_packets.saturating_add(1);
            // Sample every 64th outbound SYN into RingBuf for low-overhead burst audit
            if (current.tcp_syn_packets & 0x3F) == 1 {
                if let Some(mut entry) = FLOW_EVENTS.reserve::<FlowSampleEvent>(0) {
                    entry.write(FlowSampleEvent {
                        ifindex,
                        src_ipv4_be: src_be,
                        dst_ipv4_be: dst_be,
                        dst_port: dst_port_host,
                        proto,
                        flags: TCP_FLAG_SYN,
                        pkt_len: pkt_len as u32,
                        ktime_ns: unsafe { bpf_ktime_get_ns() },
                    });
                    entry.submit(0);
                }
            }
        }
    } else {
        current.rx_packets = current.rx_packets.saturating_add(1);
        current.rx_bytes = current.rx_bytes.saturating_add(pkt_len);
    }

    let _ = TAP_COUNTERS.insert(&ifindex, &current, 0);
    Ok(())
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
