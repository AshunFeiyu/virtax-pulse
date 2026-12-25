// SPDX-License-Identifier: GPL-2.0-only
// VirtaxPulse CO-RE BTF eBPF Dataplane & `virtax_host.ko` CoW Memory Probe
//
// Target: Linux >= 6.17 (verified live on 7.0.0-56-generic x86_64 + virtax_host.ko ABI 2)
// Hooks:
//   1. kprobe/virtax_memory_mkwrite   -> Exact 4 KiB CoW write-fault splits per virtax-vmm TGID
//   2. kprobe/virtax_memory_fault     -> CoW demand faults resolved by virtax_host.ko
//   3. kprobe/virtax_memory_map_pages -> Shared read-only Point layer bulk mappings
//   4. tc/pulse_tap_tx & pulse_tap_rx -> Non-intrusive TC_ACT_PIPE tap packet/egress classifier

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TC_ACT_PIPE 3
#define ETH_P_IP    0x0800
#define IPPROTO_TCP 6

struct tap_flow_counters {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 tx_packets;
    __u64 tx_bytes;
    __u64 external_egress_packets;
    __u64 external_egress_bytes;
    __u64 host_service_packets;
    __u64 east_west_bytes;
    __u64 tcp_syn_packets;
};

struct vmm_cow_fault_counters {
    __u64 mkwrite_cow_splits;
    __u64 memory_faults;
    __u64 map_pages_calls;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32); // tap ifindex
    __type(value, struct tap_flow_counters);
} tap_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2048);
    __type(key, __u32); // virtax-vmm userspace TGID
    __type(value, struct vmm_cow_fault_counters);
} vmm_cow_counters SEC(".maps");

static __always_inline struct vmm_cow_fault_counters *get_or_init_vmm(__u32 tgid)
{
    struct vmm_cow_fault_counters *val = bpf_map_lookup_elem(&vmm_cow_counters, &tgid);
    if (!val) {
        struct vmm_cow_fault_counters zero = {};
        bpf_map_update_elem(&vmm_cow_counters, &tgid, &zero, BPF_NOEXIST);
        val = bpf_map_lookup_elem(&vmm_cow_counters, &tgid);
    }
    return val;
}

SEC("kprobe/virtax_memory_mkwrite")
int pulse_virtax_mkwrite(struct pt_regs *ctx)
{
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct vmm_cow_fault_counters *val = get_or_init_vmm(tgid);
    if (val)
        __sync_fetch_and_add(&val->mkwrite_cow_splits, 1);
    return 0;
}

SEC("kprobe/virtax_memory_fault")
int pulse_virtax_fault(struct pt_regs *ctx)
{
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct vmm_cow_fault_counters *val = get_or_init_vmm(tgid);
    if (val)
        __sync_fetch_and_add(&val->memory_faults, 1);
    return 0;
}

SEC("kprobe/virtax_memory_map_pages")
int pulse_virtax_map_pages(struct pt_regs *ctx)
{
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct vmm_cow_fault_counters *val = get_or_init_vmm(tgid);
    if (val)
        __sync_fetch_and_add(&val->map_pages_calls, 1);
    return 0;
}

static __always_inline int classify_and_count(struct __sk_buff *skb, bool is_vm_tx)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    __u32 ifindex = skb->ifindex;
    __u64 pkt_len = skb->len;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_PIPE;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return TC_ACT_PIPE;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return TC_ACT_PIPE;

    struct tap_flow_counters *cnt = bpf_map_lookup_elem(&tap_counters, &ifindex);
    if (!cnt) {
        struct tap_flow_counters zero = {};
        bpf_map_update_elem(&tap_counters, &ifindex, &zero, BPF_NOEXIST);
        cnt = bpf_map_lookup_elem(&tap_counters, &ifindex);
        if (!cnt)
            return TC_ACT_PIPE;
    }

    if (is_vm_tx) {
        __sync_fetch_and_add(&cnt->tx_packets, 1);
        __sync_fetch_and_add(&cnt->tx_bytes, pkt_len);

        __u32 dst = bpf_ntohl(iph->daddr);
        if (dst == 0x0A400001U) {
            // 10.64.0.1 worker gateway DNS/ARP/DHCP
        } else if ((dst & 0xFFFF0000U) == 0xA9FE0000U || (dst & 0xFFFFFF00U) == 0x0A40FF00U) {
            __sync_fetch_and_add(&cnt->host_service_packets, 1);
        } else if ((dst & 0xFFC00000U) == 0x0A400000U) {
            __sync_fetch_and_add(&cnt->east_west_bytes, pkt_len);
        } else {
            __sync_fetch_and_add(&cnt->external_egress_packets, 1);
            __sync_fetch_and_add(&cnt->external_egress_bytes, pkt_len);
        }

        if (iph->protocol == IPPROTO_TCP) {
            __u32 ihl = (__u32)iph->ihl * 4;
            if (ihl >= sizeof(*iph)) {
                struct tcphdr *tcph = (void *)iph + ihl;
                if ((void *)(tcph + 1) <= data_end) {
                    if (tcph->syn && !tcph->ack)
                        __sync_fetch_and_add(&cnt->tcp_syn_packets, 1);
                }
            }
        }
    } else {
        __sync_fetch_and_add(&cnt->rx_packets, 1);
        __sync_fetch_and_add(&cnt->rx_bytes, pkt_len);
    }

    return TC_ACT_PIPE;
}

SEC("tc")
int pulse_tap_tx(struct __sk_buff *skb)
{
    return classify_and_count(skb, true);
}

SEC("tc")
int pulse_tap_rx(struct __sk_buff *skb)
{
    return classify_and_count(skb, false);
}

char LICENSE[] SEC("license") = "GPL";
