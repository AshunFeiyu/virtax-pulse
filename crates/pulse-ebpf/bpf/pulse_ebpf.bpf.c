// SPDX-License-Identifier: GPL-2.0-only
// VirtaxPulse CO-RE BTF eBPF Dataplane & `virtax_host.ko` CoW Memory Probe
//
// Single authoritative kernel dataplane (Linux >= 6.17; verified on 7.0.0-56-generic x86_64
// with virtax_host.ko ABI 2).
//
// Hooks:
//   1. kprobe/virtax_memory_mkwrite   -> `virtax_memory_mkwrite` calls filtered strictly to `virtax-vmm` TGIDs
//   2. kprobe/virtax_memory_fault     -> `virtax_memory_fault` calls filtered strictly to `virtax-vmm` TGIDs
//   3. kprobe/virtax_memory_map_pages -> `virtax_memory_map_pages` calls filtered strictly to `virtax-vmm` TGIDs
//   4. tcx/ingress (pulse_tap_tx)     -> Non-intrusive TCX_NEXT observer prepended ahead of Virtax `at_the_machine`
//   5. tcx/egress  (pulse_tap_rx)     -> Non-intrusive TCX_NEXT observer on traffic delivered into each guest tap
//
// Note on IP coverage:
//   Total packet & byte counters (`rx_packets`, `rx_bytes`, `tx_packets`, `tx_bytes`) count ALL
//   Ethernet frames (IPv4, IPv6, ARP). L3/L4 CIDR classification (`external_egress_*`,
//   `host_service_packets`, `east_west_bytes`, `tcp_syn_packets`) applies to IPv4 packets.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TCX_NEXT_ACTION (-1)
#define ETH_P_IP        0x0800
#define IPPROTO_TCP     6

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
    __u64 mkwrite_cow_splits; // virtax_memory_mkwrite kprobe calls on virtax-vmm TGIDs
    __u64 memory_faults;      // virtax_memory_fault kprobe calls on virtax-vmm TGIDs
    __u64 map_pages_calls;    // virtax_memory_map_pages kprobe calls on virtax-vmm TGIDs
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

// `virtax-vmm` runs multi-threaded with `tokio-rt-worker` child threads whose `task->comm`
// is `"tokio-rt-worker"`. Checking `task->group_leader->comm` ensures we attribute faults
// from all VMM worker threads while excluding unrelated host processes.
static __always_inline bool is_virtax_vmm_tgid(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return false;

    struct task_struct *leader = NULL;
    if (bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader) != 0 || !leader)
        return false;

    char comm[16] = {};
    if (bpf_probe_read_kernel_str(comm, sizeof(comm), &leader->comm) < 11)
        return false;

    return comm[0] == 'v' && comm[1] == 'i' && comm[2] == 'r' && comm[3] == 't' &&
           comm[4] == 'a' && comm[5] == 'x' && comm[6] == '-' && comm[7] == 'v' &&
           comm[8] == 'm' && comm[9] == 'm' && comm[10] == '\0';
}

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
    if (!is_virtax_vmm_tgid())
        return 0;
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct vmm_cow_fault_counters *val = get_or_init_vmm(tgid);
    if (val)
        __sync_fetch_and_add(&val->mkwrite_cow_splits, 1);
    return 0;
}

SEC("kprobe/virtax_memory_fault")
int pulse_virtax_fault(struct pt_regs *ctx)
{
    if (!is_virtax_vmm_tgid())
        return 0;
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct vmm_cow_fault_counters *val = get_or_init_vmm(tgid);
    if (val)
        __sync_fetch_and_add(&val->memory_faults, 1);
    return 0;
}

SEC("kprobe/virtax_memory_map_pages")
int pulse_virtax_map_pages(struct pt_regs *ctx)
{
    if (!is_virtax_vmm_tgid())
        return 0;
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

    struct tap_flow_counters *cnt = bpf_map_lookup_elem(&tap_counters, &ifindex);
    if (!cnt) {
        struct tap_flow_counters zero = {};
        bpf_map_update_elem(&tap_counters, &ifindex, &zero, BPF_NOEXIST);
        cnt = bpf_map_lookup_elem(&tap_counters, &ifindex);
        if (!cnt)
            return TCX_NEXT_ACTION;
    }

    // Count all Ethernet frames (IPv4, IPv6, ARP) before IPv4 CIDR inspection.
    if (is_vm_tx) {
        __sync_fetch_and_add(&cnt->tx_packets, 1);
        __sync_fetch_and_add(&cnt->tx_bytes, pkt_len);
    } else {
        __sync_fetch_and_add(&cnt->rx_packets, 1);
        __sync_fetch_and_add(&cnt->rx_bytes, pkt_len);
    }

    if (!is_vm_tx)
        return TCX_NEXT_ACTION;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TCX_NEXT_ACTION;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return TCX_NEXT_ACTION;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return TCX_NEXT_ACTION;

    __u32 dst = bpf_ntohl(iph->daddr);
    if (dst == 0x0A400001U) {
        // 10.64.0.1 worker gateway DNS/DHCP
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

    return TCX_NEXT_ACTION;
}

SEC("tcx/ingress")
int pulse_tap_tx(struct __sk_buff *skb)
{
    return classify_and_count(skb, true);
}

SEC("tcx/egress")
int pulse_tap_rx(struct __sk_buff *skb)
{
    return classify_and_count(skb, false);
}

char LICENSE[] SEC("license") = "GPL";
