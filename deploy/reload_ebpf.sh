#!/usr/bin/env bash
set -euo pipefail

OBJ="/opt/virtax-pulse/ebpf/pulse_ebpf.bpf.o"
PIN_DIR="/sys/fs/bpf/virtax-pulse"

# 1. Wipe old pins FIRST so pulse-agent cannot re-attach while we detach tcx observers
rm -rf "$PIN_DIR"

# 2. Detach ONLY our pulse_tap_* tcx observers via libbpf.so.1 bpf_prog_detach2(prog_fd, ifindex, attach_type)
#    (never touching Virtax's at_the_machine bpf_link on tcx/ingress).
python3 - << 'PY'
import ctypes, json, os, subprocess

libbpf = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libbpf.so.1", use_errno=True)
libbpf.bpf_prog_get_fd_by_id.argtypes = [ctypes.c_uint32]
libbpf.bpf_prog_get_fd_by_id.restype = ctypes.c_int
libbpf.bpf_prog_detach2.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
libbpf.bpf_prog_detach2.restype = ctypes.c_int

BPF_TCX_INGRESS = 46
BPF_TCX_EGRESS = 47

data = json.loads(subprocess.check_output(["bpftool", "-j", "net", "show"], text=True))
for entry in data:
    for item in entry.get("tc", []):
        dev = str(item.get("devname", ""))
        ifindex = item.get("ifindex")
        name = str(item.get("name", ""))
        kind = str(item.get("kind", ""))
        prog_id = item.get("prog_id")
        if dev.startswith("virtax-x") and name.startswith("pulse_tap_") and prog_id and ifindex:
            atype = BPF_TCX_INGRESS if kind == "tcx/ingress" else (BPF_TCX_EGRESS if kind == "tcx/egress" else 0)
            if atype:
                fd = libbpf.bpf_prog_get_fd_by_id(int(prog_id))
                if fd >= 0:
                    rc = libbpf.bpf_prog_detach2(fd, int(ifindex), atype)
                    os.close(fd)
                    if rc != 0:
                        raise RuntimeError(f"bpf_prog_detach2 failed on {dev} prog_id={prog_id}: rc={rc} errno={ctypes.get_errno()}")
PY

# Clean any legacy clsact filters left by v0.1.0
if [ -d /sys/class/net ]; then
  for devpath in /sys/class/net/virtax-x*; do
    [ -e "$devpath" ] || continue
    dev="$(basename "$devpath")"
    tc qdisc del dev "$dev" clsact 2>/dev/null || true
  done
fi

# 3. Recreate pin dir and load all 5 programs + 2 maps once (kprobes autoattach via SEC("kprobe/..."))
mkdir -p "$PIN_DIR"
bpftool prog loadall "$OBJ" "$PIN_DIR" pinmaps "$PIN_DIR" autoattach

# 4. Prepend tcx observers ahead of Virtax's at_the_machine tcx/ingress redirector
for devpath in /sys/class/net/virtax-x*; do
  [ -e "$devpath" ] || continue
  dev="$(basename "$devpath")"
  bpftool net attach tcx_ingress pinned "$PIN_DIR/pulse_tap_tx" dev "$dev" prepend
  bpftool net attach tcx_egress pinned "$PIN_DIR/pulse_tap_rx" dev "$dev" prepend
done

echo "Loaded VirtaxPulse eBPF programs (expected 5 unique):"
bpftool prog show | grep -E "pulse_" || true
