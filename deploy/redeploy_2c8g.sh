#!/usr/bin/env bash
# VirtaxPulse 1-Command Redeploy for Fresh Ubuntu 24.04 VX1 2C8G Host (Plan A — Jan 2 Judging Bring-Up)
# Usage:
#   ./deploy/redeploy_2c8g.sh <NEW_IPV4>
# Requires:
#   - Passwordless SSH root@<NEW_IPV4>
#   - Local .redeploy-bundle/virtax-pulse-runtime-0.2.0.tar.gz (created from live v0.2.0 cluster)
#   - Local .bin/virtax-install (official Virtax 0.1.19 installer)
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <NEW_IPV4>" >&2
  exit 1
fi

NEW_IP="$1"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUNDLE="$ROOT/.redeploy-bundle/virtax-pulse-runtime-0.2.0.tar.gz"
ACTION_PIN="${PULSE_ACTION_PIN:-virtax-0119}"

if [ ! -f "$BUNDLE" ]; then
  echo "Missing runtime bundle: $BUNDLE" >&2
  exit 1
fi
if [ ! -x "$ROOT/.bin/virtax-install" ]; then
  echo "Missing installer: $ROOT/.bin/virtax-install" >&2
  exit 1
fi

echo "[1/5] Preparing remote host root@${NEW_IP} (kernel, ufw, /etc/hosts, bundle)..."
scp -o BatchMode=yes "$BUNDLE" "root@${NEW_IP}:/tmp/virtax-pulse-runtime-0.2.0.tar.gz"

OUTSIDE_NIC="$(ssh -o BatchMode=yes "root@${NEW_IP}" 'bash -lc "
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# Extract pre-compiled musl binaries, eBPF objects, OCI :0.2.0 registry, console, and systemd units
tar -C / -xzf /tmp/virtax-pulse-runtime-0.2.0.tar.gz
rm -f /tmp/virtax-pulse-runtime-0.2.0.tar.gz

# Trust local OCI registry CA & hostname
grep -q \"registry.pulse.internal\" /etc/hosts || echo \"127.0.0.1 registry.pulse.internal\" >> /etc/hosts
update-ca-certificates >/dev/null 2>&1 || true

# Configure firewall rules matching Virtax 0.1.19 + console port 8088
if command -v ufw >/dev/null 2>&1; then
  for p in 22/tcp 80/tcp 443/tcp 7400/tcp 8088/tcp 30000:32767/tcp 30000:32767/udp; do
    ufw allow \$p >/dev/null 2>&1 || true
  done
  ufw allow in on vx-ing >/dev/null 2>&1 || true
  ufw allow from 10.64.0.0/10 >/dev/null 2>&1 || true
  ufw route allow in on vx-ing >/dev/null 2>&1 || true
  ufw route allow out on vx-ing >/dev/null 2>&1 || true
  ufw route allow from 10.64.0.0/10 >/dev/null 2>&1 || true
  ufw route allow to 10.64.0.0/10 >/dev/null 2>&1 || true
fi

# Start local HTTPS OCI registry immediately so virtax-worker can pull :0.2.0
systemctl daemon-reload
systemctl enable --now virtax-pulse-registry.service

# Ensure Linux >= 6.17 (Ubuntu 24.04 HWE 7.0) with headers & BTF for CO-RE eBPF + virtax_host.ko
KVER=\$(uname -r)
if [ \"\$(printf \"%s\n\" \"6.17\" \"\$KVER\" | sort -V | head -n1)\" != \"6.17\" ]; then
  apt-get update -qq
  apt-get install -y -qq linux-generic-hwe-24.04 linux-tools-generic-hwe-24.04 clang-18 >/dev/null
  echo \"NEED_REBOOT\" >&2
fi

ip route show default | awk \"{print \\\$5; exit}\"
"')" || {
  echo "Rebooting root@${NEW_IP} into newly installed HWE kernel — wait ~45s and re-run $0 $NEW_IP" >&2
  ssh -o BatchMode=yes "root@${NEW_IP}" 'reboot' || true
  exit 0
}

echo "Detected outside NIC: ${OUTSIDE_NIC}"
SYNC_TOKEN="$(openssl rand -hex 24)"

echo "[2/5] Generating cluster.toml (40GiB sparse pool for 2C8G VX1)..."
cat > "$ROOT/cluster.toml" << EOF
[release]
url = "https://storage.googleapis.com/virtax-releases"
version = "0.1.19"

[cluster]
ssh = "root@${NEW_IP}"
at = "${NEW_IP}"
name_servers = ["1.1.1.1", "8.8.8.8"]

[[cluster.ranges]]
name = "ports"
use = "ports"
blocks = ["${NEW_IP}/32"]
only = [{ from = 30000, to = 32767 }]

[[cluster.ranges]]
name = "hosts"
use = "hosts"
blocks = ["${NEW_IP}/32"]

[cluster.worker]
outside = "${OUTSIDE_NIC}"
overcommit = 3.0

[[cluster.host_services]]
name = "vx-pulse-host"
at = "10.64.255.210"
image = "registry.pulse.internal:5443/virtax-pulse/host-svc:0.2.0"
command = ["/bin/pulse-host-svc"]
config = { currency = "credits", soft_egress_mib = 32, hard_limit_units = 12.0, sync_token = "${SYNC_TOKEN}" }

[[cluster.guest_services]]
name = "vx-pulse-guest"
image = "registry.pulse.internal:5443/virtax-pulse/guest-svc:0.2.0"
command = ["/bin/pulse-guest-svc"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
keeps = "/var/lib/virtax-pulse"

[[control]]
name = "ctl-0"

[[worker]]
name = "worker-0"

[worker.storage.pools.local]
file = "/var/lib/virtax/pool.img"
size = "40GiB"

[[ingress]]
name = "ingress-0"
addresses = ["${NEW_IP}"]
EOF

echo "[3/5] Running virtax-install up cluster.toml..."
rm -rf "$ROOT/.virtax-state"
"$ROOT/.bin/virtax-install" up "$ROOT/cluster.toml"
API_KEY="$(tr -d '\r\n' < "$ROOT/.virtax-state/api-key")"

echo "[4/5] Writing console.env, TLS cert for ${NEW_IP}:8088, and starting eBPF/agent/console..."
ssh -o BatchMode=yes "root@${NEW_IP}" "bash -lc '
set -euo pipefail
mkdir -p /etc/virtax-pulse
cat > /etc/virtax-pulse/console.env << ENVEOF
VIRTAX_API=${NEW_IP}
PULSE_SYNC_TOKEN=${SYNC_TOKEN}
PULSE_ACTION_PIN=${ACTION_PIN}
VIRTAX_API_KEY=${API_KEY}
ENVEOF
chmod 600 /etc/virtax-pulse/console.env

SAN_DNS=\$(echo \"${NEW_IP}\" | tr \".\" \"-\").sslip.io
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -keyout /etc/virtax-pulse/console.key -out /etc/virtax-pulse/console.crt \
  -subj \"/CN=${NEW_IP}\" -addext \"subjectAltName=IP:${NEW_IP},DNS:\${SAN_DNS}\" >/dev/null 2>&1
chmod 600 /etc/virtax-pulse/console.key
chmod 644 /etc/virtax-pulse/console.crt

chmod +x /opt/virtax-pulse/ebpf/reload_ebpf.sh
systemctl enable --now virtax-pulse-ebpf.service virtax-pulse-agent.service virtax-pulse-console.service
'"

echo "[5/5] Seeding live 9-VM CoW tree via live-bench --keep-live & verifying HTTP+HTTPS..."
VIRTAX_API="${NEW_IP}" VIRTAX_API_KEY="${API_KEY}" VIRTAX_SSH_HOST="root@${NEW_IP}" \
  PULSE_SYNC_TOKEN="${SYNC_TOKEN}" \
  node "$ROOT/packages/pulse-sdk/dist-test/src/cli.js" live-bench --keep-live > "$ROOT/BENCHMARK_LIVE_RESULTS.json"
scp -o BatchMode=yes "$ROOT/BENCHMARK_LIVE_RESULTS.json" "root@${NEW_IP}:/opt/virtax-pulse/BENCHMARK_LIVE_RESULTS.json"

curl -fsS "http://${NEW_IP}:8088/api/health" && echo ""
curl -kfsS "https://${NEW_IP}:8088/api/health" && echo ""
curl -kfsS "https://${NEW_IP}:8088/api/live" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("LIVE OK:", "synthetic=", d["synthetic"], "degraded=", d["degraded"], "machines=", len(d["machines"]))'
echo "REDEPLOY COMPLETE! Remember to update Demo URL on https://virtax.dev/hackathon/submit/ to https://${NEW_IP}:8088/ before 2027-01-03 06:59 CST."
