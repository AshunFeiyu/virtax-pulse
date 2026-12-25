#!/usr/bin/env python3
"""VirtaxPulse hardened public live telemetry gateway (zero synthetic machine data).

Features:
- Joins live `vx machine list --json` + `pulse-agent` (`127.0.0.1:9477`) by real `guest_ipv4`
  (zero fabricated RAM/PPS/egress/epoch fields).
- Serves verified benchmark snapshots separately under `benchmarkSnapshot` so live telemetry
  and benchmark measurements are never conflated.
- Discovers `pulse-root`, `pulse-fork-*`, and `wake-*` Host dynamically from the cluster.
- 1.5s TTL payload cache + concurrency semaphore (32) + chunked 64 KiB MP4 streaming (HTTP 206).
- Hardened `POST /api/action`: `X-Pulse-Pin` auth, `4096` byte cap, `400 JSON` on bad payloads,
  `4s` global cooldown & `6/min` per-IP rate limit, unified lock across mutation & cache flush.
- Strict static serving (`os.path.commonpath`) and proper `404` JSON for unknown `/api/*` paths.
"""

import collections
import http.server
import json
import mimetypes
import os
import re
import socket
import socketserver
import ssl
import subprocess
import threading
import time
import urllib.request

DIST_DIR = os.environ.get("PULSE_CONSOLE_DIST", "/opt/virtax-pulse/console-dist")
AGENT_URL = os.environ.get("PULSE_AGENT_URL", "http://127.0.0.1:9477/v1/worker-telemetry")
BENCH_LIVE_PATH = os.environ.get("PULSE_BENCH_LIVE", "/opt/virtax-pulse/BENCHMARK_LIVE_RESULTS.json")
BENCH_OVH_PATH = os.environ.get("PULSE_BENCH_OVERHEAD", "/opt/virtax-pulse/BENCHMARK_OVERHEAD_RESULTS.json")
SYNC_TOKEN = os.environ.get("PULSE_SYNC_TOKEN", "")
ACTION_PIN = os.environ.get("PULSE_ACTION_PIN", "virtax-0119")
LISTEN_PORT = int(os.environ.get("PULSE_CONSOLE_PORT", "8088"))
TLS_CERT_PATH = os.environ.get("PULSE_TLS_CERT", "/etc/virtax-pulse/console.crt")
TLS_KEY_PATH = os.environ.get("PULSE_TLS_KEY", "/etc/virtax-pulse/console.key")

CACHE_TTL_SEC = 1.5
MAX_BODY_BYTES = 4096
GLOBAL_COOLDOWN_SEC = 4.0
RATE_LIMIT_PER_MIN = 6
CHUNK_BYTES = 65536

LOCK = threading.Lock()
REQ_SEM = threading.BoundedSemaphore(32)
_CACHE = {"ts": 0.0, "payload": None}
_LAST_ACTION_TS = 0.0
_IP_HITS: dict[str, collections.deque] = collections.defaultdict(collections.deque)

mimetypes.add_type("text/vtt; charset=utf-8", ".vtt")
mimetypes.add_type("video/mp4", ".mp4")
mimetypes.add_type("image/svg+xml", ".svg")


def _load_json_file(path: str):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _vx_json(args: list[str], timeout: float = 5.0):
    out = subprocess.check_output(["/usr/local/bin/vx", *args, "--json"], timeout=timeout)
    return json.loads(out.decode())


def _extract_primary_net(m: dict) -> tuple[str, bool]:
    for dev in (m.get("shape") or {}).get("devices") or []:
        if dev.get("kind") == "net":
            ip = str(dev.get("address") or "")
            egress = dev.get("egress")
            egress_locked = isinstance(egress, list) and len(egress) > 0 and all(
                str(r.get("action", "")).lower() == "deny" for r in egress if isinstance(r, dict)
            )
            return ip, egress_locked
    return "", False


def _sync_quotas_to_host_svc(machines: list[dict]):
    if not SYNC_TOKEN or not machines:
        return
    batch = [
        {
            "machine_id": m["id"],
            "stage": m["stage"],
            "shared_cow_memory_bytes": m["sharedBytes"],
            "exclusive_dirty_memory_bytes": m["privateBytes"],
            "external_egress_bytes": m["externalEgressBytes"],
            "cost_units": round(
                (m["pssBytes"] / (1024 ** 3)) * 1.2
                + (m["externalEgressBytes"] / (1024 ** 2)) * 0.08,
                4,
            ),
            "hard_limit_units": 12.0,
        }
        for m in machines
    ]
    try:
        req = urllib.request.Request(
            "http://10.64.255.210/v1/quotas/sync",
            data=json.dumps(batch).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {SYNC_TOKEN}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=1.5):
            pass
    except Exception:
        pass


def _build_live_payload() -> dict:
    degraded_reasons = []
    kernel: dict = {}
    try:
        with urllib.request.urlopen(AGENT_URL, timeout=3) as r:
            kernel = json.loads(r.read().decode())
    except Exception as exc:
        degraded_reasons.append(f"pulse-agent unreachable: {type(exc).__name__}")

    raw_machines = []
    try:
        parsed = _vx_json(["machine", "list"], timeout=5)
        raw_machines = parsed.get("machines", parsed if isinstance(parsed, list) else [])
    except Exception as exc:
        degraded_reasons.append(f"vx machine list failed: {type(exc).__name__}")

    raw_hosts = []
    try:
        hp = _vx_json(["host", "list"], timeout=5)
        raw_hosts = hp.get("hosts", hp if isinstance(hp, list) else [])
    except Exception:
        pass

    wake_host = ""
    wake_host_id = ""
    wake_host_routed = False
    for h in raw_hosts:
        hn = str(h.get("hostname", ""))
        if hn.startswith("wake-") or h.get("wakes"):
            wake_host = hn
            wake_host_id = str(h.get("id", ""))
            wake_host_routed = h.get("to") is not None
            break

    vmm_by_ip = {
        str(v["guest_ipv4"]): v
        for v in (kernel.get("vmm_processes") or [])
        if v.get("guest_ipv4")
    }
    tap_by_ip = {
        str(t["guest_ipv4"]): t
        for t in (kernel.get("tap_interfaces") or [])
        if t.get("guest_ipv4")
    }

    machines = []
    total_pss = 0
    total_private = 0
    total_private_dirty = 0
    total_mkwrite = 0
    total_faults = 0
    active_vmms = 0

    for m in raw_machines:
        mid = str(m.get("id", ""))
        name = str(m.get("name") or mid)
        phase_raw = str(m.get("phase", "")).lower().replace("phase_", "")
        is_hib = phase_raw == "hibernated"
        is_run = phase_raw == "running"
        ip, egress_locked = _extract_primary_net(m)
        labels = m.get("labels") or {}
        parent_point_id = labels.get("virtax-pulse/parent-point")

        vmm = vmm_by_ip.get(ip) if (ip and not is_hib) else None
        tap = tap_by_ip.get(ip) if (ip and not is_hib) else None
        cnt = (tap or {}).get("ebpf_counters") or {}
        cow = (vmm or {}).get("cow_kprobe_counters") or {}

        pss_b = int((vmm or {}).get("pss_bytes", 0)) if vmm else 0
        priv_b = int((vmm or {}).get("private_bytes", 0)) if vmm else 0
        priv_dirty_b = int((vmm or {}).get("private_dirty_bytes", 0)) if vmm else 0
        shared_b = int((vmm or {}).get("shared_amortized_pss_bytes", max(0, pss_b - priv_b))) if vmm else 0
        mkw = int(cow.get("mkwrite_cow_splits", 0))
        flts = int(cow.get("memory_faults", 0))

        if vmm:
            active_vmms += 1
            total_pss += pss_b
            total_private += priv_b
            total_private_dirty += priv_dirty_b
            total_mkwrite += mkw
            total_faults += flts

        stage = (
            "HIBERNATE_FREEZE"
            if is_hib
            else ("THROTTLE_EGRESS" if egress_locked else "NORMAL")
        )
        provisioned_bytes = int(((m.get("shape") or {}).get("memory")) or 536870912)

        machines.append(
            {
                "id": mid,
                "name": name,
                "ip": ip,
                "phase": "hibernated" if is_hib else ("running" if is_run else phase_raw),
                "stage": stage,
                "parentPointId": parent_point_id,
                "provisionedBytes": provisioned_bytes,
                "pssBytes": pss_b,
                "sharedBytes": shared_b,
                "privateBytes": priv_b,
                "privateDirtyBytes": priv_dirty_b,
                "mkwriteCalls": mkw,
                "memoryFaults": flts,
                "txBytes": int(cnt.get("tx_bytes", (tap or {}).get("tx_bytes", 0))),
                "rxBytes": int(cnt.get("rx_bytes", (tap or {}).get("rx_bytes", 0))),
                "externalEgressBytes": int(cnt.get("external_egress_bytes", 0)),
                "eastWestBytes": int(cnt.get("east_west_bytes", 0)),
                "hostServicePackets": int(cnt.get("host_service_packets", 0)),
                "tapAttached": bool((tap or {}).get("ebpf_attached", False)),
                "tapCountersPresent": (tap or {}).get("ebpf_counters") is not None,
                "cpuTimeNs": int((vmm or {}).get("cpu_time_ns", 0)),
            }
        )

    # Sort deterministically: root first, then fork-1..N
    machines.sort(key=lambda x: (0 if x["name"] == "pulse-root" else 1, x["name"]))

    threading.Thread(target=_sync_quotas_to_host_svc, args=(machines,), daemon=True).start()

    bench_live = _load_json_file(BENCH_LIVE_PATH)
    bench_ovh = _load_json_file(BENCH_OVH_PATH)

    return {
        "synthetic": False,
        "degraded": len(degraded_reasons) > 0,
        "degradedReasons": degraded_reasons,
        "timestampMs": int(time.time() * 1000),
        "endpoint": os.environ.get("VIRTAX_API", "45.77.139.14") + ":7400",
        "wakeHostname": wake_host,
        "wakeHostId": wake_host_id,
        "wakeHostRouted": wake_host_routed,
        "activeVmmCount": active_vmms,
        "totalPssBytes": total_pss,
        "totalPrivateBytes": total_private,
        "totalPrivateDirtyBytes": total_private_dirty,
        "mkwriteCowSplits": total_mkwrite,
        "memoryFaults": total_faults,
        "kernel": kernel,
        "machines": machines,
        "benchmarkSnapshot": {
            "live": bench_live,
            "overhead": bench_ovh,
        },
    }


def get_live_payload(force_refresh: bool = False) -> dict:
    with LOCK:
        now = time.monotonic()
        if (
            not force_refresh
            and _CACHE["payload"] is not None
            and (now - _CACHE["ts"]) < CACHE_TTL_SEC
        ):
            return _CACHE["payload"]
        payload = _build_live_payload()
        _CACHE["ts"] = now
        _CACHE["payload"] = payload
        return payload


def _discover_targets() -> tuple[str | None, str | None]:
    fork8_id = None
    wake_host_id = None
    try:
        mp = _vx_json(["machine", "list"], timeout=5)
        ms = mp.get("machines", mp if isinstance(mp, list) else [])
        for m in ms:
            if m.get("name") == "pulse-fork-8":
                fork8_id = str(m.get("id"))
                break
        if not fork8_id:
            forks = sorted([m for m in ms if str(m.get("name", "")).startswith("pulse-fork-")], key=lambda x: str(x.get("name")))
            if forks:
                fork8_id = str(forks[-1].get("id"))
    except Exception:
        pass
    try:
        hp = _vx_json(["host", "list"], timeout=5)
        hs = hp.get("hosts", hp if isinstance(hp, list) else [])
        for h in hs:
            if str(h.get("hostname", "")).startswith("wake-") or h.get("wakes"):
                wake_host_id = str(h.get("id"))
                break
    except Exception:
        pass
    return fork8_id, wake_host_id


class BoundedThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    ssl_ctx: ssl.SSLContext | None = None

    def process_request_thread(self, request, client_address):
        conn = request
        try:
            if self.ssl_ctx is not None:
                prev_timeout = conn.gettimeout()
                conn.settimeout(5.0)
                first = conn.recv(1, socket.MSG_PEEK)
                if first == b"\x16":
                    conn = self.ssl_ctx.wrap_socket(conn, server_side=True)
                conn.settimeout(prev_timeout)
            self.finish_request(conn, client_address)
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            self.shutdown_request(conn)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, code: int, obj: dict):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Pulse-Pin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, HEAD, OPTIONS")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _resolve_static(self, raw_path: str):
        path = raw_path.split("?", 1)[0]
        if path in ("", "/", "/index.html"):
            idx = os.path.join(os.path.realpath(DIST_DIR), "index.html")
            return idx if os.path.isfile(idx) else None
        if path.startswith("/api/"):
            return None
        rel = path.lstrip("/")
        root = os.path.realpath(DIST_DIR)
        fp = os.path.realpath(os.path.join(root, rel))
        if os.path.commonpath([root, fp]) != root:
            return None
        if os.path.isfile(fp):
            return fp
        return None

    def _stream_range(self, fp: str, start: int, length: int):
        with open(fp, "rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(CHUNK_BYTES, remaining))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except BrokenPipeError:
                    break
                remaining -= len(chunk)

    def _serve_request(self, send_body: bool):
        if not REQ_SEM.acquire(blocking=False):
            self._send_json(503, {"error": "server-busy"})
            return
        try:
            path = self.path.split("?", 1)[0]
            if path == "/api/health":
                if send_body:
                    self._send_json(200, {"ok": True, "service": "virtax-pulse-console"})
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.end_headers()
                return

            if path == "/api/live":
                payload = get_live_payload()
                code = 503 if payload.get("degraded") else 200
                if send_body:
                    self._send_json(code, payload)
                else:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.end_headers()
                return

            if path.startswith("/api/"):
                self._send_json(404, {"error": "not-found"})
                return

            fp = self._resolve_static(path)
            if not fp:
                self._send_json(404, {"error": "not-found"})
                return

            ctype = mimetypes.guess_type(fp)[0] or "application/octet-stream"
            size = os.path.getsize(fp)
            range_hdr = self.headers.get("Range", "")
            m = re.match(r"bytes=(\d+)-(\d*)", range_hdr)
            if m and size > 0:
                start = min(int(m.group(1)), size - 1)
                end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
                if end < start:
                    end = size - 1
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", ctype)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
                self.send_header("Content-Length", str(length))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                if send_body:
                    self._stream_range(fp, start, length)
                return

            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(size))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            if send_body:
                self._stream_range(fp, 0, size)
        finally:
            REQ_SEM.release()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Pulse-Pin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, HEAD, OPTIONS")
        self.end_headers()

    def do_HEAD(self):
        self._serve_request(send_body=False)

    def do_GET(self):
        self._serve_request(send_body=True)

    def do_POST(self):
        global _LAST_ACTION_TS
        if self.path.split("?", 1)[0] != "/api/action":
            self._send_json(404, {"error": "not-found"})
            return

        # 1. Verify Judge Action Pin header
        pin = self.headers.get("X-Pulse-Pin", "")
        if ACTION_PIN and pin != ACTION_PIN:
            self._send_json(401, {"error": "invalid-or-missing-pin"})
            return

        # 2. Enforce body size cap & parse JSON safely (400 JSON instead of dropping connection)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "invalid-content-length"})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "payload-too-large"})
            return
        try:
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw_body.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("expected JSON object")
        except Exception:
            self._send_json(400, {"error": "malformed-json"})
            return

        action = payload.get("action")
        if action not in ("forked", "breached", "woken"):
            self._send_json(400, {"error": "unsupported-action"})
            return

        # 3. Rate limit per client IP + global cooldown across mutations
        client_ip = self.client_address[0] if self.client_address else "unknown"
        now = time.monotonic()
        with LOCK:
            hits = _IP_HITS[client_ip]
            while hits and (now - hits[0]) > 60.0:
                hits.popleft()
            if len(hits) >= RATE_LIMIT_PER_MIN or (now - _LAST_ACTION_TS) < GLOBAL_COOLDOWN_SEC:
                self._send_json(429, {"error": "rate-limited", "retryAfterSec": 4})
                return
            hits.append(now)
            _LAST_ACTION_TS = now

            fork8_id, wake_host_id = _discover_targets()
            if not fork8_id:
                self._send_json(404, {"error": "target-machine-not-found"})
                return

            if action in ("woken", "forked"):
                if wake_host_id:
                    subprocess.run(
                        ["/usr/local/bin/vx", "host", "route", wake_host_id, "--to", f"{fork8_id}:8080"],
                        timeout=10,
                        check=False,
                    )
                subprocess.run(
                    ["/usr/local/bin/vx", "machine", "wake", fork8_id, "--wait"],
                    timeout=15,
                    check=False,
                )
            elif action == "breached":
                if wake_host_id:
                    subprocess.run(
                        ["/usr/local/bin/vx", "host", "route", wake_host_id],
                        timeout=10,
                        check=False,
                    )
                subprocess.run(
                    ["/usr/local/bin/vx", "machine", "hibernate", fork8_id, "--wait"],
                    timeout=15,
                    check=False,
                )

            fresh = _build_live_payload()
            _CACHE["ts"] = time.monotonic()
            _CACHE["payload"] = fresh

        self._send_json(200, fresh)


if __name__ == "__main__":
    srv = BoundedThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)
    if os.path.isfile(TLS_CERT_PATH) and os.path.isfile(TLS_KEY_PATH):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(TLS_CERT_PATH, TLS_KEY_PATH)
        srv.ssl_ctx = ctx
    srv.serve_forever()
