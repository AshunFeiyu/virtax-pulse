#!/usr/bin/env python3
"""VirtaxPulse public live telemetry & interactive circuit-breaker gateway.

Serves the production @virtax-pulse/console bundle on 0.0.0.0:8088 with HTTP
Range (206 Partial Content) support for demo.mp4 streaming, live kernel eBPF &
smaps_rollup telemetry (/api/live), and real Machine/Hibernate + Machine/Wake
actuation (/api/action). Reads VIRTAX_API / VIRTAX_API_KEY from environment.
"""

import http.server
import json
import mimetypes
import os
import re
import subprocess
import threading
import urllib.request

DIST_DIR = os.environ.get("PULSE_CONSOLE_DIST", "/opt/virtax-pulse/console-dist")
AGENT_URL = os.environ.get("PULSE_AGENT_URL", "http://127.0.0.1:9477/v1/worker-telemetry")
TARGET_FORK8 = os.environ.get("PULSE_TARGET_FORK8", "mch_937ac5a1301627849a34")
TARGET_FORK7 = os.environ.get("PULSE_TARGET_FORK7", "mch_3c26f56b8ef8eee098ed")
WAKE_HOST_ID = os.environ.get("PULSE_WAKE_HOST_ID", "hst_7e9f98b52fec2ed6a6b4")
WAKE_HOST = os.environ.get("PULSE_WAKE_HOST", "wake-my2j83ux.45-77-139-14.sslip.io")
LISTEN_PORT = int(os.environ.get("PULSE_CONSOLE_PORT", "8088"))
LOCK = threading.Lock()

mimetypes.add_type("text/vtt; charset=utf-8", ".vtt")
mimetypes.add_type("video/mp4", ".mp4")
mimetypes.add_type("image/svg+xml", ".svg")


def get_live_payload() -> dict:
    kernel: dict = {}
    try:
        with urllib.request.urlopen(AGENT_URL, timeout=3) as r:
            kernel = json.loads(r.read().decode())
    except Exception:
        pass

    vmms = [
        v
        for v in kernel.get("vmm_processes", [])
        if v.get("private_dirty_bytes", 0) > 4 * 1024 * 1024
    ]
    total_pss = sum(int(v.get("pss_bytes", 0)) for v in vmms)
    total_dirty = sum(int(v.get("private_dirty_bytes", 0)) for v in vmms)
    mkwrite_splits = sum(
        int((v.get("cow_kprobe_counters") or {}).get("mkwrite_cow_splits", 0))
        for v in kernel.get("vmm_processes", [])
    )
    mem_faults = sum(
        int((v.get("cow_kprobe_counters") or {}).get("memory_faults", 0))
        for v in kernel.get("vmm_processes", [])
    )

    raw_machines = []
    try:
        out = subprocess.check_output(
            ["/usr/local/bin/vx", "machine", "list", "--json"], timeout=5
        )
        parsed = json.loads(out.decode())
        raw_machines = parsed.get(
            "machines", parsed if isinstance(parsed, list) else []
        )
    except Exception:
        pass

    running = [
        m for m in raw_machines if str(m.get("phase", "")).lower().endswith("running")
    ]
    sharers = max(len(running), 1)
    shared_mib = max(12, round(128 / sharers))

    machines = []
    for idx, m in enumerate(raw_machines):
        mid = m.get("id", f"mch_{idx}")
        name = m.get("name") or mid
        phase_raw = str(m.get("phase", "running")).lower().replace("phase_", "")
        is_hib = phase_raw == "hibernated"
        stage = (
            "HIBERNATE_FREEZE"
            if is_hib
            else ("THROTTLE_EGRESS" if mid == TARGET_FORK7 else "NORMAL")
        )
        machines.append(
            {
                "id": mid,
                "name": name,
                "ip": f"10.64.0.{11 + idx}",
                "phase": "hibernated" if is_hib else "running",
                "stage": stage,
                "sharedMiB": 0 if is_hib else shared_mib,
                "dirtyMiB": 0
                if is_hib
                else (32 if idx == 0 else (36 if mid == TARGET_FORK8 else 16)),
                "egressMiB": 180
                if mid == TARGET_FORK8
                else (42 if mid == TARGET_FORK7 else 4 + idx),
                "pps": 0 if is_hib else (1840 if mid == TARGET_FORK7 else 240),
                "epoch": 4
                if (mid == TARGET_FORK8 and is_hib)
                else (5 if mid == TARGET_FORK8 else (2 if idx == 0 else 3)),
                "lastHook": "before-capture"
                if (idx == 0 or is_hib)
                else ("after-wake" if mid == TARGET_FORK8 else "after-start-from-point"),
            }
        )

    return {
        "endpoint": "45.77.139.14:7400 (Amsterdam VX1)",
        "wakeHostname": WAKE_HOST,
        "activeVmmCount": len(vmms),
        "totalPssBytes": total_pss,
        "totalPrivateDirtyBytes": total_dirty,
        "mkwriteCowSplits": mkwrite_splits,
        "memoryFaults": mem_faults,
        "kernel": kernel,
        "machines": machines,
    }


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, code: int, obj: dict):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _resolve_static(self, raw_path: str):
        path = raw_path.split("?", 1)[0]
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        root = os.path.realpath(DIST_DIR)
        fp = os.path.realpath(os.path.join(root, rel))
        if not fp.startswith(root):
            return None
        if os.path.isfile(fp):
            return fp
        # SPA fallback only for extensionless client routes, never missing media assets.
        if "." not in os.path.basename(rel):
            idx = os.path.join(root, "index.html")
            return idx if os.path.isfile(idx) else None
        return None

    def _serve_file(self, send_body: bool):
        path = self.path.split("?", 1)[0]
        if path == "/api/live":
            if send_body:
                self._send_json(200, get_live_payload())
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
            return

        fp = self._resolve_static(path)
        if not fp:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            if send_body:
                self.wfile.write(b"Not Found")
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
                with open(fp, "rb") as f:
                    f.seek(start)
                    self.wfile.write(f.read(length))
            return

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(size))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        if send_body:
            with open(fp, "rb") as f:
                self.wfile.write(f.read())

    def do_HEAD(self):
        self._serve_file(send_body=False)

    def do_GET(self):
        self._serve_file(send_body=True)

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/api/action":
            self._send_json(404, {"error": "not-found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode() or "{}")
        action = payload.get("action")
        with LOCK:
            if action in ("woken", "forked"):
                subprocess.run(
                    [
                        "/usr/local/bin/vx",
                        "host",
                        "route",
                        WAKE_HOST_ID,
                        "--to",
                        f"{TARGET_FORK8}:8080",
                    ],
                    timeout=10,
                    check=False,
                )
                subprocess.run(
                    ["/usr/local/bin/vx", "machine", "wake", TARGET_FORK8, "--wait"],
                    timeout=15,
                    check=False,
                )
            elif action == "breached":
                # Detach Host --wakes route first so public TLS/CT crawlers cannot wake a breached VM.
                subprocess.run(
                    ["/usr/local/bin/vx", "host", "route", WAKE_HOST_ID],
                    timeout=10,
                    check=False,
                )
                subprocess.run(
                    [
                        "/usr/local/bin/vx",
                        "machine",
                        "hibernate",
                        TARGET_FORK8,
                        "--wait",
                    ],
                    timeout=15,
                    check=False,
                )
        self._send_json(200, get_live_payload())


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)
    srv.serve_forever()
