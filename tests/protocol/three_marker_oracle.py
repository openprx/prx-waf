#!/usr/bin/env python3
"""Q06: 3-marker upstream & protocol parity oracle (HTTP/1.1, TLS-HTTP/2, HTTP/3).

Spawns three distinct local HTTP upstreams emitting unambiguous markers
(`UPSTREAM-A`, `UPSTREAM-B`, `UPSTREAM-C`) plus an incremental SSE stream
endpoint (`/sse`), and evaluates protocol requests strictly against:
- Exact HTTP status code
- Exact upstream marker body (distinguishing connected vs real business delivery)
- Expected WAF block status / rule attribution
- Explicit `NOT_EXECUTED` (non-zero exit code 2) when an HTTP/3 client is missing
  so missing protocol coverage is NEVER misreported as PASS.

Standard library only.
"""

from __future__ import annotations

import argparse
import http.server
import json
import shutil
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path


def make_marker_handler(marker: str):
    class MarkerHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _serve(self):
            if self.path.startswith("/sse"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("X-Upstream-Marker", marker)
                self.end_headers()
                for seq in range(1, 4):
                    chunk = f"id: {seq}\ndata: {marker}:tick-{seq}\n\n".encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    time.sleep(0.15)
                return
            payload = json.dumps({
                "marker": marker,
                "method": self.command,
                "path": self.path,
                "host": self.headers.get("Host", ""),
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Upstream-Marker", marker)
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _serve
        do_POST = _serve
        do_PUT = _serve
        do_DELETE = _serve

    return MarkerHandler


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_three_marker_upstreams(host: str = "127.0.0.1") -> list[tuple[str, ReusableTCPServer, int]]:
    servers = []
    for marker in ("UPSTREAM-A", "UPSTREAM-B", "UPSTREAM-C"):
        srv = ReusableTCPServer((host, 0), make_marker_handler(marker))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        servers.append((marker, srv, port))
    return servers


def curl_supports_http3() -> bool:
    curl = shutil.which("curl")
    if not curl:
        return False
    out = subprocess.run([curl, "--version"], capture_output=True, text=True)
    return "HTTP3" in out.stdout or "http3" in out.stdout


def judge_probe_case(case: dict, actual_status: int | None, actual_body: str, actual_headers: dict[str, str] | None = None) -> dict:
    """Strictly judge a single protocol probe without conflating connected with business OK."""
    exp_status = case["expected_status"]
    exp_marker = case.get("expected_marker")
    forbid_marker = case.get("forbid_marker")
    reasons: list[str] = []
    if actual_status is None:
        reasons.append("no valid HTTP status received")
    elif actual_status != exp_status:
        reasons.append(f"status {actual_status} != expected {exp_status}")
    if exp_marker and exp_marker not in actual_body:
        reasons.append(f"expected marker '{exp_marker}' missing from response body")
    if forbid_marker and forbid_marker in actual_body:
        reasons.append(f"forbidden marker '{forbid_marker}' leaked into response body")
    return {
        "id": case["id"],
        "protocol": case.get("protocol", "http1"),
        "status": "PASS" if not reasons else "FAILED",
        "actual_status": actual_status,
        "reasons": reasons,
    }


def judge_sse_streaming(
    first_event_ms: float,
    total_duration_ms: float,
    events_received: int,
    *,
    max_first_event_ms: float = 250.0,
    min_stream_span_ms: float = 1000.0,
    min_events: int = 3,
) -> dict:
    """Strictly judge incremental SSE delivery (rejects full-body buffering)."""
    reasons: list[str] = []
    if events_received < min_events:
        reasons.append(f"received {events_received} SSE events < required {min_events}")
    if total_duration_ms < min_stream_span_ms:
        reasons.append(f"SSE stream span {total_duration_ms:.1f}ms < minimum {min_stream_span_ms:.1f}ms")
    if first_event_ms > max_first_event_ms:
        reasons.append(
            f"first SSE event arrived in {first_event_ms:.1f}ms > limit {max_first_event_ms:.1f}ms "
            "(indicates full-body buffering)"
        )
    if total_duration_ms > 0 and first_event_ms >= total_duration_ms * 0.75:
        reasons.append(
            f"first event ({first_event_ms:.1f}ms) waited for >=75% of total stream ({total_duration_ms:.1f}ms)"
        )
    return {
        "status": "PASS" if not reasons else "FAILED",
        "first_event_ms": round(first_event_ms, 2),
        "total_duration_ms": round(total_duration_ms, 2),
        "events_received": events_received,
        "reasons": reasons,
    }


def evaluate_protocol_matrix(results: list[dict], require_http3: bool = True) -> dict:
    """Aggregate protocol parity results; never pass if HTTP/3 was required but not executed."""
    statuses = [r["status"] for r in results]
    if require_http3 and not any(r.get("protocol") == "http3" and r["status"] == "PASS" for r in results):
        has_h3_not_exec = any(r.get("protocol") == "http3" and r["status"] == "NOT_EXECUTED" for r in results)
        return {
            "status": "NOT_EXECUTED" if has_h3_not_exec and "FAILED" not in statuses else "FAILED",
            "total": len(results),
            "passed": sum(1 for s in statuses if s == "PASS"),
            "failed": sum(1 for s in statuses if s == "FAILED"),
            "not_executed": sum(1 for s in statuses if s == "NOT_EXECUTED"),
            "results": results,
        }
    if "FAILED" in statuses:
        overall = "FAILED"
    elif "NOT_EXECUTED" in statuses or not results:
        overall = "NOT_EXECUTED"
    else:
        overall = "PASS"
    return {
        "status": overall,
        "total": len(results),
        "passed": sum(1 for s in statuses if s == "PASS"),
        "failed": sum(1 for s in statuses if s == "FAILED"),
        "not_executed": sum(1 for s in statuses if s == "NOT_EXECUTED"),
        "results": results,
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Start 3-marker upstreams or check HTTP/3 capability")
    ap.add_argument("--serve-upstreams", action="store_true", help="Serve UPSTREAM-A/B/C until interrupted")
    ap.add_argument("--check-h3", action="store_true", help="Check whether local curl supports HTTP/3")
    args = ap.parse_args(argv)
    if args.check_h3:
        supported = curl_supports_http3()
        print(json.dumps({"http3_client_available": supported, "status": "PASS" if supported else "NOT_EXECUTED"}))
        return 0 if supported else 2
    if args.serve_upstreams:
        servers = start_three_marker_upstreams()
        print(json.dumps({m: port for m, _, port in servers}), flush=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            for _, srv, _ in servers:
                srv.shutdown()
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
