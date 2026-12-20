#!/usr/bin/env python3
"""Unit & self-tests for Q06 3-marker upstream & protocol parity oracle."""

import json
import sys
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import three_marker_oracle as q06  # noqa: E402


class ProtocolOracleTests(unittest.TestCase):
    def test_three_marker_upstreams_return_distinct_markers_and_sse(self) -> None:
        servers = q06.start_three_marker_upstreams()
        try:
            for marker, _, port in servers:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(body["marker"], marker)
                    self.assertEqual(resp.headers.get("X-Upstream-Marker"), marker)
            _, _, port_a = servers[0]
            with urllib.request.urlopen(f"http://127.0.0.1:{port_a}/sse", timeout=5) as resp:
                text = resp.read().decode("utf-8")
                self.assertIn("UPSTREAM-A:tick-1", text)
                self.assertIn("UPSTREAM-A:tick-3", text)
        finally:
            for _, srv, _ in servers:
                srv.shutdown()
                srv.server_close()

    def test_counterexample_wrong_marker_fails_even_with_200(self) -> None:
        res = q06.judge_probe_case(
            {"id": "route-a", "protocol": "http1", "expected_status": 200, "expected_marker": "UPSTREAM-A"},
            actual_status=200,
            actual_body='{"marker":"UPSTREAM-B"}',
        )
        self.assertEqual(res["status"], "FAILED")

    def test_counterexample_missing_http3_never_reports_pass(self) -> None:
        matrix = q06.evaluate_protocol_matrix(
            [
                {"id": "h1", "protocol": "http1", "status": "PASS"},
                {"id": "h2", "protocol": "http2", "status": "PASS"},
                {"id": "h3", "protocol": "http3", "status": "NOT_EXECUTED"},
            ],
            require_http3=True,
        )
        self.assertEqual(matrix["status"], "NOT_EXECUTED")
        self.assertNotEqual(matrix["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
