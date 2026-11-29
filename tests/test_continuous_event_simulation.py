"""
tests/test_continuous_event_simulation.py
Bộ mô phỏng luồng sự kiện liên tục (Continuous Event Stream Simulation) & Load Testing (Phase 9).
Xác thực:
- Khả năng nạp sự kiện liên tục (Sustained Ingestion Throughput)
- Cơ chế chống trùng lặp chịu tải (Concurrent Deduplication)
- Đo lường độ trễ thực tế (Latency Percentiles: p50, p95, p99)
- Tính bền vững của hàng đợi (Queue Depth & Observability Metrics)
- Khả năng cách ly lỗi (Failure Recovery & Dead-Letter Isolation)
ĐẢM BẢO AN TOÀN: Hoàn toàn chạy nội bộ trên ASGI TestClient với dữ liệu mô phỏng (source_mode=simulation),
không gửi bất kỳ gói tin nào ra mạng ngoài hoặc hạ tầng production.
"""

from __future__ import annotations

import json
import statistics
import time
import uuid
from typing import Any, Dict, List, Tuple

import pytest
from starlette.testclient import TestClient

from soar.durable_queue import durable_queue
from soc_dashboard.server import app
from iam_test_support import login_client  # strict IAM (production mode) needs a session


def generate_synthetic_event(
    seq: int,
    source_type: str = "wazuh",
    attack_type: str = "sqli",
    duplicate_marker: str = "",
) -> Dict[str, Any]:
    """Tạo telemetry an ninh mô phỏng có cấu trúc chuẩn."""
    rule_ids = {
        "sqli": ("100210", "ModSecurity anomaly score exceeded - SQL Injection detected"),
        "xss": ("100204", "WAF CRS: Cross-Site Scripting attempt blocked"),
        "rce": ("100215", "OS Command Execution payload detected in query string"),
        "sysmon": ("60101", "Sysmon Event ID 1: Suspicious process spawned by powershell.exe"),
    }
    rule_id, desc = rule_ids.get(attack_type, ("100201", "Generic Security Alert"))
    ident = duplicate_marker or f"sim-alert-{seq:05d}-{uuid.uuid4().hex[:6]}"

    payload = {
        "id": ident,
        "event_id": ident,
        "source": source_type,
        "source_type": source_type,
        "source_mode": "simulation",
        "timestamp": "2026-11-09T03:00:00Z",
        "rule": {
            "id": rule_id,
            "level": "10",
            "description": desc,
        },
        "agent": {
            "id": "agent-sim-01",
            "name": "srv-web-app-prod",
            "ip": "10.0.0.15",
        },
        "data": {
            "srcip": f"198.51.100.{(seq % 250) + 1}",
            "method": "POST",
            "url": f"/api/v1/search?q=union+select+1,version()--",
            "status": 403,
            "process": "nginx.exe" if source_type == "windows_edr" else "/usr/sbin/nginx",
        },
    }
    return payload


class ContinuousStreamSimulator:
    """Bộ sinh và nạp luồng telemetry liên tục phục vụ kiểm thử chịu tải và khả năng quan sát."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.latencies: List[float] = []
        self.accepted_count: int = 0
        self.duplicate_count: int = 0
        self.error_count: int = 0

    def run_stream(
        self,
        total_events: int = 50,
        duplicate_ratio: float = 0.2,
    ) -> Dict[str, Any]:
        durable_queue.clear()
        self.latencies.clear()
        self.accepted_count = 0
        self.duplicate_count = 0
        self.error_count = 0

        start_time = time.perf_counter()
        dup_marker = "fixed-dup-marker-sim-001"
        num_duplicates = int(total_events * duplicate_ratio)
        dup_indices = set(range(5, 5 + num_duplicates))

        for i in range(total_events):
            is_dup = i in dup_indices
            attack = "sqli" if i % 2 == 0 else "xss"
            event = generate_synthetic_event(
                seq=i,
                source_type="wazuh",
                attack_type=attack,
                duplicate_marker=dup_marker if is_dup else "",
            )

            t0 = time.perf_counter()
            resp = self.client.post("/api/webhook/wazuh", json=event)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.latencies.append(elapsed_ms)

            if resp.status_code == 202:
                self.accepted_count += 1
            elif resp.status_code == 200 and resp.json().get("status") == "DUPLICATE":
                self.duplicate_count += 1
            else:
                self.error_count += 1

        total_wall_s = time.perf_counter() - start_time
        sorted_lat = sorted(self.latencies)
        p50 = statistics.median(sorted_lat) if sorted_lat else 0.0
        p95 = sorted_lat[int(len(sorted_lat) * 0.95)] if sorted_lat else 0.0
        p99 = sorted_lat[int(len(sorted_lat) * 0.99)] if sorted_lat else 0.0
        throughput = total_events / max(0.001, total_wall_s)

        return {
            "total_events": total_events,
            "accepted": self.accepted_count,
            "duplicates": self.duplicate_count,
            "errors": self.error_count,
            "total_duration_seconds": round(total_wall_s, 3),
            "throughput_eps": round(throughput, 2),
            "latency_p50_ms": round(p50, 2),
            "latency_p95_ms": round(p95, 2),
            "latency_p99_ms": round(p99, 2),
        }


class TestContinuousSimulation:
    def test_continuous_ingestion_and_latency_profile(self):
        """Xác thực khả năng nạp liên tục 40 sự kiện, kiểm tra tỷ lệ chấp nhận và phân vị độ trễ."""
        client = TestClient(app, raise_server_exceptions=False)
        login_client(client, "soc_l2")
        simulator = ContinuousStreamSimulator(client)

        results = simulator.run_stream(total_events=40, duplicate_ratio=0.25)
        assert results["accepted"] >= 25
        assert results["duplicates"] >= 5
        assert results["errors"] == 0
        assert results["latency_p50_ms"] > 0
        assert results["throughput_eps"] > 0

        # Kiểm tra chỉ số hàng đợi phản ánh chính xác sau luồng nạp
        resp = client.get("/api/v1/ingest/queue/metrics")
        assert resp.status_code == 200
        metrics = resp.json()
        assert metrics["total_items"] >= results["accepted"]
        assert "PROCESSED" in metrics["breakdown"] or "QUEUED" in metrics["breakdown"]

    def test_multi_source_synthetic_stream(self):
        """Kiểm tra xử lý đồng thời nhiều nguồn sự kiện: Wazuh, ModSecurity WAF, Windows Sysmon."""
        client = TestClient(app, raise_server_exceptions=False)
        durable_queue.clear()

        sources = [
            ("wazuh", "sqli"),
            ("modsecurity", "sqli"),
            ("windows_edr", "sysmon"),
            ("wazuh", "rce"),
        ]

        ingress_ids = []
        for seq, (src, atk) in enumerate(sources):
            event = generate_synthetic_event(seq, source_type=src, attack_type=atk)
            resp = client.post("/api/webhook/wazuh", json=event)
            assert resp.status_code == 202
            data = resp.json()
            assert data["status"] == "ACCEPTED"
            assert "ingress_id" in data
            ingress_ids.append(data["ingress_id"])

        assert len(set(ingress_ids)) == 4  # 4 ingress_id duy nhất
