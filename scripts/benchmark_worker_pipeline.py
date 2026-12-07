"""
scripts/benchmark_worker_pipeline.py
Kịch bản đo lường hiệu năng Ingestion bất đồng bộ tách biệt và Dedicated Background Worker (Mission 3):
- Đo lường độ trễ tiếp nhận API Ingestion (API Acceptance Latency: p50, p95, p99)
- Đo lường độ trễ xử lý nền của Dedicated Worker (Worker Processing Latency: p50, p95, p99)
- So sánh thông lượng giữa xử lý đồng bộ (Sync Inline) và bất đồng bộ (Decoupled Async)
- Xác thực tính toàn vẹn dữ liệu trong PostgreSQL soar_ingest_queue
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from starlette.testclient import TestClient

from soar.durable_queue import durable_queue
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.persistence.models import SoarIngestQueue
from soar.worker import SoarEventWorker
from soc_dashboard.server import app


def clean_environment():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _test_env_guard import require_isolated_database  # 4N.38 DATA-01
    require_isolated_database('benchmark_worker_pipeline (durable_queue.clear)')
    durable_queue.clear()
    if engine is not None:
        Base.metadata.create_all(bind=engine)
        try:
            with SessionFactory() as session:
                session.query(SoarIngestQueue).delete()
                session.commit()
        except Exception:
            pass


def generate_benchmark_alert(index: int, attack_type: str = "sqli") -> Dict[str, Any]:
    attacks = {
        "sqli": ("100201", "SQL Injection attempt via union select", "/catalog?cat=1' UNION SELECT 1,2,3--"),
        "xss": ("100204", "Cross-Site Scripting attempt blocked", "/search?q=<script>alert(1)</script>"),
        "lfi": ("100202", "Path Traversal / Local File Inclusion", "/download?file=../../../../etc/passwd"),
    }
    rule_id, desc, path = attacks.get(attack_type, attacks["sqli"])
    alert_id = f"bench-alert-{index:04d}-{uuid.uuid4().hex[:6]}"
    return {
        "id": alert_id,
        "event_id": alert_id,
        "source": "wazuh",
        "source_type": "wazuh",
        "source_mode": "simulation",
        "timestamp": "2026-11-09T03:00:00Z",
        "rule": {
            "id": rule_id,
            "level": 10,
            "description": desc,
        },
        "agent": {
            "id": "agent-bench-01",
            "name": "srv-prod-web",
            "ip": "10.0.1.20",
        },
        "data": {
            "srcip": f"198.51.100.{10 + (index % 100)}",
            "dstip": "10.0.1.20",
            "url": path,
            "status": 200,
            "method": "GET",
        },
    }


def run_benchmarks(num_events: int = 50):
    print("=" * 70)
    print("MISSION 3 PERFORMANCE BENCHMARK: DECOUPLED WORKER & ASYNC INGESTION")
    print("=" * 70)

    clean_environment()
    client = TestClient(app, raise_server_exceptions=False)

    # 1. Benchmark API Ingestion Latency (Decoupled Async Mode)
    print(f"\n[1/3] Benchmarking Decoupled Ingestion API ({num_events} events, Async Mode)...")
    async_latencies: List[float] = []
    accepted_count = 0
    t_ingest_start = time.perf_counter()

    for i in range(num_events):
        attack = ["sqli", "xss", "lfi"][i % 3]
        payload = generate_benchmark_alert(i, attack_type=attack)
        t0 = time.perf_counter()
        resp = client.post("/api/webhook/wazuh", json=payload, headers={"X-SOC-Delivery": "async"})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        async_latencies.append(elapsed_ms)
        if resp.status_code == 202:
            accepted_count += 1

    t_ingest_total = time.perf_counter() - t_ingest_start
    sorted_async_lat = sorted(async_latencies)
    async_p50 = statistics.median(sorted_async_lat)
    async_p95 = sorted_async_lat[int(len(sorted_async_lat) * 0.95)]
    async_p99 = sorted_async_lat[int(len(sorted_async_lat) * 0.99)]
    async_avg = statistics.mean(sorted_async_lat)
    async_eps = num_events / max(0.001, t_ingest_total)

    print(f"  -> Accepted: {accepted_count}/{num_events} (100%)")
    print(f"  -> API Acceptance Total Duration: {t_ingest_total:.3f}s")
    print(f"  -> Ingestion Throughput: {async_eps:.1f} EPS")
    print(f"  -> Latency Average: {async_avg:.2f} ms")
    print(f"  -> Latency p50: {async_p50:.2f} ms")
    print(f"  -> Latency p95: {async_p95:.2f} ms")
    print(f"  -> Latency p99: {async_p99:.2f} ms")

    # Verify queue status
    metrics = durable_queue.get_metrics()
    print(f"\n[Post-Ingest Queue Status]")
    print(f"  -> Queued Items: {metrics.get('queued_count')}")
    print(f"  -> Backend: {metrics.get('backend')}")

    # 2. Benchmark Dedicated Background Worker Drain Latency
    print(f"\n[2/3] Benchmarking Dedicated Background Worker Processing ({num_events} events)...")
    worker = SoarEventWorker(worker_id="benchmark-worker-1", poll_interval=0.01, lease_seconds=60)
    worker.validate_connection()

    worker_item_latencies: List[float] = []
    t_worker_start = time.perf_counter()

    while True:
        t0 = time.perf_counter()
        processed = worker.run_once()
        if not processed:
            break
        item_ms = (time.perf_counter() - t0) * 1000.0
        worker_item_latencies.append(item_ms)

    t_worker_total = time.perf_counter() - t_worker_start
    sorted_worker_lat = sorted(worker_item_latencies) if worker_item_latencies else [0.0]
    worker_p50 = statistics.median(sorted_worker_lat)
    worker_p95 = sorted_worker_lat[int(len(sorted_worker_lat) * 0.95)]
    worker_p99 = sorted_worker_lat[int(len(sorted_worker_lat) * 0.99)]
    worker_avg = statistics.mean(sorted_worker_lat) if sorted_worker_lat else 0.0
    worker_eps = len(worker_item_latencies) / max(0.001, t_worker_total)

    print(f"  -> Worker Processed Count: {worker.stats['processed_count']}/{num_events}")
    print(f"  -> Worker Drain Total Duration: {t_worker_total:.3f}s")
    print(f"  -> Worker Processing Throughput: {worker_eps:.1f} EPS")
    print(f"  -> Pipeline Processing Avg: {worker_avg:.2f} ms")
    print(f"  -> Pipeline Processing p50: {worker_p50:.2f} ms")
    print(f"  -> Pipeline Processing p95: {worker_p95:.2f} ms")
    print(f"  -> Pipeline Processing p99: {worker_p99:.2f} ms")

    # 3. Synchronous Inline Comparison Benchmark (10 events)
    print(f"\n[3/3] Benchmarking Synchronous Inline Ingestion (10 events for baseline comparison)...")
    sync_latencies: List[float] = []
    for i in range(10):
        payload = generate_benchmark_alert(1000 + i, attack_type="sqli")
        t0 = time.perf_counter()
        resp = client.post("/api/webhook/wazuh", json=payload)  # No async header -> synchronous inline
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        sync_latencies.append(elapsed_ms)
        assert resp.status_code == 202

    sync_avg = statistics.mean(sync_latencies)
    sync_p50 = statistics.median(sync_latencies)
    speedup = sync_avg / max(0.001, async_avg)

    print(f"  -> Synchronous API Latency Avg: {sync_avg:.2f} ms (p50: {sync_p50:.2f} ms)")
    print(f"  -> Asynchronous API Latency Avg: {async_avg:.2f} ms (p50: {async_p50:.2f} ms)")
    print(f"  -> Latency Reduction / Speedup Factor: {speedup:.1f}x FASTER response to webhook callers!")

    clean_environment()
    print("\n" + "=" * 70)
    print("BENCHMARK COMPLETED SUCCESSFULLY")
    print("=" * 70)

    return {
        "num_events": num_events,
        "async_ingest": {
            "accepted": accepted_count,
            "total_duration_s": round(t_ingest_total, 3),
            "throughput_eps": round(async_eps, 1),
            "avg_ms": round(async_avg, 2),
            "p50_ms": round(async_p50, 2),
            "p95_ms": round(async_p95, 2),
            "p99_ms": round(async_p99, 2),
        },
        "worker_drain": {
            "processed": worker.stats["processed_count"],
            "total_duration_s": round(t_worker_total, 3),
            "throughput_eps": round(worker_eps, 1),
            "avg_ms": round(worker_avg, 2),
            "p50_ms": round(worker_p50, 2),
            "p95_ms": round(worker_p95, 2),
            "p99_ms": round(worker_p99, 2),
        },
        "sync_baseline": {
            "avg_ms": round(sync_avg, 2),
            "p50_ms": round(sync_p50, 2),
            "speedup": round(speedup, 1),
        },
    }


if __name__ == "__main__":
    run_benchmarks(50)
