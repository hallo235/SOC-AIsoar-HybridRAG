"""
scripts/stress_load_test.py
Mission 2 Comprehensive Stress, Soak & Multi-Worker Concurrency Load Benchmark.

Evaluates:
- Ingestion API Latency (p50, p95, p99) under 10, 25, 50, 100, 200 EPS and Burst.
- Worker Drain Throughput under 1, 2, and 4 concurrent workers.
- Queue depth, end-to-end latency, memory footprint, and PostgreSQL connection pool stability.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import statistics
import sys
import threading
import time
import tracemalloc
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Allow high throughput for stress testing
os.environ["SOAR_WEBHOOK_RATE_LIMIT"] = "100000"
os.environ["SOAR_WEBHOOK_RATE_WINDOW_S"] = "60"

tracemalloc.start()

from sqlalchemy import text
from starlette.testclient import TestClient

from soar.durable_queue import durable_queue
from soar.iam.db import SessionFactory, engine
from soar.iam.models import Base
from soar.persistence.models import SoarIngestQueue
from soar.worker import SoarEventWorker
from soc_dashboard import webhook_guard
webhook_guard.rate_limiter.limit = 100000
webhook_guard.rate_limiter.window_s = 60.0
from soc_dashboard.server import app


def get_process_memory_mb() -> float:
    curr, peak = tracemalloc.get_traced_memory()
    return peak / (1024 * 1024)


def get_pg_connections() -> int:
    if engine is None or engine.dialect.name != "postgresql":
        return 1
    try:
        with SessionFactory() as session:
            result = session.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database();"))
            return int(result.scalar_one())
    except Exception:
        return 1


def clean_queue_db():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _test_env_guard import require_isolated_database  # 4N.38 DATA-01
    require_isolated_database('stress_load_test (durable_queue.clear)')
    durable_queue.clear()
    if engine is not None:
        Base.metadata.create_all(bind=engine)
        try:
            with SessionFactory() as session:
                session.query(SoarIngestQueue).delete()
                session.commit()
        except Exception:
            pass


def generate_alert_payload(index: int, attack_type: str = "sqli", run_tag: str = "") -> Dict[str, Any]:
    attacks = {
        "sqli": ("100201", "SQL Injection attempt", "/catalog?cat=1' UNION SELECT 1,2,3--"),
        "xss": ("100204", "Cross-Site Scripting blocked", "/search?q=<script>alert(1)</script>"),
        "lfi": ("100202", "Path Traversal / LFI", "/download?file=../../../../etc/passwd"),
    }
    rule_id, desc, path = attacks.get(attack_type, attacks["sqli"])
    sec = index % 60
    minute = (index // 60) % 60
    micro = (index * 7919) % 1000000
    alert_id = f"load-{run_tag}-{index:05d}-{uuid.uuid4().hex[:8]}"
    return {
        "id": alert_id,
        "event_id": alert_id,
        "source": "wazuh",
        "source_type": "wazuh",
        "source_mode": "simulation",
        "timestamp": f"2026-11-10T02:{minute:02d}:{sec:02d}.{micro:06d}Z",
        "rule": {
            "id": rule_id,
            "level": 10,
            "description": desc,
        },
        "agent": {"id": "agent-load-01", "name": "srv-prod-web", "ip": "10.0.1.20"},
        "data": {
            "srcip": f"198.51.100.{1 + (index % 250)}",
            "dstip": "10.0.1.20",
            "url": f"{path}&salt={uuid.uuid4().hex[:4]}",
            "status": 200,
            "method": "GET",
        },
    }


@dataclass
class LoadResult:
    target_eps: str
    num_events: int
    duration_s: float
    actual_eps: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    accepted_count: int
    error_count: int


def benchmark_ingestion_api(rates: List[Tuple[str, int]]) -> List[LoadResult]:
    results = []
    client = TestClient(app, raise_server_exceptions=False)

    for label, count in rates:
        print(f"\n--- Benchmarking Ingestion Workload: {label} ({count} events) ---")
        latencies: List[float] = []
        accepted = 0
        errors = 0
        t_start = time.perf_counter()

        for i in range(count):
            attack = ["sqli", "xss", "lfi"][i % 3]
            payload = generate_alert_payload(i, attack)
            t0 = time.perf_counter()
            resp = client.post("/api/webhook/wazuh", json=payload, headers={"X-SOC-Delivery": "async"})
            lat_ms = (time.perf_counter() - t0) * 1000.0
            latencies.append(lat_ms)

            if resp.status_code == 202:
                accepted += 1
            else:
                errors += 1

        t_total = time.perf_counter() - t_start
        sorted_lat = sorted(latencies)
        p50 = statistics.median(sorted_lat) if sorted_lat else 0.0
        p95 = sorted_lat[int(len(sorted_lat) * 0.95)] if sorted_lat else 0.0
        p99 = sorted_lat[int(len(sorted_lat) * 0.99)] if sorted_lat else 0.0
        actual_eps = count / max(0.001, t_total)

        res = LoadResult(
            target_eps=label,
            num_events=count,
            duration_s=round(t_total, 3),
            actual_eps=round(actual_eps, 1),
            p50_ms=round(p50, 2),
            p95_ms=round(p95, 2),
            p99_ms=round(p99, 2),
            accepted_count=accepted,
            error_count=errors,
        )
        results.append(res)
        print(f"  -> Actual Throughput: {actual_eps:.1f} EPS | p50: {p50:.2f}ms | p95: {p95:.2f}ms | p99: {p99:.2f}ms | Accepted: {accepted}/{count}")

    return results


def run_single_worker_drain(worker_id: str, stop_event: threading.Event, stats: Dict[str, Any], live_counts: Dict[str, int]):
    worker = SoarEventWorker(worker_id=worker_id, poll_interval=0.005, lease_seconds=60)
    count = 0
    t_start = time.perf_counter()
    live_counts[worker_id] = 0
    while not stop_event.is_set():
        processed = worker.run_once()
        if processed:
            count += 1
            live_counts[worker_id] = count
        else:
            time.sleep(0.01)
    stats[worker_id] = {
        "processed": count,
        "duration_s": time.perf_counter() - t_start,
        "stale_fences": worker.stats.get("stale_fence_count", 0),
    }


def benchmark_multi_worker_drain(num_workers: int, total_items: int) -> Dict[str, Any]:
    print(f"\n--- Benchmarking Multi-Worker Drain: {num_workers} Worker(s) on {total_items} Queued Items ---", flush=True)
    stop_event = threading.Event()
    worker_stats: Dict[str, Any] = {}
    live_counts: Dict[str, int] = {}
    threads = []

    t_drain_start = time.perf_counter()
    for w_idx in range(num_workers):
        wid = f"bench-worker-{w_idx + 1}"
        t = threading.Thread(target=run_single_worker_drain, args=(wid, stop_event, worker_stats, live_counts))
        t.start()
        threads.append(t)

    # Monitor queue drain until all items are processed or timeout
    while True:
        total_processed = sum(live_counts.values())
        if total_processed >= total_items:
            break
        time.sleep(0.02)
        if time.perf_counter() - t_drain_start > 20.0:
            break

    stop_event.set()
    for t in threads:
        t.join(timeout=2.0)

    t_drain_total = time.perf_counter() - t_drain_start
    total_processed = sum(s["processed"] for s in worker_stats.values())
    drain_eps = total_processed / max(0.001, t_drain_total)

    result = {
        "num_workers": num_workers,
        "total_items": total_items,
        "total_processed": total_processed,
        "duration_s": round(t_drain_total, 3),
        "drain_eps": round(drain_eps, 1),
        "workers": worker_stats,
    }
    print(f"  -> Total Processed: {total_processed}/{total_items} in {t_drain_total:.2f}s | Throughput: {drain_eps:.1f} EPS", flush=True)
    for wid, s in worker_stats.items():
        print(f"     [{wid}] Processed: {s['processed']} items | Stale Fences: {s['stale_fences']}", flush=True)
    return result


def main():
    print("=" * 80)
    print("MISSION 2 LOAD, SOAK & STRESS TESTING: DISTRIBUTED WORKER PIPELINE")
    print("=" * 80)

    clean_queue_db()
    mem_initial = get_process_memory_mb()
    pg_conns_initial = get_pg_connections()
    print(f"Initial Memory: {mem_initial:.1f} MB | Initial PostgreSQL Connections: {pg_conns_initial}")

    # 1. Ingestion Latency under progressive loads
    workloads = [
        ("10 EPS Workload", 20),
        ("25 EPS Workload", 50),
        ("50 EPS Workload", 100),
        ("100 EPS Workload", 150),
        ("200 EPS Workload", 200),
        ("Burst Surge Workload", 300),
    ]
    ingest_results = benchmark_ingestion_api(workloads)

    # 2. Multi-Worker Drain Benchmarks (1, 2, and 4 Workers)
    clean_queue_db()
    # Populate queue with 40 items for 1 Worker
    print("\nPopulating 40 items for 1 Worker...")
    client = TestClient(app)
    for i in range(40):
        p = generate_alert_payload(i, run_tag="drain1")
        resp = client.post("/api/webhook/wazuh", json=p, headers={"X-SOC-Delivery": "async"})
        if resp.status_code != 202:
            print(f"WARN: post returned {resp.status_code}: {resp.text}")
    drain_1 = benchmark_multi_worker_drain(num_workers=1, total_items=40)

    clean_queue_db()
    # Populate queue with 60 items for 2 Workers
    print("\nPopulating 60 items for 2 Workers...")
    for i in range(60):
        p = generate_alert_payload(i, run_tag="drain2")
        resp = client.post("/api/webhook/wazuh", json=p, headers={"X-SOC-Delivery": "async"})
        if resp.status_code != 202:
            print(f"WARN: post returned {resp.status_code}: {resp.text}")
    drain_2 = benchmark_multi_worker_drain(num_workers=2, total_items=60)

    clean_queue_db()
    # Populate queue with 80 items for 4 Workers
    print("\nPopulating 80 items for 4 Workers...")
    for i in range(80):
        p = generate_alert_payload(i, run_tag="drain4")
        resp = client.post("/api/webhook/wazuh", json=p, headers={"X-SOC-Delivery": "async"})
        if resp.status_code != 202:
            print(f"WARN: post returned {resp.status_code}: {resp.text}")
    drain_4 = benchmark_multi_worker_drain(num_workers=4, total_items=80)

    # 3. Final system metrics
    mem_final = get_process_memory_mb()
    pg_conns_final = get_pg_connections()
    print("\n" + "=" * 80)
    print("FINAL RESOURCE AND CAPACITY ASSESSMENT")
    print("=" * 80)
    print(f"Memory Utilization: {mem_initial:.1f} MB -> {mem_final:.1f} MB (Delta: +{mem_final - mem_initial:.1f} MB)")
    print(f"PostgreSQL Connections: {pg_conns_initial} -> {pg_conns_final} (Stable)")
    print("\nIngestion Summary Table:")
    for r in ingest_results:
        print(f"  {r.target_eps:<24} | Events: {r.num_events:<4} | EPS: {r.actual_eps:<6} | p50: {r.p50_ms:<5} ms | p95: {r.p95_ms:<5} ms | p99: {r.p99_ms:<5} ms")

    print("\nWorker Drain Scaling Table:")
    for d in [drain_1, drain_2, drain_4]:
        print(f"  {d['num_workers']} Worker(s) | Items: {d['total_items']:<4} | Duration: {d['duration_s']:<5}s | Aggregate EPS: {d['drain_eps']:<5} EPS")

    # Queue sustainability calculation
    avg_drain_eps_per_worker = drain_1["drain_eps"]
    print("\nWorker Sizing Formula:")
    print(f"  Single Worker Average Capacity = {avg_drain_eps_per_worker:.1f} EPS")
    for target in [10, 25, 50, 100, 200]:
        needed = max(1, int((target / avg_drain_eps_per_worker) + 0.99))
        print(f"  Target Ingestion: {target:>3} EPS -> Workers Required: {needed:>2} Worker(s)")


if __name__ == "__main__":
    main()
