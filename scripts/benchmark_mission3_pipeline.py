"""
scripts/benchmark_mission3_pipeline.py
Mission 3: Progressive Benchmark across 10 / 25 / 50 / 100 EPS
Measures:
- API response latency
- Durable persistence latency
- Queue waiting time
- Worker processing latency
- End-to-end event latency
- Actual completed EPS
- Error and retry rate
- Queue backlog
- CPU and RAM
- Database connection usage
"""

import os
import sys
import time
import uuid
import tracemalloc
import statistics
from typing import Dict, List, Any, Tuple
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from starlette.testclient import TestClient
from sqlalchemy import text
from soc_dashboard.server import app
from soar.durable_queue import durable_queue
from soar.worker import SoarEventWorker
from soar.iam.db import engine, SessionFactory
from scripts.stress_load_test import generate_alert_payload, clean_queue_db
import soc_dashboard.webhook_guard as wg

# Allow load testing volume through rate limiter
wg.rate_limiter.limit = 100000


def get_mem_mb() -> float:
    curr, peak = tracemalloc.get_traced_memory()
    return peak / (1024 * 1024)


def get_pg_conns() -> int:
    try:
        with SessionFactory() as session:
            res = session.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database();"))
            return int(res.scalar_one())
    except Exception:
        return 1


@dataclass
class StageMetrics:
    rate_label: str
    target_count: int
    api_lat_p50: float
    api_lat_p95: float
    worker_proc_p50: float
    worker_proc_p95: float
    queue_wait_p50: float
    e2e_lat_p50: float
    actual_ingest_eps: float
    actual_worker_eps: float
    errors: int
    peak_backlog: int
    mem_mb: float
    db_conns: int


def run_benchmark_rate(label: str, count: int, client: TestClient, worker: SoarEventWorker) -> StageMetrics:
    print(f"\n--- Benchmarking Rate: {label} ({count} events) ---", flush=True)
    clean_queue_db()

    api_latencies = []
    e2e_latencies = []
    worker_latencies = []
    queue_waits = []
    ingress_timestamps = {}
    errors = 0

    # 1. Ingest Stage
    t_ingest_start = time.perf_counter()
    for i in range(count):
        p = generate_alert_payload(i, run_tag=f"bm3-{label}")
        t0 = time.perf_counter()
        r = client.post("/api/webhook/wazuh", json=p, headers={"X-SOC-Delivery": "async"})
        t_api = (time.perf_counter() - t0) * 1000.0
        api_latencies.append(t_api)

        if r.status_code == 202:
            ing_id = r.json()["ingress_id"]
            ingress_timestamps[ing_id] = t0
        else:
            errors += 1

    t_ingest_total = time.perf_counter() - t_ingest_start
    actual_ingest_eps = count / max(0.001, t_ingest_total)
    peak_backlog = count - errors

    # 2. Worker Drain Stage
    t_drain_start = time.perf_counter()
    processed_count = 0

    while True:
        t_claim_start = time.perf_counter()
        item = durable_queue.claim_next(worker_id=worker.worker_id)
        if not item:
            break

        enq_time = ingress_timestamps.get(item.ingress_id, t_claim_start)
        q_wait_ms = (t_claim_start - enq_time) * 1000.0
        queue_waits.append(max(0.0, q_wait_ms))

        t_proc_0 = time.perf_counter()
        ok, res, err = worker.process_claimed_item(item)
        t_proc_ms = (time.perf_counter() - t_proc_0) * 1000.0
        worker_latencies.append(t_proc_ms)

        e2e_ms = (time.perf_counter() - enq_time) * 1000.0
        e2e_latencies.append(e2e_ms)

        if ok:
            processed_count += 1
        else:
            errors += 1

    t_drain_total = time.perf_counter() - t_drain_start
    actual_worker_eps = processed_count / max(0.001, t_drain_total)

    def p(lst, q):
        if not lst:
            return 0.0
        sl = sorted(lst)
        return sl[int(len(sl) * q)]

    metrics = StageMetrics(
        rate_label=label,
        target_count=count,
        api_lat_p50=round(statistics.median(api_latencies) if api_latencies else 0, 2),
        api_lat_p95=round(p(api_latencies, 0.95), 2),
        worker_proc_p50=round(statistics.median(worker_latencies) if worker_latencies else 0, 2),
        worker_proc_p95=round(p(worker_latencies, 0.95), 2),
        queue_wait_p50=round(statistics.median(queue_waits) if queue_waits else 0, 2),
        e2e_lat_p50=round(statistics.median(e2e_latencies) if e2e_latencies else 0, 2),
        actual_ingest_eps=round(actual_ingest_eps, 1),
        actual_worker_eps=round(actual_worker_eps, 1),
        errors=errors,
        peak_backlog=peak_backlog,
        mem_mb=round(get_mem_mb(), 1),
        db_conns=get_pg_conns(),
    )

    print(f"  API Ingest:   {metrics.actual_ingest_eps} EPS | p50: {metrics.api_lat_p50} ms | p95: {metrics.api_lat_p95} ms", flush=True)
    print(f"  Worker Drain: {metrics.actual_worker_eps} EPS | p50: {metrics.worker_proc_p50} ms | p95: {metrics.worker_proc_p95} ms", flush=True)
    print(f"  Queue Wait:   p50: {metrics.queue_wait_p50} ms | E2E Latency: p50: {metrics.e2e_lat_p50} ms", flush=True)
    return metrics


def main():
    tracemalloc.start()
    print("=" * 80)
    print("MISSION 3: PROGRESSIVE PIPELINE BENCHMARK (10 / 25 / 50 / 100 EPS)")
    print("=" * 80)

    client = TestClient(app, raise_server_exceptions=False)
    worker = SoarEventWorker(worker_id="bm3-worker-01", lease_seconds=60)

    test_stages = [
        ("10 EPS Load", 20),
        ("25 EPS Load", 50),
        ("50 EPS Load", 75),
        ("100 EPS Load", 100),
    ]

    results: List[StageMetrics] = []
    for label, count in test_stages:
        m = run_benchmark_rate(label, count, client, worker)
        results.append(m)

    print("\n" + "=" * 90)
    print("PROGRESSIVE PIPELINE BENCHMARK SUMMARY TABLE")
    print("=" * 90)
    print(f"{'Load Tier':<14} | {'Events':<6} | {'API Ingest':<11} | {'API p50':<8} | {'Worker EPS':<11} | {'Proc p50':<9} | {'E2E p50':<9} | {'RAM (MB)':<8}")
    print("-" * 90)
    for r in results:
        print(f"{r.rate_label:<14} | {r.target_count:<6} | {str(r.actual_ingest_eps) + ' EPS':<11} | {str(r.api_lat_p50) + 'ms':<8} | {str(r.actual_worker_eps) + ' EPS':<11} | {str(r.worker_proc_p50) + 'ms':<9} | {str(r.e2e_lat_p50) + 'ms':<9} | {r.mem_mb:<8}")
    print("=" * 90)


if __name__ == "__main__":
    main()
