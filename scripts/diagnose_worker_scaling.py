"""
scripts/diagnose_worker_scaling.py
Diagnostic script to test Worker scaling:
- Threading vs Multi-Processing
- Row-lock contention analysis
- Transaction duration measurement
"""

import multiprocessing
import os
import sys
import threading
import time
import uuid
from typing import Dict, List, Any

# Ensure project root in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from soar.durable_queue import durable_queue
from soar.worker import SoarEventWorker
from scripts.stress_load_test import generate_alert_payload, clean_queue_db


def run_worker_thread(worker_id: str, stop_event: threading.Event, return_dict: Dict[str, Any]):
    worker = SoarEventWorker(worker_id=worker_id, poll_interval=0.002, lease_seconds=60)
    count = 0
    t0 = time.perf_counter()
    while not stop_event.is_set():
        if worker.run_once():
            count += 1
        else:
            time.sleep(0.005)
    return_dict[worker_id] = {
        "processed": count,
        "duration_s": time.perf_counter() - t0,
        "stale_fences": worker.stats.get("stale_fence_count", 0),
    }


def run_worker_process(worker_id: str, stop_event: multiprocessing.Event, return_dict: Dict[str, Any]):
    worker = SoarEventWorker(worker_id=worker_id, poll_interval=0.002, lease_seconds=60)
    count = 0
    t0 = time.perf_counter()
    while not stop_event.is_set():
        if worker.run_once():
            count += 1
        else:
            time.sleep(0.005)
    return_dict[worker_id] = {
        "processed": count,
        "duration_s": time.perf_counter() - t0,
        "stale_fences": worker.stats.get("stale_fence_count", 0),
    }


def test_scaling_threaded(num_workers: int, num_items: int) -> float:
    clean_queue_db()
    for i in range(num_items):
        p = generate_alert_payload(i, run_tag=f"th-{num_workers}")
        durable_queue.enqueue(p, source="wazuh", source_mode="simulation")

    stop_event = threading.Event()
    results = {}
    threads = []
    t_start = time.perf_counter()

    for w in range(num_workers):
        wid = f"th-worker-{w+1}"
        t = threading.Thread(target=run_worker_thread, args=(wid, stop_event, results))
        t.start()
        threads.append(t)

    # Poll until queue empty
    while True:
        m = durable_queue.get_metrics()
        if m["queued_count"] == 0 and m["in_flight_count"] == 0:
            break
        time.sleep(0.02)
        if time.perf_counter() - t_start > 30.0:
            break

    stop_event.set()
    for t in threads:
        t.join(timeout=2.0)

    total_time = time.perf_counter() - t_start
    total_processed = sum(r["processed"] for r in results.values())
    eps = total_processed / max(0.001, total_time)
    print(f"  [Threaded] {num_workers} Worker(s): Processed {total_processed}/{num_items} in {total_time:.2f}s -> {eps:.1f} EPS")
    return eps


def test_scaling_multiprocess(num_workers: int, num_items: int) -> float:
    clean_queue_db()
    for i in range(num_items):
        p = generate_alert_payload(i, run_tag=f"mp-{num_workers}")
        durable_queue.enqueue(p, source="wazuh", source_mode="simulation")

    stop_event = multiprocessing.Event()
    manager = multiprocessing.Manager()
    results = manager.dict()
    procs = []
    t_start = time.perf_counter()

    for w in range(num_workers):
        wid = f"mp-worker-{w+1}"
        p = multiprocessing.Process(target=run_worker_process, args=(wid, stop_event, results))
        p.start()
        procs.append(p)

    # Poll until queue empty
    while True:
        m = durable_queue.get_metrics()
        if m["queued_count"] == 0 and m["in_flight_count"] == 0:
            break
        time.sleep(0.02)
        if time.perf_counter() - t_start > 30.0:
            break

    stop_event.set()
    for p in procs:
        p.join(timeout=2.0)
        if p.is_alive():
            p.terminate()

    total_time = time.perf_counter() - t_start
    total_processed = sum(r["processed"] for r in results.values())
    eps = total_processed / max(0.001, total_time)
    print(f"  [Multi-Process] {num_workers} Worker(s): Processed {total_processed}/{num_items} in {total_time:.2f}s -> {eps:.1f} EPS")
    return eps


if __name__ == "__main__":
    multiprocessing.freeze_support()
    print("=" * 70)
    print("DIAGNOSTIC WORKER SCALING BENCHMARK: THREADS VS PROCESSES")
    print("=" * 70)

    print("\n1. Testing Threaded Workers (CPython GIL constrained):")
    th_1 = test_scaling_threaded(1, 30)
    th_2 = test_scaling_threaded(2, 30)
    th_4 = test_scaling_threaded(4, 30)

    print("\n2. Testing Multi-Process Workers (True Multi-Core parallelism):")
    mp_1 = test_scaling_multiprocess(1, 30)
    mp_2 = test_scaling_multiprocess(2, 30)
    mp_4 = test_scaling_multiprocess(4, 30)

    print("\n" + "=" * 70)
    print("SCALING COMPARISON SUMMARY")
    print("=" * 70)
    print(f"Workers | Threaded EPS | Multi-Process EPS | Process Speedup")
    print(f"   1    | {th_1:10.1f}   | {mp_1:15.1f}   | {mp_1/max(0.1, th_1):.2f}x")
    print(f"   2    | {th_2:10.1f}   | {mp_2:15.1f}   | {mp_2/max(0.1, th_2):.2f}x")
    print(f"   4    | {th_4:10.1f}   | {mp_4:15.1f}   | {mp_4/max(0.1, th_4):.2f}x")
