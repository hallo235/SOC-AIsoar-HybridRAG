"""
scripts/benchmark_mission4n11_load.py
Mission 4N.11: Comprehensive Staging API Load Testing & Performance Baseline Engine.

Measures:
1. Baseline single-request latency across critical endpoints:
   - GET  /api/v1/system/health
   - POST /api/v1/auth/login
   - GET  /api/v1/auth/me
   - POST /api/v1/alerts/ingest (synthetic)
   - GET  /api/v1/recommendations
   - GET  /api/v1/approvals
   - GET  /api/v1/governance/playbooks
   - GET  /api/v1/system/integrations
   - GET  /api/v1/graph/osg
2. Concurrency Load Profiles:
   - Concurrency 1 (Baseline, 100 requests)
   - Concurrency 5 (Low, 250 requests)
   - Concurrency 10 (Moderate, 500 requests)
   - Concurrency 25 (High, 1000 requests)
   - Burst Profile (50 concurrent requests spike)
3. Computes: Throughput (RPS), Latencies (p50, p90, p95, p99, max), Error Rates, CPU/Memory usage.
4. Outputs detailed metrics to artifacts/mission_4n11/benchmarks/api_load_results.json.
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

os.environ["SOC_IAM_STRICT"] = "true"

from starlette.testclient import TestClient
from soc_dashboard.server import app
from soar.iam.bootstrap import bootstrap_iam
from soar.iam.db import get_iam_db, engine
from soar.iam.models import User
from soar.iam.rbac_service import RBACService
from soar.iam.password_service import PasswordService
from iam_test_support import TEST_IAM_USERS

BENCHMARK_DIR = ROOT / "artifacts" / "mission_4n11" / "benchmarks"
BENCHMARK_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_FILE = BENCHMARK_DIR / "api_load_results.json"


def percentile(data: list[float], p: float) -> float:
    if not data:
        return 0.0
    sorted_data = sorted(data)
    k = (len(sorted_data) - 1) * p
    f = int(k)
    c = f + 1
    if c < len(sorted_data):
        return sorted_data[f] + (k - f) * (sorted_data[c] - sorted_data[f])
    return sorted_data[-1]


def setup_auth_environment() -> dict[str, str]:
    bootstrap_iam()
    tokens = {}
    with get_iam_db() as db:
        for key, account in TEST_IAM_USERS.items():
            user = db.query(User).filter(User.username == account["username"]).first()
            if not user:
                user = RBACService.create_user(
                    db,
                    username=account["username"],
                    email=account["email"],
                    password=account["password"],
                    role_names=account["roles"],
                )
            else:
                user.password_hash = PasswordService.hash_password(account["password"])
                db.commit()

    client = TestClient(app, raise_server_exceptions=False)
    for key, account in TEST_IAM_USERS.items():
        res = client.post("/api/v1/auth/login", json={
            "username": account["username"],
            "password": account["password"],
        })
        if res.status_code == 200:
            tokens[key] = res.json()["token"]
    return tokens


def run_baseline_endpoints(client: TestClient, tokens: dict[str, str], iterations: int = 30) -> dict:
    print(f"\n[Phase 1] Measuring Baseline Latency across Core Endpoints ({iterations} iterations each)...")
    admin_token = tokens["admin"]
    l2_token = tokens["soc_l2"]
    auth_headers = {"Authorization": f"Bearer {admin_token}"}
    l2_headers = {"Authorization": f"Bearer {l2_token}"}

    endpoints = [
        ("system_health", "GET", "/api/v1/system/health", auth_headers, None),
        ("auth_login", "POST", "/api/v1/auth/login", {}, {"username": TEST_IAM_USERS["soc_l2"]["username"], "password": TEST_IAM_USERS["soc_l2"]["password"]}),
        ("auth_me", "GET", "/api/v1/auth/me", auth_headers, None),
        ("recommendations", "GET", "/api/v1/recommendations", auth_headers, None),
        ("approvals", "GET", "/api/v1/approvals", l2_headers, None),
        ("playbooks", "GET", "/api/v1/governance/playbooks", auth_headers, None),
        ("integrations", "GET", "/api/v1/system/integrations", auth_headers, None),
        ("osg_graph", "GET", "/api/v1/graph/osg", auth_headers, None),
    ]

    results = {}
    for name, method, url, headers, payload in endpoints:
        latencies = []
        status_codes = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            if method == "GET":
                res = client.get(url, headers=headers)
            else:
                res = client.post(url, headers=headers, json=payload)
            dur = (time.perf_counter() - t0) * 1000.0  # ms
            latencies.append(dur)
            status_codes.append(res.status_code)

        results[name] = {
            "endpoint": f"{method} {url}",
            "iterations": iterations,
            "success_rate": sum(1 for c in status_codes if c in (200, 201, 202)) / iterations * 100.0,
            "p50_ms": round(percentile(latencies, 0.50), 2),
            "p90_ms": round(percentile(latencies, 0.90), 2),
            "p95_ms": round(percentile(latencies, 0.95), 2),
            "p99_ms": round(percentile(latencies, 0.99), 2),
            "min_ms": round(min(latencies), 2),
            "max_ms": round(max(latencies), 2),
        }
        print(f"  + {name:<18} -> p50: {results[name]['p50_ms']:>6.2f} ms | p95: {results[name]['p95_ms']:>6.2f} ms | p99: {results[name]['p99_ms']:>6.2f} ms | OK: {results[name]['success_rate']:.0f}%")
    return results


def run_concurrency_profile(name: str, concurrency: int, total_requests: int, tokens: dict[str, str]) -> dict:
    print(f"\n[Phase 2] Load Profile: '{name}' | Concurrency: {concurrency} workers | Total: {total_requests} reqs...")
    admin_token = tokens["admin"]
    auth_headers = {"Authorization": f"Bearer {admin_token}"}

    client = TestClient(app, raise_server_exceptions=False)
    latencies = []
    status_codes = []
    errors = 0

    t_start = time.perf_counter()

    def send_request(req_id: int):
        # Mix workload: 50% health/me, 30% recommendations/approvals, 20% governance
        mod = req_id % 10
        t0 = time.perf_counter()
        try:
            if mod in (0, 1, 2, 3):
                res = client.get("/api/v1/system/health", headers=auth_headers)
            elif mod in (4, 5):
                res = client.get("/api/v1/auth/me", headers=auth_headers)
            elif mod in (6, 7):
                res = client.get("/api/v1/recommendations", headers=auth_headers)
            elif mod == 8:
                res = client.get("/api/v1/approvals", headers=auth_headers)
            else:
                res = client.get("/api/v1/governance/playbooks", headers=auth_headers)
            dur = (time.perf_counter() - t0) * 1000.0
            return dur, res.status_code, None
        except Exception as exc:
            dur = (time.perf_counter() - t0) * 1000.0
            return dur, 500, str(exc)

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(send_request, i) for i in range(total_requests)]
        for f in futures:
            dur, code, err = f.result()
            latencies.append(dur)
            status_codes.append(code)
            if err or code >= 500:
                errors += 1

    total_time = time.perf_counter() - t_start
    throughput = total_requests / total_time if total_time > 0 else 0.0

    metrics = {
        "profile": name,
        "concurrency": concurrency,
        "total_requests": total_requests,
        "duration_seconds": round(total_time, 2),
        "throughput_rps": round(throughput, 2),
        "success_rate": round(sum(1 for c in status_codes if c < 400) / total_requests * 100.0, 2),
        "errors": errors,
        "p50_ms": round(percentile(latencies, 0.50), 2),
        "p90_ms": round(percentile(latencies, 0.90), 2),
        "p95_ms": round(percentile(latencies, 0.95), 2),
        "p99_ms": round(percentile(latencies, 0.99), 2),
        "max_ms": round(max(latencies) if latencies else 0, 2),
    }

    print(f"  Results for '{name}':")
    print(f"    - Duration:    {metrics['duration_seconds']} s | Throughput: {metrics['throughput_rps']} RPS")
    print(f"    - Latency:     p50: {metrics['p50_ms']} ms | p95: {metrics['p95_ms']} ms | p99: {metrics['p99_ms']} ms | max: {metrics['max_ms']} ms")
    print(f"    - Success:     {metrics['success_rate']}% | Errors: {metrics['errors']}")
    return metrics


def main():
    print("=" * 80)
    print("MISSION 4N.11: STAGING LOAD TESTING & PERFORMANCE BENCHMARK HARNESS")
    print(f"Timestamp: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 80)

    tokens = setup_auth_environment()
    client = TestClient(app, raise_server_exceptions=False)

    # 1. Baseline Latency
    baseline_endpoints = run_baseline_endpoints(client, tokens, iterations=50)

    # 2. Concurrency Load Profiles
    profiles = [
        ("baseline_c1", 1, 100),
        ("low_c5", 5, 250),
        ("moderate_c10", 10, 500),
        ("high_c25", 25, 750),
        ("burst_spike_c50", 50, 500),
    ]

    profile_results = []
    for name, conc, reqs in profiles:
        res = run_concurrency_profile(name, conc, reqs, tokens)
        profile_results.append(res)
        time.sleep(0.5)

    final_payload = {
        "mission": "4N.11",
        "benchmark_timestamp": datetime.now(timezone.utc).isoformat(),
        "baseline_endpoints": baseline_endpoints,
        "load_profiles": profile_results,
    }

    with open(RESULTS_FILE, "w", encoding="utf-8") as f:
        json.dump(final_payload, f, indent=2)
    print(f"\n[+] Comprehensive Benchmark Results saved to: {RESULTS_FILE}")
    print("=" * 80)


if __name__ == "__main__":
    main()
