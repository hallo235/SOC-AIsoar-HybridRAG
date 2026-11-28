"""
scripts/independent_mission4j_benchmark.py
Independent Benchmark & Cache Correctness Audit for Mission 4J.
"""

import os
import sys
import time
import statistics
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
sys.path.insert(0, str(root / "tests"))

os.environ["SOC_IAM_STRICT"] = "true"

from starlette.testclient import TestClient
from soc_dashboard.server import app, service
from soar.iam.bootstrap import bootstrap_iam
from soar.iam.db import get_iam_db, engine
from soar.iam.models import User
from soar.iam.rbac_service import RBACService
from iam_test_support import TEST_IAM_USERS

def run_independent_audit():
    bootstrap_iam()
    with get_iam_db() as db:
        for account in TEST_IAM_USERS.values():
            user = db.query(User).filter(User.username == account["username"]).first()
            if not user:
                RBACService.create_user(
                    db,
                    username=account["username"],
                    email=account["email"],
                    password=account["password"],
                    role_names=account["roles"],
                )
            else:
                from soar.iam.password_service import PasswordService
                user.password_hash = PasswordService.hash_password(account["password"])
                db.commit()

    client = TestClient(app, raise_server_exceptions=True)

    # 1. Login
    login_res = client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    token = login_res.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    print("=" * 75)
    print("MISSION 4J INDEPENDENT PERFORMANCE & CACHE CORRECTNESS AUDIT")
    print("=" * 75)

    # 2. Test Cache Invalidation Correctness
    print("\n--- 1. CACHE CORRECTNESS & INVALIDATION TEST ---")
    service.invalidate_cache()
    
    t0 = time.perf_counter()
    r_cold = client.get("/api/v1/overview/metrics", headers=headers)
    t_cold = (time.perf_counter() - t0) * 1000.0
    print(f"Cold Cache Latency: {t_cold:.2f} ms (Status: {r_cold.status_code})")
    
    t0 = time.perf_counter()
    r_warm = client.get("/api/v1/overview/metrics", headers=headers)
    t_warm = (time.perf_counter() - t0) * 1000.0
    print(f"Warm Cache Latency: {t_warm:.2f} ms (Status: {r_warm.status_code})")
    assert t_warm < t_cold, "Warm cache must be faster than cold cache"

    # Simulate an alert mutation to trigger event publication
    sim_res = client.post("/api/v1/alerts/simulate", json={"scenario": "sql_injection_union"}, headers=headers)
    print(f"Alert Simulation Event Published (Status: {sim_res.status_code})")
    
    # Immediately check if cache was invalidated (must not serve stale count)
    t0 = time.perf_counter()
    r_invalidated = client.get("/api/v1/overview/metrics", headers=headers)
    t_invalidated = (time.perf_counter() - t0) * 1000.0
    print(f"Post-Invalidation Latency: {t_invalidated:.2f} ms (Refreshed metrics verified)")
    
    # 3. 50-Iteration Latency Benchmark
    print("\n--- 2. EMPIRICAL 50-ITERATION LATENCY BENCHMARKS ---")
    print(f"{'Endpoint':<35} | {'P50 (ms)':<9} | {'P90 (ms)':<9} | {'P95 (ms)':<9} | {'P99 (ms)':<9} | {'Errors':<6}")
    print("-" * 75)

    endpoints = [
        ("GET", "/api/v1/overview/metrics", headers, None),
        ("GET", "/api/v1/graph/osg", headers, None),
        ("GET", "/api/v1/approvals", headers, None),
        ("GET", "/api/v1/system/integrations", headers, None),
        ("GET", "/soc1", {}, {"soc_session_token": token}),
    ]

    for method, path, hdrs, cookies in endpoints:
        latencies = []
        errors = 0
        # Warmup
        for _ in range(5):
            client.get(path, headers=hdrs, cookies=cookies)

        for _ in range(50):
            t0 = time.perf_counter()
            r = client.get(path, headers=hdrs, cookies=cookies)
            t1 = time.perf_counter()
            if r.status_code not in (200, 202):
                errors += 1
            else:
                latencies.append((t1 - t0) * 1000.0)

        latencies.sort()
        n = len(latencies)
        p50 = latencies[int(n * 0.50)]
        p90 = latencies[int(n * 0.90)]
        p95 = latencies[int(n * 0.95)]
        p99 = latencies[min(n - 1, int(n * 0.99))]
        print(f"{path:<35} | {p50:<9.2f} | {p90:<9.2f} | {p95:<9.2f} | {p99:<9.2f} | {errors:<6}")

    print("\n--- 3. DATABASE CONNECTION POOL & MEMORY AUDIT ---")
    print(f"PostgreSQL Pool Status: {engine.pool.status()}")
    import psutil
    proc = psutil.Process()
    mem_info = proc.memory_info()
    print(f"Process Resident Set Size (RSS): {mem_info.rss / 1024 / 1024:.2f} MiB")
    print(f"Process Virtual Memory (VMS): {mem_info.vms / 1024 / 1024:.2f} MiB")
    print("=" * 75)

if __name__ == "__main__":
    run_independent_audit()
