"""
scripts/benchmark_mission4e_endpoints.py
Benchmark real latency (P50, P90, P95, P99) of Mission 4E operational endpoints.
"""

import os
import sys
import time
import statistics
from pathlib import Path

# Setup path
root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
sys.path.insert(0, str(root / "tests"))

os.environ["SOC_IAM_STRICT"] = "true"

from starlette.testclient import TestClient
from soc_dashboard.server import app
from soar.iam.bootstrap import bootstrap_iam
from iam_test_support import TEST_IAM_USERS

def run_benchmarks():
    bootstrap_iam()
    from soar.iam.db import get_iam_db
    from soar.iam.models import User
    from soar.iam.rbac_service import RBACService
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

    # Login as admin to get valid token
    login_res = client.post("/api/v1/auth/login", json={
        "username": TEST_IAM_USERS["admin"]["username"],
        "password": TEST_IAM_USERS["admin"]["password"],
    })
    token = login_res.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    endpoints = [
        ("GET", "/api/v1/overview/metrics", headers, None),
        ("GET", "/api/v1/graph/osg", headers, None),
        ("GET", "/api/v1/approvals", headers, None),
        ("GET", "/api/v1/system/integrations", headers, None),
        ("GET", "/soc1", {}, {"soc_session_token": token}),
    ]

    print("=" * 70)
    print("MISSION 4E OPERATIONAL ENDPOINTS LATENCY BENCHMARK (50 iterations each)")
    print("=" * 70)
    print(f"{'Endpoint':<35} | {'P50 (ms)':<9} | {'P90 (ms)':<9} | {'P95 (ms)':<9} | {'P99 (ms)':<9}")
    print("-" * 70)

    for method, path, hdrs, cookies in endpoints:
        latencies = []
        # Warmup 5 runs
        for _ in range(5):
            if cookies:
                client.get(path, cookies=cookies)
            else:
                client.get(path, headers=hdrs)

        # Benchmark 50 runs
        for _ in range(50):
            t0 = time.perf_counter()
            if cookies:
                r = client.get(path, cookies=cookies)
            else:
                r = client.get(path, headers=hdrs)
            t1 = time.perf_counter()
            if r.status_code not in (200, 202):
                print(f"Error on {path}: status {r.status_code}")
                break
            latencies.append((t1 - t0) * 1000.0)

        latencies.sort()
        n = len(latencies)
        p50 = latencies[int(n * 0.50)]
        p90 = latencies[int(n * 0.90)]
        p95 = latencies[int(n * 0.95)]
        p99 = latencies[min(n - 1, int(n * 0.99))]

        print(f"{path:<35} | {p50:<9.2f} | {p90:<9.2f} | {p95:<9.2f} | {p99:<9.2f}")

    print("=" * 70)

if __name__ == "__main__":
    run_benchmarks()
