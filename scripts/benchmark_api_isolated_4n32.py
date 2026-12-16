"""
scripts/benchmark_api_isolated_4n32.py — Mission 4N.32: đo độ trễ API trên PostgreSQL CÔ LẬP (không bao giờ là soar_db).

An toàn (bắt buộc, kiểm tra trước khi import code dự án):
  * IAM_DATABASE_URL phải được truyền qua --db-url và chứa chuỗi "ephemeral" hoặc "_bench" (từ chối DB khác).
  * GOOGLE_API_KEY / GEMINI_API_KEY / NEO4J_* bị ép rỗng trước khi load_dotenv chạy (dotenv không ghi đè biến đã có)
    -> không gọi Gemini, không gọi Neo4j Aura.
  * Mọi kết nối mạng ngoài loopback bị chặn ở tầng socket.
  * SOAR_RECOMMENDATION_DB bị gỡ để store dùng PostgresRecommendationStore (đo đúng đường production).

Đo: Starlette TestClient in-process (không có mạng/TLS/Nginx) -> số liệu là độ trễ ỨNG DỤNG + PostgreSQL cục bộ,
không phải độ trễ end-to-end trên staging.

Cách chạy:
  python scripts/benchmark_api_isolated_4n32.py --db-url postgresql+psycopg://soar_test@127.0.0.1:55432/soar_m4n32_ephemeral \
      --alerts 200 --samples 50 --out docs/engineering/mission_4n32/evidence/11_api_benchmark_isolated.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import statistics
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _guard_environment(db_url: str) -> None:
    if not any(tag in db_url for tag in ("ephemeral", "_bench")):
        raise SystemExit(f"Từ chối: --db-url phải trỏ tới DB benchmark cô lập (chứa 'ephemeral' hoặc '_bench'): {db_url}")
    os.environ["IAM_DATABASE_URL"] = db_url
    os.environ.pop("SOAR_RECOMMENDATION_DB", None)
    for key in ("GOOGLE_API_KEY", "GEMINI_API_KEY", "NEO4J_URI", "NEO4J_USERNAME", "NEO4J_PASSWORD", "NEO4J_DATABASE"):
        os.environ[key] = ""
    os.environ["SOAR_ENABLE_LIVE_ENRICHMENT"] = "false"
    os.environ["SOC_IAM_STRICT"] = "true"
    os.environ["CHROMA_DB_DIR"] = str(ROOT / "scratch" / "no-chroma-for-benchmark")

    real_connect = socket.socket.connect

    def loopback_only(sock, address):
        host = address[0] if isinstance(address, tuple) else address
        if str(host) not in ("127.0.0.1", "::1", "localhost"):
            raise ConnectionRefusedError(f"benchmark: chặn kết nối mạng ngoài loopback tới {host}")
        return real_connect(sock, address)

    socket.socket.connect = loopback_only  # type: ignore[assignment]


def _pct(values, p):
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(p / 100.0 * len(ordered))) - 1))
    return round(ordered[idx], 3)


def _summ(samples, sizes, codes):
    return {
        "samples": len(samples),
        "p50_ms": _pct(samples, 50), "p95_ms": _pct(samples, 95), "p99_ms": _pct(samples, 99),
        "mean_ms": round(statistics.mean(samples), 3), "max_ms": round(max(samples), 3),
        "throughput_rps_sequential": round(len(samples) / (sum(samples) / 1000.0), 1),
        "payload_bytes_median": int(statistics.median(sizes)),
        "error_rate": round(sum(1 for c in codes if c >= 500) / len(codes), 4),
        "status_codes": sorted(set(codes)),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db-url", required=True)
    ap.add_argument("--alerts", type=int, default=200)
    ap.add_argument("--samples", type=int, default=50)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    _guard_environment(args.db_url)

    sys.path.insert(0, str(ROOT))
    from starlette.testclient import TestClient

    from soar.iam.db import engine
    from soar.iam.rbac_service import RBACService
    from soar.iam.db import get_iam_db
    from soar.iam.models import User
    from soc_dashboard.server import app, service

    assert engine.dialect.name == "postgresql", engine.dialect.name
    assert "ephemeral" in str(engine.url) or "_bench" in str(engine.url)

    password = "Bench-" + uuid.uuid4().hex + "!Aa1"
    users = {"bench_l2": ["SENIOR_SOC_ANALYST"], "bench_mgr": ["SOC_MANAGER"]}
    with get_iam_db() as db:
        for name, roles in users.items():
            if not db.query(User).filter(User.username == name).first():
                ok, err, _ = RBACService.create_user(db, username=name, email=f"{name}@example.test", password=password,
                                                     display_name=name, role_names=roles, must_change_password=False)
                if not ok:
                    raise SystemExit(f"seed user {name}: {err}")
            else:
                user = db.query(User).filter(User.username == name).first()
                if user is not None:
                    RBACService.admin_reset_password(db, user.id, password, must_change_password=False)

    seed_started = time.perf_counter()
    approval_ids = []
    for i in range(args.alerts):
        raw = {
            "id": f"bench-{uuid.uuid4().hex[:12]}", "timestamp": "2026-11-22T08:00:00Z",
            "rule": {"id": "31101", "level": 11, "description": "Web path traversal attempt"},
            "agent": {"name": f"web-{i % 7:02d}", "ip": "10.0.0.12"},
            "data": {"srcip": f"198.51.100.{i % 250 + 1}", "url": "/admin/../../../etc/passwd", "method": "GET"},
        }
        res = service.orchestrator.process_raw_alert(raw, source="wazuh", is_mock=True)
        if res.approval_request:
            approval_ids.append((res.approval_request["approval_id"], res.approval_request["event_id"]))
    seed_seconds = time.perf_counter() - seed_started

    results = {}
    with TestClient(app, raise_server_exceptions=False) as client:
        tok = client.post("/api/v1/auth/login", json={"username": "bench_l2", "password": password}).json().get("token")
        mgr = client.post("/api/v1/auth/login", json={"username": "bench_mgr", "password": password}).json().get("token")
        if not tok or not mgr:
            raise SystemExit("đăng nhập benchmark thất bại")
        h = {"Authorization": f"Bearer {tok}"}
        recs = client.get("/api/v1/recommendations?limit=1", headers=h).json()
        rec_list = recs if isinstance(recs, list) else recs.get("items") or recs.get("recommendations") or []
        rec_id = rec_list[0]["recommendation_id"] if rec_list else None
        endpoints = {
            "GET /api/health": "/api/health",
            "GET /api/v1/recommendations?limit=50": "/api/v1/recommendations?limit=50",
            # Request của console TRƯỚC 4N.32 (mặc định limit=100, đầy đủ) và SAU 4N.32 (summary, limit=200).
            "GET /api/v1/recommendations (console before 4N.32)": "/api/v1/recommendations",
            "GET /api/v1/recommendations?view=summary&limit=200 (console after 4N.32)": "/api/v1/recommendations?view=summary&limit=200",
            "GET /api/v1/approvals?limit=100": "/api/v1/approvals?limit=100",
            "GET /api/v1/overview/metrics": "/api/v1/overview/metrics",
        }
        if rec_id:
            endpoints["GET /api/v1/recommendations/{id}"] = f"/api/v1/recommendations/{rec_id}"
        for label, path in endpoints.items():
            client.get(path, headers=h)  # warm-up
            lat, sizes, codes = [], [], []
            for _ in range(args.samples):
                t0 = time.perf_counter()
                r = client.get(path, headers=h)
                lat.append((time.perf_counter() - t0) * 1000.0)
                sizes.append(len(r.content))
                codes.append(r.status_code)
            results[label] = _summ(lat, sizes, codes)

        # Luồng Four-Eyes đã sửa ở 4N.32: escalate (L2) rồi quyết định (manager) — ghi bền vững qua PostgreSQL.
        lat_esc, lat_dec, codes_dec, sizes_dec = [], [], [], []
        hm = {"Authorization": f"Bearer {mgr}"}
        for approval_id, event_id in approval_ids[: args.samples]:
            rec = service.orchestrator.recommendation_store.get_by_alert_id(event_id)
            if not rec:
                continue
            t0 = time.perf_counter()
            client.patch(f"/api/v1/recommendations/{rec['recommendation_id']}/status", headers=h, json={"status": "ESCALATED"})
            lat_esc.append((time.perf_counter() - t0) * 1000.0)
            t0 = time.perf_counter()
            r = client.post(f"/api/v1/approvals/{approval_id}/decision", headers=hm, json={"decision": "APPROVED"})
            lat_dec.append((time.perf_counter() - t0) * 1000.0)
            codes_dec.append(r.status_code)
            sizes_dec.append(len(r.content))
        if lat_dec:
            results["PATCH /api/v1/recommendations/{id}/status (ESCALATED)"] = _summ(lat_esc, [0], [200])
            results["POST /api/v1/approvals/{id}/decision"] = _summ(lat_dec, sizes_dec, codes_dec)

    report = {
        "mission": "4N.32",
        "environment": {
            "kind": "LOCAL_ISOLATED (in-process TestClient + ephemeral PostgreSQL on loopback)",
            "postgres_server_version": engine.dialect.server_version_info,
            "os": platform.platform(), "python": sys.version.split()[0], "cpu_count": os.cpu_count(),
            "gemini_called": False, "neo4j_called": False,
        },
        "seed": {"alerts_processed": args.alerts, "approvals_created": len(approval_ids),
                 "seed_seconds": round(seed_seconds, 2),
                 "orchestrator_alerts_per_second_sequential": round(args.alerts / seed_seconds, 1)},
        "endpoints": results,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    text = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
