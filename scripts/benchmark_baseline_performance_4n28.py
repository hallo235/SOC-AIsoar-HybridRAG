"""
scripts/benchmark_baseline_performance_4n28.py
Mission 4N.27 -> 4N.28 Full-Stack Baseline Performance Benchmarking.
Measures P50, P95, P99 latency and resource utilization across:
1. API Layer (Starlette TestClient with authenticated sessions).
2. PostgreSQL Database Queries & Connection Pool.
3. Neo4j SKG/OSG Queries.
4. ChromaDB Vector & BM25 Lexical Retrieval.
5. Hybrid RAG End-to-End Pipeline.
6. AI Analyst Planning & Recommendation Engine.
"""

from __future__ import annotations

import json
import os
import platform
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from starlette.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

# Import application components
from soc_dashboard.server import app
from soar.iam.db import get_iam_db, engine as iam_engine
from sqlalchemy import text
from soar.knowledge_retriever import knowledge_retriever
from soar.hybrid_rag import (
    build_retrieval_query,
    fuse_evidence,
    get_default_index,
    retrieve_log_evidence,
    retrieve_vector_evidence,
)
from soar.attack_classifier import classify_alert
from soar.investigation_planner import investigation_planner
from soar.recommendation_engine import recommendation_engine


def calculate_percentiles(latencies: List[float]) -> Dict[str, float]:
    if not latencies:
        return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "mean": 0.0, "min": 0.0, "max": 0.0}
    sorted_l = sorted(latencies)
    n = len(sorted_l)
    return {
        "p50": round(sorted_l[int(n * 0.50)], 2),
        "p95": round(sorted_l[min(int(n * 0.95), n - 1)], 2),
        "p99": round(sorted_l[min(int(n * 0.99), n - 1)], 2),
        "mean": round(sum(sorted_l) / n, 2),
        "min": round(sorted_l[0], 2),
        "max": round(sorted_l[-1], 2),
    }


def setup_auth_token() -> str:
    import hashlib
    import secrets
    from datetime import datetime, timezone, timedelta
    from soar.iam.models import Session, User
    with get_iam_db() as db:
        u = db.query(User).filter(User.username == "admin").first()
        if u is None:
            raise SystemExit("admin user not found in the isolated IAM database")
        token = secrets.token_urlsafe(32)
        thash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        s = Session(
            user_id=u.id,
            token_hash=thash,
            created_at=now,
            expires_at=now + timedelta(hours=1),
            last_activity_at=now,
        )
        db.add(s)
        db.commit()
    return token


def benchmark_api_endpoints(client: TestClient, runs: int = 30) -> Dict[str, Any]:
    print("\n--- 1. BENCHMARKING API LAYER ---")
    admin_token = setup_auth_token()
    auth_headers = {"Authorization": f"Bearer {admin_token}"}

    endpoints = [
        ("GET", "/api/v1/system/health", {}, "public_health"),
        ("GET", "/api/v1/system/liveness", {}, "public_liveness"),
        ("GET", "/api/v1/system/readiness", {}, "public_readiness"),
        ("GET", "/api/v1/governance/playbooks", {}, "unauth_governance_401"),
        ("GET", "/api/alerts", auth_headers, "auth_alerts_list_all"),
        ("GET", "/api/alerts?limit=50", auth_headers, "auth_alerts_paged_50"),
        ("GET", "/api/alerts?limit=20", auth_headers, "auth_alerts_paged_20"),
        ("GET", "/api/history", auth_headers, "auth_history_list"),
        ("GET", "/api/v1/approvals", auth_headers, "auth_approvals_list_all"),
        ("GET", "/api/v1/approvals?status=PENDING&limit=20", auth_headers, "auth_approvals_pending_20"),
        ("GET", "/api/v1/governance/playbooks", auth_headers, "auth_playbooks_list"),
        ("GET", "/api/v1/governance/knowledge/domains", auth_headers, "auth_knowledge_domains"),
    ]

    api_results = {}
    for method, path, headers, label in endpoints:
        latencies: List[float] = []
        status_code = 0
        response_size = 0
        for _ in range(runs):
            t0 = time.perf_counter()
            resp = client.get(path, headers=headers)
            lat_ms = (time.perf_counter() - t0) * 1000
            status_code = resp.status_code
            response_size = len(resp.content)
            if status_code in (200, 201, 401, 403):  # Auth required or success
                latencies.append(lat_ms)
        stats = calculate_percentiles(latencies)
        stats["status_code"] = status_code
        stats["response_bytes"] = response_size
        stats["samples"] = len(latencies)
        api_results[f"{label}:{path}"] = stats
        print(f"  {label:24} {path:35} -> P50: {stats['p50']:6.2f}ms | P95: {stats['p95']:6.2f}ms | Bytes: {response_size:<7} (Status: {status_code})")

    return api_results


def benchmark_postgresql(runs: int = 50) -> Dict[str, Any]:
    print("\n--- 2. BENCHMARKING POSTGRESQL DATABASE ---")
    queries = {
        "soar_alerts_top_50": "SELECT alert_id, severity, occurred_at FROM soar_alerts ORDER BY occurred_at DESC LIMIT 50",
        "soar_alerts_count": "SELECT COUNT(*) FROM soar_alerts",
        "soar_recommendations_recent": "SELECT recommendation_id, alert_id, severity, confidence FROM soar_recommendations ORDER BY created_at DESC LIMIT 50",
        "soar_approvals_pending": "SELECT approval_id, action, status, requested_by FROM soar_approvals WHERE status = 'PENDING' LIMIT 50",
        "iam_audit_logs_recent": "SELECT id, action, actor_user_id, timestamp FROM iam_audit_logs ORDER BY timestamp DESC LIMIT 50",
        "soar_playbook_definitions": "SELECT playbook_id, name, current_version, status FROM soar_playbook_definitions",
    }

    db_results = {}
    with get_iam_db() as session:
        for q_name, sql in queries.items():
            latencies: List[float] = []
            row_count = 0
            for _ in range(runs):
                t0 = time.perf_counter()
                rows = session.execute(text(sql)).fetchall()
                lat_ms = (time.perf_counter() - t0) * 1000
                latencies.append(lat_ms)
                row_count = len(rows)
            stats = calculate_percentiles(latencies)
            stats["rows_returned"] = row_count
            stats["samples"] = len(latencies)
            db_results[q_name] = stats
            print(f"  {q_name:30} -> P50: {stats['p50']:6.2f}ms | P95: {stats['p95']:6.2f}ms | P99: {stats['p99']:6.2f}ms (Rows: {row_count})")

    pool: Any = iam_engine.pool  # QueuePool exposes size/checkedin/checkedout/overflow
    pool_status = {
        "pool_size": pool.size(),
        "checked_in": pool.checkedin(),
        "checked_out": pool.checkedout(),
        "overflow": pool.overflow(),
    }
    print(f"  Connection Pool Status: {pool_status}")
    return {"queries": db_results, "pool_status": pool_status}


def benchmark_neo4j(runs: int = 15) -> Dict[str, Any]:
    print("\n--- 3. BENCHMARKING NEO4J GRAPH QUERIES ---")
    retriever = knowledge_retriever
    queries = [
        ("sqli_technique_lookup", {"attack_type": "sqli", "url_path": "/products?id=1 UNION SELECT 1", "src_ip": "192.168.1.100"}),
        ("xss_technique_lookup", {"attack_type": "xss", "url_path": "/search?q=<script>alert(1)</script>", "src_ip": "192.168.1.101"}),
        ("lfi_technique_lookup", {"attack_type": "lfi", "url_path": "/view?file=../../../../etc/passwd", "src_ip": "192.168.1.102"}),
    ]

    neo4j_results = {}
    for name, alert_dict in queries:
        latencies: List[float] = []
        hits = 0
        status = ""
        source = ""
        for _ in range(runs):
            t0 = time.perf_counter()
            res = retriever.retrieve_for_alert(alert_dict, allow_live=True)
            lat_ms = (time.perf_counter() - t0) * 1000
            latencies.append(lat_ms)
            hits = len(res.evidence)
            status = res.status
            source = res.source
        stats: Dict[str, Any] = dict(calculate_percentiles(latencies))
        stats["hits"] = hits
        stats["status"] = status
        stats["source"] = source
        neo4j_results[name] = stats
        print(f"  {name:30} -> P50: {stats['p50']:6.2f}ms | P95: {stats['p95']:6.2f}ms | Hits: {hits} (Source: {source})")

    return neo4j_results


def benchmark_chroma_and_bm25(runs: int = 50) -> Dict[str, Any]:
    print("\n--- 4. BENCHMARKING CHROMADB & BM25 RETRIEVAL ---")
    index = get_default_index(refresh=True)
    test_queries = [
        "SQL injection union select web application attack",
        "Mimikatz credential dumping lsass memory access",
        "gpupdate defrag routine administrative baseline",
    ]

    retrieval_results = {}
    for q in test_queries:
        latencies: List[float] = []
        hits = 0
        for _ in range(runs):
            t0 = time.perf_counter()
            scored = index.search(q, k=4)
            lat_ms = (time.perf_counter() - t0) * 1000
            latencies.append(lat_ms)
            hits = len(scored)
        stats: Dict[str, Any] = dict(calculate_percentiles(latencies))
        stats["hits"] = hits
        stats["query"] = q
        retrieval_results[q[:30]] = stats
        print(f"  Query: '{q[:35]}...' -> P50: {stats['p50']:6.2f}ms | P95: {stats['p95']:6.2f}ms | Hits: {hits}")

    return retrieval_results


def benchmark_hybrid_rag_and_ai(runs: int = 30) -> Dict[str, Any]:
    print("\n--- 5. BENCHMARKING HYBRID RAG & AI REASONING PIPELINE ---")
    sample_alert = {
        "alert_id": "bench-alert-001",
        "rule_id": "100201",
        "description": "SQL Injection attempt detected on /products endpoint",
        "command_line": "",
        "url_path": "/products?id=1 UNION SELECT null, version()--",
        "src_ip": "192.168.1.150",
        "attack_type": "sqli",
        "severity": "HIGH",
    }

    rag_latencies: List[float] = []
    plan_latencies: List[float] = []
    rec_latencies: List[float] = []
    end_to_end_latencies: List[float] = []

    for _ in range(runs):
        t_start = time.perf_counter()

        # Step 1: Classification & Query
        cls_res = classify_alert(sample_alert)
        query = build_retrieval_query(sample_alert, cls_res)

        # Step 2: Planning
        t_plan = time.perf_counter()
        plan = investigation_planner.create_plan(sample_alert)
        plan_latencies.append((time.perf_counter() - t_plan) * 1000)

        # Step 3: Hybrid RAG
        t_rag = time.perf_counter()
        rep_log, items_log = retrieve_log_evidence(sample_alert, cls_res)
        rep_vec, items_vec = retrieve_vector_evidence(query)
        rag_res = fuse_evidence(cls_res, [(rep_log, items_log), (rep_vec, items_vec)])
        investigation_planner.evaluate_hypotheses_with_evidence(plan, rag_res.evidence)
        rag_latencies.append((time.perf_counter() - t_rag) * 1000)

        # Step 4: Governed Recommendation
        t_rec = time.perf_counter()
        recommendation_engine.generate_recommendation(
            alert=sample_alert,
            cls_dict=cls_res.to_dict(),
            rag_result=rag_res,
            plan=plan,
        )
        rec_latencies.append((time.perf_counter() - t_rec) * 1000)

        end_to_end_latencies.append((time.perf_counter() - t_start) * 1000)

    stats_plan = calculate_percentiles(plan_latencies)
    stats_rag = calculate_percentiles(rag_latencies)
    stats_rec = calculate_percentiles(rec_latencies)
    stats_e2e = calculate_percentiles(end_to_end_latencies)

    print(f"  Planner Latency        -> P50: {stats_plan['p50']:6.2f}ms | P95: {stats_plan['p95']:6.2f}ms")
    print(f"  Hybrid RAG Latency     -> P50: {stats_rag['p50']:6.2f}ms | P95: {stats_rag['p95']:6.2f}ms")
    print(f"  Recommendation Latency -> P50: {stats_rec['p50']:6.2f}ms | P95: {stats_rec['p95']:6.2f}ms")
    print(f"  Total Pipeline Latency -> P50: {stats_e2e['p50']:6.2f}ms | P95: {stats_e2e['p95']:6.2f}ms")

    return {
        "planner": stats_plan,
        "hybrid_rag": stats_rag,
        "recommendation": stats_rec,
        "end_to_end_pipeline": stats_e2e,
    }


def get_system_resources() -> Dict[str, Any]:
    return {
        "os": platform.system(),
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count() or 4,
        "pid": os.getpid(),
    }


def main():
    print("=" * 80)
    print("🚀 MISSION 4N.28: FORENSIC BASELINE PERFORMANCE BENCHMARK")
    print("=" * 80)

    client = TestClient(app, raise_server_exceptions=False)
    resources_before = get_system_resources()

    api_stats = benchmark_api_endpoints(client)
    db_stats = benchmark_postgresql()
    neo4j_stats = benchmark_neo4j()
    chroma_stats = benchmark_chroma_and_bm25()
    pipeline_stats = benchmark_hybrid_rag_and_ai()

    resources_after = get_system_resources()

    output = {
        "benchmark_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "system_resources": {
            "before": resources_before,
            "after": resources_after,
        },
        "api_benchmarks": api_stats,
        "database_benchmarks": db_stats,
        "neo4j_benchmarks": neo4j_stats,
        "chroma_bm25_benchmarks": chroma_stats,
        "hybrid_rag_ai_pipeline": pipeline_stats,
    }

    out_file = REPO_ROOT / "data" / "evaluation" / "baseline_performance_4n28.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    print("\n" + "=" * 80)
    print(f"🎉 Baseline performance benchmark complete. Saved to: {out_file.relative_to(REPO_ROOT)}")
    print(f"OS: {resources_after['os']} | CPU Cores: {resources_after['cpu_count']}")
    print("=" * 80)


if __name__ == "__main__":
    main()
