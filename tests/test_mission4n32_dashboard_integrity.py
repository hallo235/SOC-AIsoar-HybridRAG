"""
tests/test_mission4n32_dashboard_integrity.py
Mission 4N.32 — tính toàn vẹn dữ liệu dashboard và XSS trong handler inline.

F-14  19 handler on*="f('${esc(x)}')": esc() không bảo vệ chuỗi JS trong thuộc tính (entity được giải mã trước khi
      chạy JS) -> giá trị alert/observable do attacker kiểm soát thực thi được JS (PoC: scripts/poc_inline_handler_xss_4n32.js).
F-15  KPI/giá trị giả hard-code: mtta=1.8 / mtti=4.2 ở API; '12', '100+', '4', '420+', '~380' tok, host
      'ecommerce-web-production', IP '198.51.100.88' ở UI/API.
F-16  /api/v1/overview/metrics đếm trên list_recommendations(limit=1000) -> sai khi > 1000 bản ghi.
F-17  /api/v1/recommendations: limit không giới hạn / không phải số -> 500; payload ~78 KB mỗi bản ghi.
"""

from __future__ import annotations

import json

import os
import re
import shutil
import uuid
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soar.recommendation.store import RecommendationStore
from soc_dashboard.server import app, service

ROOT = Path(__file__).resolve().parent.parent
from console_source import console_source  # MAINT-01: markup + css + js

SOC1 = console_source()
HANDLER_RE = re.compile(r'on(?:click|change|input|submit|keyup|keydown)="[^"]*\$\{[^"]*"')


def test_inline_handlers_never_interpolate_html_escaped_js_strings():
    offenders = [m.group(0) for m in HANDLER_RE.finditer(SOC1) if "'${" in m.group(0)]
    assert not offenders, "đối số handler inline phải dùng ${jsArg(...)}:\n" + "\n".join(offenders)
    assert "const jsArg = (s) => esc(JSON.stringify(" in SOC1


@pytest.mark.skipif(shutil.which("node") is None, reason="cần Node.js để chạy PoC")
def test_inline_handler_xss_poc_confirms_jsarg_is_safe():
    import subprocess

    proc = subprocess.run(["node", str(ROOT / "scripts" / "poc_inline_handler_xss_4n32.js")],
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OLD(esc) pwned=1" in proc.stdout  # mẫu cũ khai thác được
    assert "NEW(jsArg) pwned=1" not in proc.stdout


@pytest.mark.parametrize("fake", ["198.51.100.88", "ecommerce-web-production", "staging-web-srv01", "RULE-WAF-001",
                                  "textContent = '12'", "textContent = '100+'", "textContent = '4'",
                                  "textContent = '420+'", "'~380'"])
def test_console_contains_no_fabricated_defaults_or_kpis(fake):
    assert fake not in SOC1


@pytest.fixture(scope="module")
def client(test_iam_accounts):
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as c:
        cred = TEST_IAM_USERS["soc_l2"]
        token = c.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]}).json()["token"]
        c.headers.update({"Authorization": f"Bearer {token}"})
        yield c
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def _seed_alert():
    raw = {"id": f"m4n32-dash-{uuid.uuid4().hex[:10]}", "timestamp": "2026-11-22T08:00:00Z",
           "rule": {"id": "31101", "level": 11, "description": "Web path traversal attempt"},
           "agent": {"name": "web-01", "ip": "10.0.0.12"},
           "data": {"srcip": "198.51.100.23", "url": "/admin/../../../etc/passwd", "method": "GET"}}
    return service.orchestrator.process_raw_alert(raw, source="wazuh", is_mock=True)


def test_overview_metrics_has_no_fabricated_mtta_mtti(client):
    _seed_alert()
    m = client.get("/api/v1/overview/metrics").json()
    # KPI-01: values come from persisted timestamps only — never constants (the old fake 1.8 / 4.2)
    from soar.soc_metrics import human_duration
    r = m["response_metrics"]
    assert m["mtta"] == human_duration(r["mtta_seconds"]) and m["mtti"] == human_duration(r["mtti_seconds"])
    assert m["mtta"] not in ("1.8", "4.2", 1.8, 4.2) and m["mtti"] not in ("1.8", "4.2", 1.8, 4.2)
    assert m["mtta_mtti_status"] in ("MEASURED", "WAITING_ONLY", "NO_DATA")
    if r["mtta_samples"] == 0:
        assert m["mtta"] is None


def test_aggregate_metrics_counts_whole_table_beyond_1000_rows(tmp_path):
    store = RecommendationStore(str(tmp_path / "agg.db"))
    with store._get_connection() as conn:
        rows = [(f"rec-{i}", f"c-{i}", f"a-{i}", f"fp-{i}", "wazuh", "mock", "web", "sqli",
                 "HIGH" if i % 2 else "LOW", 0.9, 70, "s", "[]", "[]", "{}", "[]", "advisory",
                 "NEW", '{"approval": {"status": "PENDING"}}' if i % 3 == 0 else "{}", "{}",
                 "2026-11-22T00:00:00Z", "2026-11-22T00:00:00Z") for i in range(1203)]
        cols = ("recommendation_id, correlation_id, alert_id, fingerprint, source, source_mode, domain, attack_type, "
                "severity, confidence, risk_score, summary, evidence_json, knowledge_refs_json, playbook_json, "
                "proposed_actions_json, execution_mode, status, analyst_review_json, source_alert_json, created_at, updated_at")
        conn.executemany(f"INSERT INTO recommendations ({cols}) VALUES (" + ",".join("?" * 22) + ")", rows)
        conn.commit()
    agg = store.aggregate_metrics()
    assert agg["total"] == 1203
    assert agg["severity_counts"] == {"HIGH": 601, "LOW": 602}
    assert agg["status_counts"] == {"NEW": 1203}
    assert agg["pending_approvals"] == 401


def test_recommendation_list_limit_is_bounded_and_validated(client):
    _seed_alert()
    assert client.get("/api/v1/recommendations?limit=abc").status_code == 400
    body = client.get("/api/v1/recommendations?limit=100000").json()
    assert body["limit"] == 500
    assert body["total_available"] >= len(body["recommendations"])


def test_summary_view_drops_heavy_fields_and_detail_endpoint_restores_them(client):
    _seed_alert()
    full = client.get("/api/v1/recommendations?limit=5").json()
    summ = client.get("/api/v1/recommendations?limit=5&view=summary").json()
    assert summ["view"] == "summary" and full["view"] == "full"
    item = summ["recommendations"][0]
    assert item["detail_loaded"] is False
    for heavy in ("recommended_playbook", "analysis", "audit_trail", "hybrid_rag", "evidence"):
        assert heavy not in item
    for needed in ("recommendation_id", "severity", "processing_status", "recommended_action", "approval", "host"):
        assert needed in item
    assert len(client.get("/api/v1/recommendations?limit=5&view=summary").content) < len(
        client.get("/api/v1/recommendations?limit=5").content) / 2
    detail = client.get(f"/api/v1/recommendations/{item['recommendation_id']}").json()
    assert "recommended_playbook" in detail


def test_summary_view_is_compact_and_still_feeds_the_cases_view(client):
    """OPT-03: analyst_review/case_file/thehive/tasks/... made a "summary" record ~14.5 KB (6.2 MB per 500).
    The list keeps case_meta + task_progress for the Cases view; the investigation lazy-loads the full case file."""
    _seed_alert()
    item = client.get("/api/v1/recommendations?limit=1&view=summary").json()["recommendations"][0]
    for gone in ("analyst_review", "case_file", "thehive", "tasks", "observables", "notes", "extracted_entities"):
        assert gone not in item, gone
    assert set(item["task_progress"]) == {"done", "total"} and isinstance(item["case_meta"], dict)
    assert len(json.dumps(item)) < 6000
    detail = client.get(f"/api/v1/recommendations/{item['recommendation_id']}").json()
    assert "case_file" in detail or "analyst_review" in detail
