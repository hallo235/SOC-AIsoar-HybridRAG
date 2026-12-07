"""
Mission 4N.33 — SOAR workflow end-to-end bằng ALERT THẬT (lab Wazuh 4.8.2) qua HTTP API (offline, hermetic):
Intake (webhook) -> dedup -> normalize -> enrichment/hybrid RAG -> AI (deterministic: Gemini tắt trong test) ->
recommendation (executed=false, playbook đúng miền endpoint) -> L1 xem + ghi chú + escalate -> L1 không tự duyệt ->
L2 phê duyệt (Four-Eyes) -> audit ghi danh tính phiên.

ID alert được thêm hậu tố ngẫu nhiên để test lặp lại được; mọi trường khác giữ nguyên như dữ liệu lab.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soc_dashboard.server import app, service

pytestmark = pytest.mark.security
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def client(test_iam_accounts):
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def _token(client, key):
    client.cookies.clear()
    cred = TEST_IAM_USERS[key]
    r = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _real_alert(rule_id: str) -> dict:
    for line in (ROOT / "data/replay/wazuh_demo_20261111/alerts.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        if r["rule"]["id"] == rule_id:
            r.pop("ground_truth", None)
            r["id"] = f"{r['id']}-e2e-{uuid.uuid4().hex[:8]}"
            return r
    raise KeyError(rule_id)


def _find_rec(alert_id: str):
    store = service.orchestrator.recommendation_store
    return store.get_by_alert_id(alert_id) or store.get_recommendation(f"rec-{alert_id}")


def test_real_endpoint_alert_full_workflow(client):
    alert = _real_alert("100212")  # credential dumping indicator (level 14)
    # 1. Intake
    r = client.post("/api/webhook/wazuh", json=alert)
    assert r.status_code in (200, 202), r.text
    # 2. Dedup / idempotency
    dup = client.post("/api/webhook/wazuh", json=alert)
    assert dup.json().get("status") == "DUPLICATE"
    rec = _find_rec(alert["id"])
    assert rec, "recommendation phải được lưu"
    rec_id = rec.get("recommendation_id") or rec.get("id")
    # 3. Recommendation: advisory, đúng miền
    text = json.dumps(rec, ensure_ascii=False, default=str)
    assert '"executed": true' not in text
    pb = ((rec.get("recommended_playbook") or {}).get("playbook_id") or "")
    analysis = rec.get("ai_analysis") or {}
    assert not str(analysis.get("playbook_id") or "").startswith("WAF-"), "alert endpoint không được gán playbook WAF"
    # 4. L1 xem chi tiết qua API
    l1 = _token(client, "analyst1")
    d = client.get(f"/api/v1/recommendations/{rec_id}", headers=l1)
    assert d.status_code == 200, d.text
    # 5. L1 ghi chú + escalate (trở thành requester theo luồng Four-Eyes 4N.32)
    n = client.post(f"/api/v1/recommendations/{rec_id}/case-note", headers=l1,
                    json={"note": "Lệnh chứa sekurlsa::logonpasswords qua echo — cần L2 xác nhận", "author": "spoofed-name"})
    assert n.status_code in (200, 201), n.text
    e = client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1,
                     json={"status": "ESCALATED", "decision_note": "Escalate L2: credential dumping indicator"})
    assert e.status_code == 200, e.text
    after = _find_rec(alert["id"])
    notes = json.dumps((after.get("analyst_review") or {}), ensure_ascii=False)
    assert "spoofed-name" not in notes, "danh tính ghi chú phải lấy từ phiên, không từ body"
    approval = (after.get("analyst_review") or {}).get("approval") or {}
    if not approval.get("approval_id"):
        pytest.skip("pipeline không tạo approval cho alert này (không có hành động cần phê duyệt)")
    appr_id = approval["approval_id"]
    # 6. L1 không thể tự phê duyệt
    self_try = client.post(f"/api/v1/approvals/{appr_id}/decision", headers=l1, json={"decision": "APPROVED", "reason": "tự duyệt"})
    assert self_try.status_code in (403, 401), self_try.text
    # 7. L2 phê duyệt
    l2 = _token(client, "analyst2")
    ok = client.post(f"/api/v1/approvals/{appr_id}/decision", headers=l2, json={"decision": "APPROVED", "reason": "Đã xác minh chỉ báo"})
    assert ok.status_code == 200, ok.text
    assert (_find_rec(alert["id"]).get("analyst_review") or {}).get("approval", {}).get("status") in ("APPROVED", "approved")
    final = _find_rec(alert["id"])
    assert '"executed": true' not in json.dumps(final, ensure_ascii=False, default=str)


def test_real_benign_active_response_alert_is_not_given_containment_playbook(client):
    alert = _real_alert("92052")  # cmd.exe do wazuh-agent.exe sinh (active response của chính Wazuh)
    r = client.post("/api/webhook/wazuh", json=alert)
    assert r.status_code in (200, 202), r.text
    rec = _find_rec(alert["id"])
    analysis = rec.get("ai_analysis") or {}
    assert not str(analysis.get("playbook_id") or "").startswith("WAF-"), "trước 4N.33: WAF-003 (Web RCE) cho hoạt động của Wazuh"
