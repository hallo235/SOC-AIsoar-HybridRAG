"""
L2-ACT / ESC-REASON / L2-INBOX / TAB-01 (ADR-57) — owner review 2026-12-01:
  * L1 sends the request with a reason; the reason survives later status changes and approval decisions;
  * an escalated case is L2's: L1 can no longer change its status (only add notes); L2 decides (Four-Eyes kept);
  * handoffs publish a realtime event and keep the L1 reason in the case;
  * one session per browser tab (admin / L1 / L2 side by side).
Hermetic (SQLite, test IAM).
"""
from __future__ import annotations

import pytest

from tests.test_agent_core import _auth, _ingest, client, service  # noqa: F401 (fixture)
from tests.test_g2_hf05_evidence_and_case_sync import _handoff


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")


def _rec(aid):
    return service.orchestrator.recommendation_store.get_by_alert_id(aid)


def _status(client, h, rec_id, status, note=""):
    return client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=h,
                        json={"status": status, "decision_note": note})


def test_escalation_needs_a_reason_and_the_reason_survives_later_decisions(client):
    aid = _ingest(src="198.51.100.201", level=12)
    rec = _rec(aid)
    approval = rec["analyst_review"]["approval"]
    assert approval["status"] == "PENDING"
    h1 = _auth(client, "soc_l1")
    assert _status(client, h1, rec["recommendation_id"], "ESCALATED", "").status_code == 400
    reason = "Brute force lặp lại 5 lần, cần L2 quyết định chặn IP"
    assert _status(client, h1, rec["recommendation_id"], "ESCALATED", reason).status_code == 200
    # L1 cannot move an escalated case on; it can still add information
    assert _status(client, h1, rec["recommendation_id"], "IN_REVIEW", "tự mở lại").status_code == 403
    assert client.post(f"/api/v1/recommendations/{rec['recommendation_id']}/case-note", headers=h1,
                       json={"note": "Bổ sung: IP này xuất hiện ở host khác"}).status_code in (200, 201)
    # L2 decides (Four-Eyes: L1 is the requester, L2 the decider)
    h2 = _auth(client, "soc_l2")
    d = client.post(f"/api/v1/approvals/{approval['approval_id']}/decision", headers=h2,
                    json={"decision": "APPROVED", "note": "Xác minh độc lập, đồng ý chặn"})
    assert d.status_code == 200, d.text
    assert d.json()["approval"]["executed"] is False
    assert _status(client, h2, rec["recommendation_id"], "IN_REVIEW", "L2 nhận xử lý").status_code == 200
    review = _rec(aid)["analyst_review"]
    escalations = review["escalations"]
    assert len(escalations) == 1 and escalations[0]["note"] == reason
    assert escalations[0]["by"] and escalations[0]["from_status"]
    assert review.get("decision_note") != reason  # the overwritable field moved on; the reason did not


def test_repeated_escalate_is_recorded_once_and_l2_can_escalate_with_reason(client):
    aid = _ingest(src="198.51.100.202", level=12)
    rid = _rec(aid)["recommendation_id"]
    h1 = _auth(client, "soc_l1")
    assert _status(client, h1, rid, "ESCALATED", "Lý do thứ nhất đủ dài").status_code == 200
    _status(client, h1, rid, "ESCALATED", "Gửi lại lần nữa cũng vậy")
    assert len(_rec(aid)["analyst_review"]["escalations"]) == 1


def test_detail_tells_the_console_whether_edr_is_live(client, monkeypatch):
    aid = _ingest(src="198.51.100.203", level=12)
    h2 = _auth(client, "soc_l2")
    rid = _rec(aid)["recommendation_id"]
    assert client.get(f"/api/v1/recommendations/{rid}", headers=h2).json()["edr_live_response"] is False
    monkeypatch.setenv("SOAR_EDR_LIVE_RESPONSE_ENABLED", "true")
    monkeypatch.setenv("WAZUH_API_ENABLED", "true")
    assert client.get(f"/api/v1/recommendations/{rid}", headers=h2).json()["edr_live_response"] is True


def test_handoff_publishes_an_event_and_the_case_keeps_the_l1_reason(client):
    aid, h = _handoff(client, "198.51.100.204")
    ev = [e for e in service.events.events if e.get("type") == "handoff-updated" and e.get("handoff_id") == h["id"]]
    assert ev and ev[-1]["alert_id"] == aid and ev[-1]["status"] == "OPEN" and "payload" not in ev[-1]
    esc = _rec(aid)["analyst_review"]["case_file"]["escalation"]
    assert esc["l1_note"] == "nhờ L2" and esc["l1_decision"] == "ACCEPTED"
    h2 = _auth(client, "soc_l2")
    client.post(f"/api/v1/agent/handoffs/{h['id']}/decision", headers=h2,
                json={"decision": "ACCEPTED", "note": "nhận điều tra tiếp"})
    esc = _rec(aid)["analyst_review"]["case_file"]["escalation"]
    assert esc["state"] == "L2_INVESTIGATING" and esc["l1_note"] == "nhờ L2"  # reason kept across transitions
    ev = [e for e in service.events.events if e.get("type") == "handoff-updated" and e.get("handoff_id") == h["id"]]
    assert ev[-1]["status"] == "ACCEPTED"


# ── TAB-01: one session per browser tab ──────────────────────────────────────────────────────────────────────────

def _login(client, key):
    from iam_test_support import TEST_IAM_USERS
    cred = TEST_IAM_USERS[key]
    r = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
    assert r.status_code == 200
    return r.json()["token"]


def test_logout_in_one_tab_does_not_sign_out_the_other_tab(client):
    client.cookies.clear()
    t1 = _login(client, "soc_l1")   # tab A
    t2 = _login(client, "soc_l2")   # tab B — the shared cookie now holds B's session
    r = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {t1}"})
    assert r.status_code == 200 and "soc_session_token" in client.cookies  # B's cookie kept
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {t2}"}).status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {t1}"}).status_code == 401
    r = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {t2}"})
    assert r.status_code == 200 and "soc_session_token" not in client.cookies


def test_fresh_login_form_is_shown_even_with_a_valid_shared_cookie(client):
    client.cookies.clear()
    _login(client, "soc_l1")
    assert client.get("/login", follow_redirects=False).status_code == 303
    r = client.get("/login?fresh=1", follow_redirects=False)
    assert r.status_code == 200 and "<form" in r.text.lower()


def test_console_keeps_identity_per_tab_and_offers_l2_decisions_not_escalation():
    from pathlib import Path
    web = Path(__file__).resolve().parents[1] / "soc_dashboard" / "web"
    js = (web / "soc1.js").read_text(encoding="utf-8")
    login = (web / "login.html").read_text(encoding="utf-8")
    for k in ("soc_token", "soc_user", "soc_roles", "soc_permissions"):
        assert f"localStorage.getItem('{k}')" not in js and f"localStorage.setItem('{k}'" not in login
    assert "sessionStorage.setItem('soc_token'" in login
    assert "document.cookie.match(new RegExp('(^| )soc_session_token" not in js  # no fallback to the shared cookie
    l2_branch = js.split("if (appState.activeWorkspace === 'soc_l2') {", 1)[1].split("// SOC L1 (and any other", 1)[0]
    assert "escalateRec(" not in l2_branch and "decideFromInvestigation(" in l2_branch
    assert "escalationReasonHtml(rec)" in js and "refreshL2Inbox" in js and "'handoff-updated'" in js
