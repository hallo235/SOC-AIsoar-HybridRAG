"""
ADR-59 — the L2 decision window starts when a human asks (owner, VM 2026-12-02).

The pipeline proposes a block with a 30-minute approval; L1 escalated about 1.5 h later and L2 got
"HTTP 400: Approval … is already in state EXPIRED" from a console that still offered "Duyệt ứng phó". Now:
  * escalating opens the decision window from the human request (SOAR_ESCALATION_APPROVAL_TTL_MINUTES, default 480);
  * an expired proposal is re-issued as a NEW approval with the L1 as requester (old one kept in approval_history);
  * an escalated case whose approval expired can be re-sent by L1 (with a reason), never reopened in place;
  * APPROVED / REJECTED stay final (APR-01); Four-Eyes unchanged; the console never offers a dead decision.
Hermetic (SQLite, test IAM).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import soar.approval_store as approval_store
from soar.approval_store import SYSTEM_REQUESTER, open_for_human_request
from tests.console_source import console_script
from tests.test_agent_core import _auth, _ingest, client, service  # noqa: F401 (fixture)

T0 = datetime(2026, 12, 2, 6, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")
    monkeypatch.delenv("SOAR_ESCALATION_APPROVAL_TTL_MINUTES", raising=False)


@pytest.fixture
def clock(monkeypatch):
    """Moves 'now' for every expiry check (approval store, API guard, renewal)."""
    state = {"now": datetime.now(timezone.utc)}
    monkeypatch.setattr(approval_store, "utc_now", lambda: state["now"])

    def advance(**kw):
        state["now"] = state["now"] + timedelta(**kw)
        return state["now"]
    return advance


def _rec(aid):
    return service.orchestrator.recommendation_store.get_by_alert_id(aid)


def _status(client, h, rec_id, status, note=""):
    return client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=h,
                        json={"status": status, "decision_note": note})


def _decide(client, h, approval_id, decision="APPROVED"):
    return client.post(f"/api/v1/approvals/{approval_id}/decision", headers=h,
                       json={"decision": decision, "note": "Xác minh độc lập, đồng ý chặn"})


def _parse(ts):
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


# ── pure rule ────────────────────────────────────────────────────────────────────────────────────────────────────

def _pending(expires):
    return {"approval_id": "appr-old", "event_id": "e1", "action": "BLOCK", "target": "203.0.113.9", "reason": "r",
            "risk_score": 80, "status": "PENDING", "requested_by": SYSTEM_REQUESTER, "expires_at": expires}


def test_open_window_is_stamped_and_extended_from_the_human_request():
    out, expired, action = open_for_human_request(_pending("2026-12-02T06:20:00Z"), "soc_l1", "u1", now=T0)
    assert action == "stamped" and expired is None and out["approval_id"] == "appr-old"
    assert out["requested_by"] == "soc_l1" and out["requested_by_user_id"] == "u1" and out["executed"] is False
    assert _parse(out["expires_at"]) == T0 + timedelta(minutes=480)


def test_expired_proposal_is_reissued_never_reopened():
    old = _pending("2026-12-02T05:30:00Z")
    out, expired, action = open_for_human_request(old, "soc_l1", "u1", now=T0, new_id="appr-new")
    assert action == "renewed"
    assert expired["approval_id"] == "appr-old" and expired["status"] == "EXPIRED"
    assert out["approval_id"] == "appr-new" and out["renewed_from"] == "appr-old" and out["status"] == "PENDING"
    assert (out["action"], out["target"], out["risk_score"]) == ("BLOCK", "203.0.113.9", 80)
    assert out["requested_by"] == "soc_l1" and not out.get("approver") and out["executed"] is False
    assert _parse(out["expires_at"]) == T0 + timedelta(minutes=480)
    assert old["status"] == "PENDING"  # the input is not mutated


@pytest.mark.parametrize("final", ["APPROVED", "REJECTED"])
def test_final_decisions_are_never_renewed(final):
    appr = {**_pending("2026-12-02T05:30:00Z"), "status": final, "approver": "soc_l2"}
    out, expired, action = open_for_human_request(appr, "soc_l1", "u1", now=T0)
    assert action == "unchanged" and out is appr and expired is None


def test_first_human_requester_is_kept():
    appr = {**_pending("2026-12-02T09:00:00Z"), "requested_by": "soc_l1_a"}
    assert open_for_human_request(appr, "soc_l1_b", "u2", now=T0)[2] == "unchanged"


def test_ttl_is_configurable_and_bounded(monkeypatch):
    monkeypatch.setenv("SOAR_ESCALATION_APPROVAL_TTL_MINUTES", "60")
    assert approval_store.escalation_ttl_minutes() == 60
    monkeypatch.setenv("SOAR_ESCALATION_APPROVAL_TTL_MINUTES", "999999")
    assert approval_store.escalation_ttl_minutes() == 1440
    monkeypatch.setenv("SOAR_ESCALATION_APPROVAL_TTL_MINUTES", "abc")
    assert approval_store.escalation_ttl_minutes() == 480


# ── API flow (the VM case) ──────────────────────────────────────────────────────────────────────────────────────

def test_late_escalation_gets_a_fresh_approval_that_l2_can_decide(client, clock):
    aid = _ingest(src="198.51.100.231", level=12)
    rec = _rec(aid)
    old_id = rec["analyst_review"]["approval"]["approval_id"]
    clock(hours=2)  # the 30-minute pipeline proposal has expired
    h1, h2 = _auth(client, "soc_l1"), _auth(client, "soc_l2")
    assert _status(client, h1, rec["recommendation_id"], "ESCALATED", "Brute force tiếp diễn, cần L2 chặn").status_code == 200
    review = _rec(aid)["analyst_review"]
    new = review["approval"]
    assert new["approval_id"] != old_id and new["renewed_from"] == old_id and new["status"] == "PENDING"
    assert new["requested_by"] and new["requested_by"] != SYSTEM_REQUESTER
    assert [a["approval_id"] for a in review["approval_history"]] == [old_id]
    assert review["approval_history"][0]["status"] == "EXPIRED"
    # the old one stays dead; the new one is decidable by L2 (not by its L1 requester)
    assert _decide(client, h2, old_id).status_code >= 400
    assert _decide(client, h1, new["approval_id"]).status_code in (400, 403)
    d = _decide(client, h2, new["approval_id"])
    assert d.status_code == 200, d.text
    a = d.json()["approval"]
    assert a["status"] == "APPROVED" and a["executed"] is False and a["requested_by"] == new["requested_by"]


def test_escalation_inside_the_window_keeps_the_id_and_extends_it(client, clock):
    aid = _ingest(src="198.51.100.232", level=12)
    rec = _rec(aid)
    old = rec["analyst_review"]["approval"]
    clock(minutes=10)
    h1 = _auth(client, "soc_l1")
    assert _status(client, h1, rec["recommendation_id"], "ESCALATED", "Cần L2 xem xét chặn IP này").status_code == 200
    new = _rec(aid)["analyst_review"]["approval"]
    assert new["approval_id"] == old["approval_id"] and "approval_history" not in _rec(aid)["analyst_review"]
    assert _parse(new["expires_at"]) > _parse(old["expires_at"]) + timedelta(hours=7)


def test_expired_escalation_is_resent_by_l1_with_a_reason(client, clock):
    aid = _ingest(src="198.51.100.233", level=12)
    rid = _rec(aid)["recommendation_id"]
    h1, h2 = _auth(client, "soc_l1"), _auth(client, "soc_l2")
    assert _status(client, h1, rid, "ESCALATED", "Lý do lần đầu đủ dài").status_code == 200
    first = _rec(aid)["analyst_review"]["approval"]["approval_id"]
    clock(hours=9)  # L2 did not decide within the shift window
    assert _decide(client, h2, first).status_code >= 400
    # not locked on a dead approval: L2 may still take / close the case
    # L1 re-sends: a reason is required, then a new approval exists and the reason is kept
    assert _status(client, h1, rid, "ESCALATED", "").status_code == 400
    assert _status(client, h1, rid, "ESCALATED", "Vẫn còn tấn công, gửi lại cho L2").status_code == 200
    review = _rec(aid)["analyst_review"]
    second = review["approval"]
    assert second["approval_id"] != first and second["renewed_from"] == first
    assert [e.get("re_request") for e in review["escalations"]] == [None, True]
    assert review["escalations"][-1]["note"] == "Vẫn còn tấn công, gửi lại cho L2"
    assert _decide(client, h2, second["approval_id"]).status_code == 200


def test_l2_is_not_locked_by_an_expired_approval(client, clock):
    aid = _ingest(src="198.51.100.234", level=12)
    rid = _rec(aid)["recommendation_id"]
    h1, h2 = _auth(client, "soc_l1"), _auth(client, "soc_l2")
    assert _status(client, h1, rid, "ESCALATED", "Lý do lần đầu đủ dài").status_code == 200
    assert _status(client, h2, rid, "RESOLVED", "đóng thử khi còn chờ").status_code == 409  # WF-01 while open
    clock(hours=9)
    assert _status(client, h2, rid, "IN_REVIEW", "L2 nhận xử lý ca").status_code == 200


def test_a_decided_approval_is_never_renewed(client, clock):
    aid = _ingest(src="198.51.100.235", level=12)
    rid = _rec(aid)["recommendation_id"]
    h1, h2 = _auth(client, "soc_l1"), _auth(client, "soc_l2")
    assert _status(client, h1, rid, "ESCALATED", "Lý do lần đầu đủ dài").status_code == 200
    approval_id = _rec(aid)["analyst_review"]["approval"]["approval_id"]
    assert _decide(client, h2, approval_id, "REJECTED").status_code == 200
    clock(hours=9)
    _status(client, h1, rid, "ESCALATED", "Thử gửi lại sau khi đã bị từ chối")
    a = _rec(aid)["analyst_review"]["approval"]
    assert a["approval_id"] == approval_id and a["status"] == "REJECTED"


# ── console contract ─────────────────────────────────────────────────────────────────────────────────────────────

def test_console_never_offers_a_dead_decision():
    js = console_script()
    assert "function aprEff(apr)" in js
    assert "aprEff(apr) === 'PENDING'" in js  # the header lock ignores an expired approval
    assert "const pending = aprStatus === 'PENDING'" in js  # Approve/Reject only for a live approval
    assert "Gửi lại yêu cầu cho L2" in js and "data-apr-expired" in js


# ── PostgreSQL store (opt-in, isolated *_ephemeral database) — the VM runs PostgreSQL ────────────────────────────
import os  # noqa: E402
import uuid  # noqa: E402

PG_URL = os.getenv("SOAR_EPHEMERAL_PG_URL", "")


@pytest.mark.skipif(not PG_URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database (NOT VERIFIED)")
def test_postgres_renewed_approval_is_a_new_row_and_decidable(monkeypatch):
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.orm import sessionmaker

    import soar.persistence.store as pg_store
    if "ephemeral" not in (make_url(PG_URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    eng = create_engine(PG_URL, future=True)
    try:
        with eng.connect() as c:
            if "soar_approvals" not in {r[0] for r in c.execute(text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()"))}:
                pytest.skip("ephemeral database not migrated (run alembic upgrade head on it first)")
        monkeypatch.setattr(pg_store, "SessionFactory", sessionmaker(bind=eng, expire_on_commit=False, future=True))
        store = pg_store.PostgresRecommendationStore()
        aid = f"adr59-{uuid.uuid4().hex[:10]}"
        old = {"approval_id": f"appr-{aid}", "event_id": aid, "status": "PENDING", "action": "BLOCK",
               "target": "203.0.113.9", "reason": "r", "risk_score": 80, "executed": False,
               "requested_by": SYSTEM_REQUESTER, "created_at": "2026-12-01T13:24:00Z", "expires_at": "2026-12-01T13:54:00Z"}
        case = {"case_id": f"CASE-{aid}", "status": "OPEN"}
        store.save_execution({
            "recommendation_id": f"rec-{aid}", "alert_id": aid, "correlation_id": f"corr-{aid}",
            "status": "ESCALATED", "severity": "HIGH", "attack_type": "brute_force", "summary": "s",
            "source_mode": "synthetic", "analyst_review": {"approval": old, "case_file": case}},
            workflow_events=[], audit_records=[], workflow_status="PENDING_APPROVAL")
        new, expired, action = open_for_human_request(old, "soc_l1", None, now=T0, new_id=f"appr-{aid}-r")
        assert action == "renewed"
        store.update_review(f"rec-{aid}", status="ESCALATED", reviewed_by="soc_l1",
                            analyst_review={"approval": new, "approval_history": [expired], "case_file": case},
                            audit_action="renew_expired_approval_on_escalation")
        assert store.get_approval(f"appr-{aid}-r")["status"] == "PENDING"
        review = store.get_recommendation(f"rec-{aid}")["analyst_review"]
        assert review["approval"]["approval_id"] == f"appr-{aid}-r" and review["approval_history"][0]["status"] == "EXPIRED"
        store.update_review(f"rec-{aid}", status="ESCALATED", reviewed_by="soc_l2",
                            analyst_review={**review, "approval": {**new, "status": "APPROVED", "approver": "soc_l2"}})
        with eng.connect() as c:
            rows = {k: v for k, v in c.execute(text("SELECT approval_id, status FROM soar_approvals WHERE alert_id = :a"), {"a": aid}).all()}
        assert rows == {f"appr-{aid}": "PENDING", f"appr-{aid}-r": "APPROVED"}  # old row untouched (read as EXPIRED)
        assert approval_store.effective_approval_status(store.get_approval(f"appr-{aid}")) == "EXPIRED"
    finally:
        eng.dispose()


def test_l2_bell_lists_only_work_l2_still_has_to_do():
    """NOTIF-02 (owner 2026-12-02): decided or expired proposals leave the 'Chờ L2 xử lý' list."""
    js = console_script()
    assert "function l2StillOwes(r)" in js and "escalated = escalated.filter(l2StillOwes)" in js
    body = js.split("function l2StillOwes(r)")[1].split("window.l2StillOwes")[0]
    assert "window.aprEff(apr) === 'PENDING'" in body and "return true" in body  # no proposal: L2 still owes it
    assert "refreshL2Inbox();  // NOTIF-02" in js  # a decision refreshes the bell at once


def test_approvals_list_puts_decidable_newest_first(client, clock):
    """APR-03 (owner, VM 2026-12-02): expired 11-28 proposals were listed first; today's PENDING ones last."""
    _ingest(src="198.51.100.236", level=12)
    clock(hours=2)  # the first proposal is now expired
    _ingest(src="198.51.100.237", level=12)
    h2 = _auth(client, "soc_l2")
    items = client.get("/api/v1/approvals?limit=1000", headers=h2).json()["approvals"]
    states = [a["status"] for a in items]
    first_other = next((i for i, s in enumerate(states) if s != "PENDING"), len(states))
    assert "PENDING" not in states[first_other:], states  # every decidable proposal before any other
    pend = [str(a.get("created_at"))[:19] for a in items[:first_other]]
    assert pend == sorted(pend, reverse=True)  # newest first
    assert items[0]["target"] == "198.51.100.237" or items[0]["status"] == "PENDING"


def test_approvals_table_shows_times_and_honest_expired_wording():
    js = console_script()
    assert "function apprTimesHtml(a, st)" in js and "${apprTimesHtml(a, st)}" in js
    assert "Hết hạn lúc" in js and "Hạn chót" in js and "'Quyết định' : 'Decided'" in js
    assert "'— (hết hạn)'" in js and "L1 gửi lại yêu cầu nếu vẫn cần" in js
    from tests.console_source import console_markup
    head = console_markup().split('id="approvals-tbody"')[0]
    assert head.rsplit("<thead>", 1)[1].count("<th>") == 10  # times sit under the status chip: Decision stays on screen


def test_queue_filters_show_counts_and_header_clock_uses_local_time():
    js = console_script()
    assert "function updateFilterCounts()" in js and "updateFilterCounts();" in js
    assert "querySelectorAll('[data-st-filter]').forEach(b => setPillCount(" in js
    clock_fn = js.split("function updateUtcClock()")[1].split("setInterval(updateUtcClock")[0]
    assert "clockOf(now.getTime())" in clock_fn and "el.title" in clock_fn and "' UTC';" not in clock_fn


def test_approvals_table_keeps_the_decision_column_reachable():
    """APR-04 (pre-existing, found 2026-12-02): at 1366/1440 px the Approve/Reject column was clipped by .table-card
    (overflow hidden + nowrap cells). Browser-measured fix; this guards the CSS contract."""
    from tests.console_source import console_css
    css = console_css()
    assert "#view-response-approval .table-card { overflow-x: auto; }" in css
    assert "#view-response-approval .soc-table td { white-space: normal;" in css
    js = console_script()
    assert "'Hệ thống (tự đề xuất)'" in js and 'title="system:orchestrator"' in js
