"""
G-3 — SOC L1 → SOC L2 continuation and persisted L2 investigation report (ADR-53). Hermetic (SQLite + test IAM).

Flow: L1 triage → L1 review (ACCEPTED) → server-built handoff → L2 accepts → L2 chat continues FROM the handoff →
L2 saves an investigation report → report survives a new login and is linked to CASE-<alert>; the L1 review is intact.
"""
from __future__ import annotations

import pytest

from tests.test_agent_core import _auth, _ingest, _submit_triage_review, client, service  # noqa: F401 (fixture)


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")  # deterministic agent answers; no model call in this module


def _l1_to_accepted_handoff(client, src):
    aid = _ingest(src=src, level=12)
    h1 = _auth(client, "soc_l1")
    body = client.post("/api/v1/agent/chat", headers=h1,
                       json={"message": "Chuẩn bị gói chuyển L2", "context": {"alert_id": aid}}).json()
    assert _submit_triage_review(client, h1, body).status_code == 201
    r = client.post("/api/v1/agent/handoffs", headers=h1,
                    json={"session_id": body["session_id"], "message_id": body["message_id"], "note": "nhờ L2 xem"})
    assert r.status_code == 201, r.text
    handoff = r.json()
    return aid, handoff


def _accept(client, handoff):
    h2 = _auth(client, "soc_l2")
    r = client.post(f"/api/v1/agent/handoffs/{handoff['id']}/decision", headers=h2,
                    json={"decision": "ACCEPTED", "note": "đã nhận điều tra tiếp"})
    assert r.status_code == 200, r.text
    return h2


def _report(client, h2, body, **kw):
    payload = {"session_id": body["session_id"], "message_id": body["message_id"],
               "conclusion": "CONFIRMED_INCIDENT", "note": "Brute force xác nhận từ timeline và tương quan."}
    payload.update(kw)
    return client.post("/api/v1/agent/investigation-reports", headers=h2, json=payload)


def test_l2_continues_from_accepted_handoff_and_persists_report(client):
    aid, handoff = _l1_to_accepted_handoff(client, "198.51.100.91")
    h2 = _accept(client, handoff)
    body = client.post("/api/v1/agent/chat", headers=h2,
                       json={"message": "Điều tra tiếp sự cố này", "context": {"handoff_id": handoff["id"]}}).json()
    assert body["agent"]["profile"] == "soc_l2" and body["task"]["alert_id"] == aid
    assert body["task"]["handoff_id"] == handoff["id"]
    l1 = body["analysis"]["l1_handoff"]
    assert l1["origin"] == "persisted_l1_handoff" and l1["analyst_review"]["decision"] == "ACCEPTED"
    assert l1["case_id"] == f"CASE-{aid}"
    l2_findings_text = " ".join(f["text"] for f in body["analysis"]["findings"])
    assert "nhờ L2 xem" not in l2_findings_text  # the L1 package is not mixed into L2 findings

    r = _report(client, h2, body, handoff_id=handoff["id"])
    assert r.status_code == 201, r.text
    rep = r.json()["report"]
    assert rep["alert_id"] == aid and rep["handoff_id"] == handoff["id"] and rep["version"] == 1
    assert rep["author"]["username"] and rep["executed"] is False
    assert all(rec["executed"] is False for rec in rep["recommendations"])
    assert rep["evidence"] and rep["source"]["message_id"] == body["message_id"] and len(rep["source"]["sha256"]) == 64
    assert {f["kind"] for f in rep["facts"]} <= {"FACT"} and {f["kind"] for f in rep["gaps"]} <= {"GAP"}

    # idempotent: same request again → same report, no second version
    again = _report(client, h2, body, handoff_id=handoff["id"])
    assert again.status_code == 200 and again.json()["idempotent"] is True
    assert again.json()["report"]["report_id"] == rep["report_id"]

    # survives a new login (refresh) and is linked to the case; the L1 review is unchanged
    h2b = _auth(client, "soc_l2")
    listed = client.get(f"/api/v1/agent/investigation-reports?alert_id={aid}", headers=h2b).json()
    assert listed["case_id"] == f"CASE-{aid}" and [x["report_id"] for x in listed["reports"]] == [rep["report_id"]]
    assert listed["l1_triage_review"]["decision"] == "ACCEPTED"
    rec = service.orchestrator.recommendation_store.get_by_alert_id(aid)
    assert rec["analyst_review"]["ai_triage_review"]["decision"] == "ACCEPTED"
    assert rec["analyst_review"]["case_file"]["latest_investigation_id"] == rep["report_id"]


def test_report_content_is_server_owned_and_conflicting_rewrite_is_refused(client):
    aid, handoff = _l1_to_accepted_handoff(client, "198.51.100.92")
    h2 = _accept(client, handoff)
    body = client.post("/api/v1/agent/chat", headers=h2,
                       json={"message": "Điều tra", "context": {"handoff_id": handoff["id"]}}).json()
    forged = _report(client, h2, body, facts=[{"kind": "FACT", "text": "forged"}])
    assert forged.status_code == 400  # client cannot supply findings
    assert _report(client, h2, body).status_code == 201
    other = _report(client, h2, body, conclusion="FALSE_POSITIVE")
    assert other.status_code == 409  # a saved report is never rewritten


@pytest.mark.parametrize("bad", [{"conclusion": "PWNED"}, {"note": "short"}, {"handoff_id": "nope"}])
def test_report_validation(client, bad):
    aid, handoff = _l1_to_accepted_handoff(client, "198.51.100.93")
    h2 = _accept(client, handoff)
    body = client.post("/api/v1/agent/chat", headers=h2,
                       json={"message": "Điều tra", "context": {"handoff_id": handoff["id"]}}).json()
    assert _report(client, h2, body, **bad).status_code in (400, 409)


def test_l1_cannot_write_l2_report_or_continue_handoff(client):
    aid, handoff = _l1_to_accepted_handoff(client, "198.51.100.94")
    h1 = _auth(client, "soc_l1")
    r = client.post("/api/v1/agent/chat", headers=h1,
                    json={"message": "x", "context": {"handoff_id": handoff["id"]}})
    assert r.status_code == 403
    body = client.post("/api/v1/agent/chat", headers=h1,
                       json={"message": "Triage", "context": {"alert_id": aid}}).json()
    assert _report(client, h1, body).status_code == 403


def test_open_or_mismatched_handoff_cannot_be_continued(client):
    aid, handoff = _l1_to_accepted_handoff(client, "198.51.100.95")
    h2 = _auth(client, "soc_l2")
    r = client.post("/api/v1/agent/chat", headers=h2,
                    json={"message": "x", "context": {"handoff_id": handoff["id"]}})
    assert r.status_code == 409  # still OPEN
    _accept(client, handoff)
    other = _ingest(src="198.51.100.96", level=12)
    r = client.post("/api/v1/agent/chat", headers=h2,
                    json={"message": "x", "context": {"handoff_id": handoff["id"], "alert_id": other}})
    assert r.status_code == 409


def test_l2_report_of_another_users_session_is_not_found(client):
    aid, handoff = _l1_to_accepted_handoff(client, "198.51.100.97")
    h2 = _accept(client, handoff)
    body = client.post("/api/v1/agent/chat", headers=h2,
                       json={"message": "Điều tra", "context": {"handoff_id": handoff["id"]}}).json()
    admin = _auth(client, "soar_admin")
    assert _report(client, admin, body).status_code in (403, 404)


def test_audit_failure_returns_503_and_retry_completes_without_duplicate(client, monkeypatch):
    import soar.recommendation.store as rstore
    aid, handoff = _l1_to_accepted_handoff(client, "198.51.100.98")
    h2 = _accept(client, handoff)
    body = client.post("/api/v1/agent/chat", headers=h2,
                       json={"message": "Điều tra", "context": {"handoff_id": handoff["id"]}}).json()
    real = rstore._write_l2_report_audit
    monkeypatch.setattr(rstore, "_write_l2_report_audit",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("audit db down")))
    r = _report(client, h2, body)
    assert r.status_code == 503  # never a false success while the audit is missing
    monkeypatch.setattr(rstore, "_write_l2_report_audit", real)
    r2 = _report(client, h2, body)
    assert r2.status_code == 200 and r2.json()["idempotent"] is True
    from soar.iam.db import SessionFactory
    from soar.iam.models import IAMAuditLog
    with SessionFactory() as s:
        rows = s.query(IAMAuditLog).filter_by(action="record_l2_investigation_report",
                                             resource_id=r2.json()["recommendation_id"]).all()
    assert len(rows) == 1


def test_console_wires_continuation_and_report_through_the_api_only():
    """Static contract of soc1-agent.js (browser run is separate): the console sends only ids/conclusion/note and
    escapes everything it renders from the report and the L1 package."""
    from pathlib import Path
    js = (Path(__file__).resolve().parents[1] / "soc_dashboard" / "web" / "soc1-agent.js").read_text(encoding="utf-8")
    assert "context.handoff_id = st.pendingHandoff" in js
    assert "'/api/v1/agent/investigation-reports'" in js
    assert "payload = { session_id: out.session_id, message_id: out.message_id, note," in js
    assert "facts:" not in js.split("function wireL2Report")[1].split("function ")[0]  # no client-side findings
    assert "innerHTML = l2ReportHtml" not in js and "${esc(r.report_id)}" in js and "${esc(h.handoff_id)}" in js
