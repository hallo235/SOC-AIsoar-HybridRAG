"""WF-01: the list payload the console reads carries what the UI lock needs (approval status + human requester)."""

from test_wf01_workflow_guard import _auth, _pending_case, client  # noqa: F401  (shared fixture)


def test_list_payload_exposes_pending_human_requester(client):  # noqa: F811
    _, rec_id = _pending_case()
    l1 = _auth(client, "soc_l1")
    assert client.patch(f"/api/v1/recommendations/{rec_id}/status", headers=l1, json={"status": "ESCALATED", "decision_note": "Escalation reason for L2 (ADR-57)"}).status_code == 200
    for view in ("", "?view=summary"):
        items = client.get(f"/api/v1/recommendations{view}", headers=l1).json().get("recommendations", [])
        rec = next(r for r in items if r["recommendation_id"] == rec_id)
        apr = rec.get("approval") or (rec.get("analyst_review") or {}).get("approval") or {}
        print(view, rec.get("status"), {k: apr.get(k) for k in ("status", "requested_by", "requested_by_user_id")})
        assert rec.get("status") == "ESCALATED"
        assert str(apr.get("status")).upper() == "PENDING"
        assert apr.get("requested_by") == "soc_l1"
