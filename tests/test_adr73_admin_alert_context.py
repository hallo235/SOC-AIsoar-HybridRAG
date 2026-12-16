"""
ADR-73 (owner 2026-12-08): every role gets "Hỏi trợ lý về alert này". The administrator's agent now reads the alert in
context — read-only tools, each with its own permission check (ADR-38 least privilege stays in the tools): SUPER_ADMIN
reads it, SOAR_ADMINISTRATOR (no alert.view) is refused, and a governance question is never hijacked by the alert.
"""
from __future__ import annotations

import pytest

from tests.test_agent_core import _ident, _ingest, _runtime


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")


def test_super_admin_asks_about_the_alert_in_context():
    aid = _ingest(src="198.51.100.91", ts="2026-12-08T01:00:00Z")
    out = _runtime().handle(_ident("SUPER_ADMIN"), "Cho tôi biết về alert này", context={"alert_id": aid})
    tools = {c["tool"]: c["status"] for c in out["tool_calls"]}
    assert out["agent"]["profile"] == "admin" and out["task"]["id"] == "alert_review" and out["task"]["alert_id"] == aid
    assert tools.get("alert.get") == "SUCCESS"
    facts = [f for f in out["analysis"]["findings"] if f["kind"] == "FACT"]
    assert facts and all(f["evidence"] for f in facts), "every fact cites its tool call"
    assert not out.get("handoff_draft"), "the admin agent sends no handoff"


def test_soar_administrator_without_alert_view_is_refused_by_the_tool():
    aid = _ingest(src="198.51.100.92", ts="2026-12-08T01:05:00Z")
    out = _runtime().handle(_ident("SOAR_ADMINISTRATOR"), "Cho tôi biết về alert này", context={"alert_id": aid})
    tools = {c["tool"]: c["status"] for c in out["tool_calls"]}
    assert out["task"]["id"] == "alert_review"
    assert tools.get("alert.get") not in (None, "SUCCESS"), tools  # fail-closed: permission stays in the tool
    assert out["analysis"]["classification"] == "INSUFFICIENT_DATA"
