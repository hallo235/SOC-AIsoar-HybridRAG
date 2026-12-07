import json
from types import SimpleNamespace
from unittest.mock import patch

from soar.ai_analyst import AIAnalyst
from soar.context_engine import ContextEngine
from soar.ingestion import ingest_wazuh_alert


class FakeClient:
    def __init__(self, payload):
        self.payload = payload

    def invoke(self, _prompt):
        return json.dumps(self.payload)


def test_end_to_end_offline_pipeline_preserves_ids_and_evidence():
    raw_alert = {
        "id": "wazuh-2001",
        "timestamp": "2026-10-11T12:30:00Z",
        "source_type": "wazuh",
        "rule": {
            "id": "1002",
            "description": "Multiple authentication failures",
            "level": 7,
        },
        "agent": {
            "id": "agent-01",
            "name": "web-server-01",
            "ip": "10.0.0.12",
        },
        "data": {
            "srcip": "203.0.113.10",
            "user": "admin",
            "process": "sshd",
        },
    }

    ingest_result = ingest_wazuh_alert(raw_alert, source="wazuh", is_mock=True)
    assert ingest_result["status"] == "accepted"
    alert = ingest_result["normalized_alert"]
    assert alert is not None

    with patch("soar.context_engine.lookup_indicator") as mock_query:
        mock_query.return_value = (
            "related evidence found",
            "MATCH (p:Process) RETURN p.name LIMIT 1",
            [
                "{'host': 'web-server-01', 'process': 'sshd', 'evidence_id': 'evidence-1'}",
                "{'host': 'web-server-01', 'ip': '203.0.113.10', 'evidence_id': 'evidence-2'}",
            ],
        )
        context = ContextEngine(source="graph_rag").enrich(alert)

    assert context.status == "SUCCESS"
    assert len(context.evidence) >= 2
    assert context.trace_id == ingest_result["trace_id"]
    assert context.correlation_id == ingest_result["correlation_id"]

    payload = {
        "alert_summary": "Repeated failed authentication attempts detected.",
        "severity_assessment": {
            "level": "HIGH",
            "rationale": "Several failed logins are consistent with credential abuse.",
            "confidence": "medium",
        },
        "observations": [
            {"statement": "SSH login failures were observed.", "evidence_refs": ["evidence-1", "evidence-2"]},
        ],
        "inferences": [
            {"statement": "This may reflect targeted access attempts.", "evidence_refs": ["evidence-2"], "uncertainty": "medium"},
        ],
        "recommendations": [
            {"action": "Review admin authentication logs and validate current credentials.", "reason": "Reduce risk while confirming activity.", "evidence_refs": ["evidence-2"], "risk": "MEDIUM", "requires_approval": True},
        ],
        "uncertainties": ["Exact actor is not confirmed."],
        "missing_information": [],
        "limitations": ["This analysis is based only on provided evidence."],
        "model_metadata": {"provider": "gemini", "model": "models/gemini-3.8-flash", "analysis_mode": "evidence-grounded", "evidence_count": 2},
    }

    analysis = AIAnalyst(client=FakeClient(payload)).analyze(alert, context)

    assert analysis.status == "SUCCESS"
    assert analysis.trace_id == ingest_result["trace_id"]
    assert analysis.correlation_id == ingest_result["correlation_id"]
    assert analysis.observations[0]["evidence_refs"] == ["evidence-1", "evidence-2"]
    assert analysis.recommendations[0]["requires_approval"] is True
