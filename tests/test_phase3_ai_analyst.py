import json
import os
from types import SimpleNamespace

import pytest
from unittest.mock import patch

from soar.ai_analyst import AIAnalyst
from soar.schemas import NormalizedAlert


def make_alert() -> NormalizedAlert:
    return NormalizedAlert(
        alert_id="wazuh-9001",
        event_id="evt-9001",
        trace_id="trace-9001",
        correlation_id="trace-9001",
        timestamp="2026-10-11T12:00:00Z",
        source="wazuh",
        source_type="wazuh",
        source_alert_id="wazuh-9001",
        original_source={"type": "wazuh", "id": "wazuh-9001"},
        rule_id="1002",
        rule_level="7",
        severity="high",
        description="Multiple authentication failures for admin account.",
        agent="web-server-01",
        host="web-server-01",
        user="admin",
        ip="203.0.113.10",
        process="sshd",
        status="NORMALIZED",
        raw_event={"rule": {"id": "1002"}},
    )


class FakeClient:
    def __init__(self, payload):
        self.payload = payload

    def invoke(self, prompt):
        if isinstance(self.payload, str):
            return self.payload
        return json.dumps(self.payload)


def make_context():
    return SimpleNamespace(
        status="SUCCESS",
        evidence=[
            SimpleNamespace(evidence_id="evidence-1", description="Observed sshd process on web-server-01"),
            SimpleNamespace(evidence_id="evidence-2", description="Administrative login activity from 203.0.113.10"),
        ],
    )


def test_ai_analyst_builds_structured_result_from_model_json():
    payload = {
        "alert_summary": "Repeated authentication failures against the admin account.",
        "severity_assessment": {
            "level": "HIGH",
            "rationale": "Multiple failed logins align with brute-force activity.",
            "confidence": "medium",
        },
        "observations": [
            {"statement": "SSH login failures were observed.", "evidence_refs": ["evidence-1", "evidence-2"]},
        ],
        "inferences": [
            {"statement": "This pattern is consistent with attempted credential abuse.", "evidence_refs": ["evidence-2"], "uncertainty": "medium"},
        ],
        "recommendations": [
            {"action": "Review administrative authentication logs and reset credentials if needed.", "reason": "Reduce exposure while confirming the source of the activity.", "evidence_refs": ["evidence-1"], "risk": "MEDIUM", "requires_approval": True},
        ],
        "uncertainties": ["Exact source of the user activity is not confirmed."],
        "missing_information": ["No endpoint telemetry was provided."],
        "limitations": ["This is a human-readable inference based only on alert evidence."],
        "model_metadata": {"provider": "gemini", "model": "models/gemini-3.8-flash", "analysis_mode": "evidence-grounded", "evidence_count": 2},
    }

    result = AIAnalyst(client=FakeClient(payload)).analyze(make_alert(), make_context())

    assert result.status == "SUCCESS"
    assert result.trace_id == "trace-9001"
    assert result.severity_assessment["level"] == "HIGH"
    assert result.observations[0]["evidence_refs"] == ["evidence-1", "evidence-2"]
    assert result.recommendations[0]["requires_approval"] is True
    assert result.model_metadata["provider"] == "gemini"


def test_ai_analyst_filters_invalid_evidence_refs():
    payload = {
        "alert_summary": "Repeated failed logins detected.",
        "severity_assessment": {"level": "MEDIUM", "rationale": "The alert is noteworthy but not conclusive.", "confidence": "medium"},
        "observations": [{"statement": "Example", "evidence_refs": ["bad-ref", "evidence-2"]}],
        "inferences": [],
        "recommendations": [],
        "uncertainties": [],
        "missing_information": [],
        "limitations": [],
        "model_metadata": {"provider": "gemini", "model": "models/gemini-3.8-flash", "analysis_mode": "evidence-grounded", "evidence_count": 1},
    }

    result = AIAnalyst(client=FakeClient(payload)).analyze(make_alert(), make_context())

    assert result.observations[0]["evidence_refs"] == ["evidence-2"]


def test_ai_analyst_handles_invalid_json_or_empty_response():
    result = AIAnalyst(client=FakeClient("not json")) .analyze(make_alert(), make_context())

    assert result.status == "ERROR"
    assert result.errors
    assert "AI analysis failed" in result.limitations[0] or result.errors[0]


def test_ai_analyst_requires_client_configuration_for_live_mode(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    result = AIAnalyst(client=None, api_key="").analyze(make_alert(), make_context())

    assert result.status == "ERROR"
    assert result.limitations
    assert "GEMINI_API_KEY" in result.limitations[0] or "API key" in result.limitations[0]


def test_live_gemini_client_requires_explicit_opt_in(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("SOAR_ENABLE_LIVE_ENRICHMENT", raising=False)

    with patch("soar.ai_analyst.ChatGoogleGenerativeAI") as client_factory:
        analyst = AIAnalyst()

    assert analyst.client is None
    client_factory.assert_not_called()


@pytest.mark.live_gemini  # chỉ chạy khi SOAR_LIVE_TESTS=1 + SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY + API key (tests/conftest.py)
def test_live_gemini_integration_smoke():
    analyst = AIAnalyst(enable_live=True)
    result = analyst.analyze(make_alert(), make_context())

    assert result.status in {"SUCCESS", "PARTIAL", "ERROR"}
    assert result.model_metadata["provider"] == "gemini"


# ── Mission 4N.32: ngưỡng abstention tất định ở backend ─────────────────────────

def _payload_with_confidence(conf):
    return {
        "alert_summary": "Repeated authentication failures against the admin account.",
        "severity_assessment": {"level": "HIGH", "rationale": "Brute-force pattern.", "confidence": conf},
        "classification": "TRUE_POSITIVE",
        "observations": [{"statement": "SSH login failures were observed.", "evidence_refs": ["evidence-1"]}],
        "inferences": [],
        "recommendations": [],
        "uncertainties": [], "missing_information": [], "limitations": [],
        "model_metadata": {"provider": "gemini", "model": "models/gemini-3.8-flash", "analysis_mode": "evidence-grounded", "evidence_count": 1},
    }


def test_low_confidence_model_output_is_forced_to_abstain():
    """confidence 'low' (0.40) < 0.50: backend buộc INSUFFICIENT_EVIDENCE + review, không tin vào nhãn của model."""
    result = AIAnalyst(client=FakeClient(_payload_with_confidence("low"))).analyze(make_alert(), make_context())
    assert result.confidence < 0.5
    assert result.status == "INSUFFICIENT_EVIDENCE"
    assert result.requires_human_review is True
    assert "0.50" in (result.abstention_reason or "")


@pytest.mark.parametrize("conf", ["medium", "high", 0.5])
def test_confidence_at_or_above_threshold_is_not_forced_to_abstain(conf):
    result = AIAnalyst(client=FakeClient(_payload_with_confidence(conf))).analyze(make_alert(), make_context())
    assert result.confidence >= 0.5
    assert result.status == "SUCCESS"
