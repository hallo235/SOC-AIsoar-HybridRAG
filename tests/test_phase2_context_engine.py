from types import SimpleNamespace
from unittest.mock import patch

from soar.context_engine import ContextEngine


VALID_ALERT = SimpleNamespace(
    trace_id="trace-abc-123",
    correlation_id="trace-abc-123",
    ip="203.0.113.10",
    host="web-server-01",
    process="sshd",
    rule_id="1002",
    source="wazuh",
    event_id="wazuh-1001",
    timestamp="2026-10-11T12:00:00Z",
)


def test_valid_alert_returns_evidence_from_graph_rag():
    with patch("soar.context_engine.lookup_indicator") as mock_query:
        mock_query.return_value = (
            "related evidence found",
            "MATCH (p:Process) RETURN p.name, p.pid LIMIT 1",
            ["{'host': 'web-server-01', 'process': 'sshd'}"],
        )

        result = ContextEngine(source="graph_rag").enrich(VALID_ALERT)

    assert result.status == "SUCCESS"
    assert result.trace_id == "trace-abc-123"
    assert result.correlation_id == "trace-abc-123"
    assert result.evidence
    assert result.evidence[0].entity_value == "203.0.113.10"
    assert result.errors == []


def test_no_evidence_is_recorded_as_not_found():
    with patch("soar.context_engine.lookup_indicator") as mock_query:
        mock_query.return_value = ("No data", "MATCH () RETURN 1", [])

        result = ContextEngine().enrich(VALID_ALERT)

    assert result.status == "NOT_FOUND"
    assert result.evidence == []
    assert result.limitations


def test_empty_graph_data_is_handled_gracefully():
    with patch("soar.context_engine.lookup_indicator") as mock_query:
        mock_query.return_value = ("No graph result", "MATCH () RETURN 1", [])

        result = ContextEngine().enrich(VALID_ALERT)

    assert result.status == "NOT_FOUND"
    assert not result.errors


def test_graph_rag_exception_is_normalized():
    with patch("soar.context_engine.lookup_indicator", side_effect=RuntimeError("neo4j unavailable")):
        result = ContextEngine().enrich(VALID_ALERT)

    assert result.status == "ERROR"
    assert result.errors
    assert result.evidence == []


def test_missing_optional_indicator_fields_do_not_break_pipeline():
    minimal_alert = SimpleNamespace(
        trace_id="trace-min-1",
        correlation_id="trace-min-1",
        ip="unknown",
        host="unknown",
        process="unknown",
        rule_id="1002",
        source="wazuh",
        event_id="wazuh-2001",
        timestamp="2026-10-11T12:00:00Z",
    )

    with patch("soar.context_engine.lookup_indicator") as mock_query:
        mock_query.return_value = (
            "related evidence found",
            "MATCH (r:Rule) RETURN r.id",
            ["{'id': '1002'}"],
        )

        result = ContextEngine().enrich(minimal_alert)

    assert result.status == "SUCCESS"
    assert result.evidence
    assert result.evidence[0].entity_type == "rule_id"


def test_trace_ids_are_preserved():
    with patch("soar.context_engine.lookup_indicator") as mock_query:
        mock_query.return_value = (
            "related evidence found",
            "MATCH (p:Process) RETURN p.name",
            ["{'process': 'sshd'}"],
        )

        result = ContextEngine().enrich(VALID_ALERT)

    assert result.trace_id == VALID_ALERT.trace_id
    assert result.correlation_id == VALID_ALERT.correlation_id


def test_evidence_does_not_include_unverified_material():
    with patch("soar.context_engine.lookup_indicator") as mock_query:
        mock_query.return_value = (
            "related evidence found",
            "MATCH (p:Process) RETURN p.name",
            ["{'process': 'sshd'}"],
        )

        result = ContextEngine().enrich(VALID_ALERT)

    assert result.evidence[0].entity_value == "203.0.113.10"
    assert "malware" not in str(result.evidence[0].metadata)


def test_invalid_alert_does_not_crash_context_engine():
    invalid_alert = object()
    result = ContextEngine().enrich(invalid_alert)  # type: ignore[arg-type]

    assert result.status == "ERROR"
    assert result.evidence == []
    assert result.errors


def test_graph_rag_output_style_is_compatible_with_repo():
    with patch("soar.context_engine.lookup_indicator") as mock_query:
        mock_query.return_value = (
            "answer text",
            "MATCH (p:Process) RETURN p.name LIMIT 1",
            ["{'name': 'sshd'}"],
        )

        result = ContextEngine().enrich(VALID_ALERT)

    assert result.evidence
    assert result.evidence[0].description == "{'name': 'sshd'}"
