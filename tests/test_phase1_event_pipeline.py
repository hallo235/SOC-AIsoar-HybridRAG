import pytest

from soar.ingestion import ingest_wazuh_alert


@pytest.fixture
def sample_alert():
    return {
        "id": "wazuh-1001",
        "timestamp": "2026-10-11T12:00:00Z",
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
        "full_log": "Failed password for admin from 203.0.113.10",
    }


def test_valid_alert_json_is_normalized(sample_alert):
    result = ingest_wazuh_alert(sample_alert, source="wazuh", is_mock=True)

    assert result["status"] == "accepted"
    assert result["normalized_alert"]["alert_id"] == "wazuh-1001"
    assert result["normalized_alert"]["source"] == "wazuh"
    assert result["normalized_alert"]["status"] == "NORMALIZED"


def test_missing_required_rule_metadata_fails_gracefully():
    bad_alert = {
        "id": "wazuh-1002",
        "timestamp": "2026-10-11T12:00:00Z",
        "agent": {"name": "web-server-01"},
        "data": {"srcip": "203.0.113.11"},
    }

    result = ingest_wazuh_alert(bad_alert, source="wazuh", is_mock=True)

    assert result["status"] == "error"
    assert result["errors"]
    assert result["normalized_alert"] is None


def test_duplicate_alert_is_detected(sample_alert):
    seen = set()
    first = ingest_wazuh_alert(sample_alert, source="wazuh", is_mock=True, seen_alerts=seen)
    second = ingest_wazuh_alert(sample_alert, source="wazuh", is_mock=True, seen_alerts=seen)

    assert first["status"] == "accepted"
    assert second["status"] == "duplicate"
    assert second["is_duplicate"] is True


def test_trace_id_is_preserved_across_workflow(sample_alert):
    result = ingest_wazuh_alert(sample_alert, source="wazuh", is_mock=True)
    trace_id = result["trace_id"]

    assert trace_id is not None
    assert all(event["trace_id"] == trace_id for event in result["workflow_events"])
    assert result["audit_records"][0]["trace_id"] == trace_id


def test_audit_record_is_created(sample_alert):
    result = ingest_wazuh_alert(sample_alert, source="wazuh", is_mock=True)

    assert result["audit_records"]
    assert result["audit_records"][0]["action"] == "normalize_alert"
    assert result["audit_records"][0]["result"] == "accepted"


def test_invalid_input_does_not_crash_pipeline():
    result = ingest_wazuh_alert("this is not a dictionary", source="wazuh", is_mock=True)

    assert result["status"] == "error"
    assert result["normalized_alert"] is None
    assert isinstance(result["errors"], list)
