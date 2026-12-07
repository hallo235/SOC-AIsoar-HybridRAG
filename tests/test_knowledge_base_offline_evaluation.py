from unittest.mock import patch

from soar.context_engine import ContextEngine
from soc_knowledge.evaluation import run_offline_alert_evaluation


class MockOfflineAnalyst:
    def analyze(self, _alert, _context):
        return {
            "status": "SUCCESS",
            "severity_assessment": {"level": "HIGH"},
            "observations": [
                {"statement": "The selected fixture has a knowledge evidence reference.", "evidence_refs": ["kb-evidence-1"]},
            ],
            "inferences": [
                {"statement": "This synthetic correlation is uncertain.", "evidence_refs": ["not-returned"], "uncertainty": "high"},
            ],
            "recommendations": [
                {"action": "Review the synthetic record.", "evidence_refs": ["kb-evidence-1"]},
                {"action": "Unsupported synthetic suggestion.", "evidence_refs": []},
            ],
            "uncertainties": ["Fixture-only correlation; no compromise conclusion."],
            "missing_information": ["No production context is included."],
            "model_metadata": {"provider": "mock"},
        }


def test_offline_evaluation_uses_wazuh_context_engine_and_reports_grounding():
    alert = {
        "id": "eval-wazuh-001",
        "timestamp": "2026-10-11T12:00:00Z",
        "source_type": "wazuh",
        "rule": {"id": "1002", "description": "Synthetic authentication alert", "level": 7},
        "agent": {"id": "test-agent", "name": "test-host"},
        "data": {"srcip": "192.0.2.100", "user": "test-user", "process": "sshd"},
    }
    knowledge_record = {
        "evidence_id": "kb-evidence-1",
        "description": "Synthetic technique entry.",
        "evidence_class": "VERIFIED_KNOWLEDGE_FACT",
        "source_id": "mitre_attack_enterprise",
        "source_version": "synthetic-v1",
        "record_external_id": "T1234",
        "content_sha256": "a" * 64,
    }
    with patch("soar.context_engine.lookup_indicator", return_value=("mock answer", "MATCH (:Technique)", [str(knowledge_record)])) as retrieve:
        report = run_offline_alert_evaluation(
            [alert],
            context_engine=ContextEngine(source="mock_offline_graph"),
            analyst=MockOfflineAnalyst(),
            expectations={"eval-wazuh-001": {"expected_evidence_ids": ["kb-evidence-1"], "expected_verdict": "HIGH"}},
        )

    assert report["status"] == "COMPLETE"
    assert report["evaluation_scope"] == "explicit test fixtures only; never knowledge-corpus ingestion"
    assert report["alerts_evaluated"] == 1
    assert report["expected_evidence_recall"] == 1.0
    assert report["claim_grounding_rate"] == 0.5
    assert report["claims_unsupported_or_uncited"] == 1
    assert report["recommendations_grounded"] == 1
    assert report["recommendations_unsupported_or_uncited"] == 1
    assert report["recommendation_grounding_rate"] == 0.5
    assert report["verdict_accuracy"] == 1.0
    assert report["retrieved_evidence_classes"] == {"VERIFIED_KNOWLEDGE_FACT": 1}
    row = report["results"][0]
    assert row["input_class"] == "test_only_evaluation"
    assert row["alert_facts"]["host"] == "test-host"
    assert row["retrieved_evidence"][0]["source_version"] == "synthetic-v1"
    assert row["inferred_correlations"][0]["uncertainty"] == "high"
    assert report["results"][0]["uncertainties"] == ["Fixture-only correlation; no compromise conclusion."]
    assert report["database_writes"] == report["vector_writes"] == report["network_calls"] == 0
    assert retrieve.called


def test_offline_evaluation_never_overstates_evidence_without_provenance():
    alert = {
        "id": "eval-wazuh-002",
        "timestamp": "2026-10-11T12:00:00Z",
        "rule": {"id": "1003", "description": "Synthetic alert", "level": 5},
        "agent": {"name": "test-host"},
        "data": {"srcip": "192.0.2.101"},
    }
    evidence = {"evidence_id": "evidence-unverified", "evidence_class": "VERIFIED_KNOWLEDGE_FACT"}
    with patch("soar.context_engine.lookup_indicator", return_value=("mock", "MATCH ()", [str(evidence)])):
        report = run_offline_alert_evaluation(
            [alert], context_engine=ContextEngine(), analyst=MockOfflineAnalyst(), expectations={}
        )

    assert report["retrieved_evidence_classes"] == {"UNVERIFIED_KNOWLEDGE_FACT": 1}
    assert report["unclassified_evidence_count"] == 0