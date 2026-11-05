import json
from pathlib import Path

import pytest

from soc_dashboard.core import (
    DEFAULT_WFA_MAPPING,
    MockPipeline,
    dataset_catalog,
    map_wfa_record,
    safe_preview,
    validate_mapping,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
WFA_FIXTURE = PROJECT_ROOT / "data" / "extracted_logs" / "cmd_lsass_memory_dumpert_syscalls_2020-10-1822561997.json"


def test_catalog_discovers_configured_fixture_without_exposing_other_paths():
    catalog = dataset_catalog()
    paths = {item["path"] for item in catalog["files"]}

    assert WFA_FIXTURE.relative_to(PROJECT_ROOT).as_posix() in paths
    assert all(not path.startswith(".env") for path in paths)
    assert catalog["directories"]


def _wfa_record(event_id=5156):
    record = {
        "EventID": event_id,
        "TimeCreated": "2026-10-11T12:00:00Z",
        "Hostname": "fixture-host",
        "ProcessID": "4242",
        "Application": r"C:\Windows\System32\example.exe",
        "Protocol": "6",
        "SourceAddress": "192.0.2.10",
    }
    if event_id == 5156:
        record.update({"DestAddress": "198.51.100.10", "DestPort": "443", "Direction": "%%14593"})
    else:
        record["SourcePort"] = "4444"
    return record


def test_json_and_jsonl_parsing_and_fixture_classification():
    pipeline = MockPipeline()
    result = pipeline.dry_run(source_path=str(WFA_FIXTURE))

    assert result["classification"] == "raw_windows_logs"
    assert result["records_read"] > 0
    assert result["valid_records"] == 4
    assert result["expected_nodes"] == 13
    assert result["expected_relationships"] == 16
    assert pipeline.graph.counts() == {"nodes": 0, "relationships": 0}

    json_result = pipeline.dry_run(file_name="one.json", content=json.dumps([_wfa_record()]))
    jsonl_result = pipeline.dry_run(file_name="two.jsonl", content=json.dumps(_wfa_record()) + "\n")
    assert json_result["valid_records"] == jsonl_result["valid_records"] == 1


def test_malformed_and_unsupported_input_are_reported():
    pipeline = MockPipeline()
    malformed = pipeline.dry_run(file_name="broken.jsonl", content='{"EventID": 5156}\nnot-json\n')
    unsupported = pipeline.dry_run(file_name="archive.zip", content="not a supported input")

    assert malformed["records_read"] == 1
    assert malformed["parse_errors"] == ["Line 2: invalid JSON"]
    assert malformed["valid_records"] == 0
    assert "Unsupported format" in unsupported["parse_errors"][0]


def test_sensitive_values_are_redacted_from_previews():
    preview = safe_preview({"Message": "api_key=private-value Bearer abc.def", "password": "also-private"})

    assert "private-value" not in str(preview)
    assert "abc.def" not in str(preview)
    assert preview["password"] == "[REDACTED]"


def test_mapping_validation_and_missing_fields_are_not_invented():
    custom_mapping = dict(DEFAULT_WFA_MAPPING)
    custom_mapping["hostname"] = "computer.name"
    validated = validate_mapping(custom_mapping)
    record = _wfa_record()
    record["computer"] = {"name": "mapped-host"}
    assert map_wfa_record(record, validated)["hostname"] == "mapped-host"

    with pytest.raises(ValueError, match="unsupported mapping fields"):
        validate_mapping({"injected_cypher": "EventID"})
    with pytest.raises(ValueError, match="missing required fields"):
        map_wfa_record({"EventID": 5156}, DEFAULT_WFA_MAPPING)


def test_mock_ingestion_is_confirmed_idempotent_and_retrievable():
    pipeline = MockPipeline()
    dry_run = pipeline.dry_run(file_name="wfa.json", content=json.dumps([_wfa_record()]))
    with pytest.raises(PermissionError):
        pipeline.ingest_mock(dry_run["run_id"], confirmed=False)

    first = pipeline.ingest_mock(dry_run["run_id"], confirmed=True)
    first_counts = pipeline.graph.counts()
    second = pipeline.ingest_mock(dry_run["run_id"], confirmed=True)

    assert first["graph"]["created_nodes"] == 6
    assert first["graph"]["created_relationships"] == 5
    assert second["graph"]["created_nodes"] == 0
    assert second["graph"]["created_relationships"] == 0
    assert pipeline.graph.counts() == first_counts
    alert = pipeline.alerts[first["alert_ids"][0]]["alert"]
    evidence = pipeline.graph.retrieve(alert)
    assert evidence
    assert all(item["evidence_id"].startswith("mock-evidence-") for item in evidence)


def test_document_dry_run_and_mock_index_are_separate_from_chroma():
    pipeline = MockPipeline()
    result = pipeline.dry_run(file_name="approved-guide.md", content="WFA events describe network connections and port binds.")
    assert result["classification"] == "knowledge_document"
    assert result["expected_chunks"] == 1
    assert pipeline.documents == []

    indexed = pipeline.index_mock(result["run_id"], confirmed=True)
    retrieval = pipeline.test_retrieval("WFA network connections")
    assert indexed["status"] == "MOCK_INDEXED"
    assert indexed["chunks_added"] == 1
    assert retrieval["document_source"] == "mock_knowledge_index"
    assert retrieval["evidence"]
    assert pipeline.knowledge_config["vector_store"] == "./chroma_db"


def test_approved_document_directory_applies_include_and_exclude_rules():
    pipeline = MockPipeline()
    result = pipeline.dry_run(source_path="data/Security-Datasets/docs")
    assert result["classification"] == "knowledge_document"
    assert result["status"] == "READY"
    assert pipeline.index_mock(result["run_id"], confirmed=True)["chunks_added"] > 0

    pipeline.set_knowledge_config({"include": ["*.md"], "exclude": ["*.md"]})
    excluded = pipeline.dry_run(source_path="data/Security-Datasets/docs")
    assert excluded["status"] == "ERROR"
    assert excluded["expected_chunks"] == 0
    with pytest.raises(ValueError, match="no valid document chunks"):
        pipeline.index_mock(excluded["run_id"], confirmed=True)