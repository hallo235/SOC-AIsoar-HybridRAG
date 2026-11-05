import hashlib
import json
from pathlib import Path

import pytest

from soc_knowledge import catalog, dry_run


def _stage(monkeypatch, tmp_path, source_id, file_name, payload, license_id):
    root = tmp_path / "knowledge_sources"
    root.mkdir(exist_ok=True)
    monkeypatch.setattr(catalog, "KNOWLEDGE_ROOT", root)
    monkeypatch.setattr(dry_run, "KNOWLEDGE_ROOT", root)
    path = root / file_name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    source_root = "https://github.com/mitre-attack/attack-stix-data" if source_id == "mitre_attack_enterprise" else catalog.SOURCE_SPECS[source_id]["official_url"]
    manifest = {
        "source_version": "fixture-v1",
        "retrieved_at": "2026-10-11T12:00:00Z",
        "source_url": source_root,
        "license_id": license_id,
        "sha256": digest,
    }
    path.with_name(path.name + ".provenance.json").write_text(json.dumps(manifest), encoding="utf-8")
    return path


def test_source_catalog_only_lists_allowlisted_authoritative_sources(monkeypatch, tmp_path):
    result = catalog.source_catalog()

    assert {item["source_id"] for item in result["sources"]} == {
        "mitre_attack_enterprise", "sigma_rules", "nvd_cve_2", "cisa_kev"
    }
    assert result["local_files"] == []
    assert result["automatic_dataset_ingestion"] is False
    assert result["network_downloads_enabled"] is False


def test_attack_stix_dry_run_counts_only_explicit_stix_relationships(monkeypatch, tmp_path):
    technique_id = "attack-pattern--11111111-1111-4111-8111-111111111111"
    tactic_id = "x-mitre-tactic--22222222-2222-4222-8222-222222222222"
    group_id = "intrusion-set--33333333-3333-4333-8333-333333333333"
    missing_technique_id = "attack-pattern--66666666-6666-4666-8666-666666666666"
    revoked_malware_id = "malware--77777777-7777-4777-8777-777777777777"
    deprecated_tool_id = "tool--88888888-8888-4888-8888-888888888888"
    identity_id = "identity--99999999-9999-4999-8999-999999999999"
    subtechnique_id = "attack-pattern--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    mitigation_id = "course-of-action--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    technique = {
        "type": "attack-pattern", "id": technique_id, "name": "Synthetic Technique",
        "x_mitre_version": "1.2", "external_references": [{"source_name": "mitre-attack", "external_id": "T1234"}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
    }
    tactic = {"type": "x-mitre-tactic", "id": tactic_id, "name": "Execution", "x_mitre_shortname": "execution"}
    group = {"type": "intrusion-set", "id": group_id, "name": "Synthetic Group"}
    relationship = {
        "type": "relationship", "id": "relationship--44444444-4444-4444-8444-444444444444",
        "relationship_type": "uses", "source_ref": group_id, "target_ref": technique_id,
    }
    subtechnique_relationship = {
        "type": "relationship", "id": "relationship--dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "relationship_type": "subtechnique-of", "source_ref": subtechnique_id, "target_ref": technique_id,
    }
    mitigation_relationship = {
        "type": "relationship", "id": "relationship--eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        "relationship_type": "mitigates", "source_ref": mitigation_id, "target_ref": technique_id,
    }
    unresolved_relationship = {
        "type": "relationship", "id": "relationship--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "relationship_type": "uses", "source_ref": group_id,
        "target_ref": "attack-pattern--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    }
    unknown_relationship = {
        "type": "relationship", "id": "relationship--cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "relationship_type": "related-to", "source_ref": group_id, "target_ref": technique_id,
    }
    path = _stage(monkeypatch, tmp_path, "mitre_attack_enterprise", "enterprise.json", {
        "type": "bundle", "spec_version": "2.1", "objects": [
            technique, tactic, group, relationship, technique,
            {"type": "attack-pattern", "id": subtechnique_id, "name": "Synthetic Subtechnique", "external_references": [{"source_name": "mitre-attack", "external_id": "T1234.001"}], "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
            {"type": "course-of-action", "id": mitigation_id, "name": "Synthetic mitigation"},
            {"type": "attack-pattern", "id": missing_technique_id, "name": "Missing external reference"},
            {"type": "malware", "id": revoked_malware_id, "name": "Revoked sample", "revoked": True},
            {"type": "tool", "id": deprecated_tool_id, "name": "Deprecated sample", "x_mitre_deprecated": True},
            {"type": "tool", "id": "tool--not-a-valid-uuid-000000000000", "name": "Malformed stable ID"},
            {"type": "identity", "id": identity_id, "name": "Unsupported object type"},
            subtechnique_relationship, mitigation_relationship,
            unresolved_relationship, unknown_relationship, unresolved_relationship,
        ]
    }, "MITRE-ATTACK-TERMS")

    result = dry_run.run_knowledge_dry_run("mitre_attack_enterprise", str(path))

    assert result["status"] == "PARTIAL"
    assert result["accepted_records"] == 5
    assert result["accepted_entities_by_label"] == {"AttackTactic": 1, "Mitigation": 1, "Technique": 2, "ThreatGroup": 1}
    assert result["duplicates_in_source"] == 2
    assert len(result["duplicate_details"]) == 2
    assert result["rejected_records"] == 2
    assert any("mitre-attack external_reference" in item["reason"] for item in result["rejected_details"])
    assert any("STIX id" in item["reason"] for item in result["rejected_details"])
    assert result["ignored_records"] == 5
    assert result["ignored_by_reason"] == {
        "Deprecated STIX object.": 1,
        "Revoked STIX object.": 1,
        "STIX object type is not mapped by this initial knowledge schema.": 1,
        "Relationship endpoint unresolved; no edge estimated.": 1,
        "STIX relationship type or endpoint labels are not mapped: related-to.": 1,
    }
    assert result["unresolved_external_references"] == [{
        "relationship_id": unresolved_relationship["id"],
        "relationship_type": "uses",
        "source_ref": group_id,
        "target_ref": unresolved_relationship["target_ref"],
        "reason": "One or both endpoints are absent, deprecated, revoked, or not mapped in this snapshot.",
    }]
    assert result["embedded_version"] == "2.1"
    assert result["record_versions_observed"] == ["1.2"]
    assert result["estimated_entities_by_label"] == {"AttackTactic": 1, "KnowledgeSource": 1, "Mitigation": 1, "Technique": 2, "ThreatGroup": 1}
    assert result["estimated_relationships_by_type"] == {"HAS_TACTIC": 2, "MITIGATES": 1, "SOURCED_FROM": 5, "SUBTECHNIQUE_OF": 1, "USES_TECHNIQUE": 1}
    assert result["db_writes"] == result["vector_writes"] == result["network_calls"] == result["gemini_calls"] == 0
    assert result["write_eligible"] is False


def test_sigma_requires_a_rule_and_reports_unresolved_attack_tags(monkeypatch, tmp_path):
    content = """title: Synthetic Sigma Rule
id: 55555555-5555-4555-8555-555555555555
status: test
description: Synthetic test only
author: SOC fixture
logsource:
  product: windows
detection:
  selection:
    EventID: 4688
  condition: selection
tags:
  - attack.t1059.001
"""
    path = _stage(monkeypatch, tmp_path, "sigma_rules", "rules/demo.yml", content, "DRL-1.1")

    result = dry_run.run_knowledge_dry_run("sigma_rules", str(path))

    assert result["accepted_records"] == 1
    assert result["estimated_entities_by_label"] == {"DetectionRule": 1, "KnowledgeSource": 1}
    assert result["unresolved_external_references"] == ["T1059.001"]
    assert result["estimated_relationships_by_type"] == {"SOURCED_FROM": 1}


def test_nvd_and_kev_use_cve_ids_as_stable_vulnerability_identity(monkeypatch, tmp_path):
    nvd_path = _stage(monkeypatch, tmp_path, "nvd_cve_2", "nvd-page.json", {
        "format": "NVD_CVE", "version": "2.0", "timestamp": "2026-10-11T12:00:00.000",
        "vulnerabilities": [
            {"cve": {"id": "CVE-2026-12345", "descriptions": [{"lang": "en", "value": "Synthetic vuln."}], "published": "2026-01-01T00:00:00.000", "lastModified": "2026-01-02T00:00:00.000"}},
            {"cve": {"id": "CVE-2026-12345", "descriptions": []}},
        ],
    }, "NIST-NVD-TERMS")
    kev_path = _stage(monkeypatch, tmp_path, "cisa_kev", "kev.json", {
        "catalogVersion": "fixture-2026-10-11", "dateReleased": "2026-10-11T00:00:00Z", "count": 1,
        "vulnerabilities": [{"cveID": "CVE-2026-12345", "vendorProject": "Synthetic", "product": "Example", "dateAdded": "2026-10-01", "requiredAction": "Apply vendor update", "dueDate": "2026-10-20", "knownRansomwareCampaignUse": "Unknown"}],
    }, "CC0-1.0")

    nvd = dry_run.run_knowledge_dry_run("nvd_cve_2", str(nvd_path))
    kev = dry_run.run_knowledge_dry_run("cisa_kev", str(kev_path))

    assert nvd["accepted_records"] == 1
    assert nvd["duplicates_in_source"] == 1
    assert nvd["estimated_entities_by_label"] == {"KnowledgeSource": 1, "Vulnerability": 1}
    assert kev["accepted_records"] == 1
    assert kev["embedded_version"] == "fixture-2026-10-11"
    assert kev["estimated_relationships_by_type"] == {"SOURCED_FROM": 1}


def test_missing_or_mismatched_provenance_blocks_review_and_external_paths_are_rejected(monkeypatch, tmp_path):
    root = tmp_path / "knowledge_sources"
    root.mkdir()
    monkeypatch.setattr(catalog, "KNOWLEDGE_ROOT", root)
    monkeypatch.setattr(dry_run, "KNOWLEDGE_ROOT", root)
    path = root / "kev.json"
    path.write_text(json.dumps({"catalogVersion": "v1", "vulnerabilities": [{"cveID": "CVE-2026-12345"}]}), encoding="utf-8")
    result = dry_run.run_knowledge_dry_run("cisa_kev", str(path))

    assert result["status"] == "BLOCKED"
    assert result["provenance_status"] == "INCOMPLETE"
    assert result["write_eligible"] is False
    assert result["db_writes"] == 0
    with pytest.raises(ValueError, match="inside data/knowledge_sources"):
        dry_run.run_knowledge_dry_run("cisa_kev", "data/Security-Datasets/scripts/misc/sigma-event-logs-otr.yml")


def test_existing_sigma_named_test_fixture_is_rejected_as_not_a_rule(monkeypatch, tmp_path):
    content = "kind: test-fixture\nname: fixture\ngroups: []\nrules: []\n"
    path = _stage(monkeypatch, tmp_path, "sigma_rules", "fixtures/not-a-rule.yml", content, "DRL-1.1")

    result = dry_run.run_knowledge_dry_run("sigma_rules", str(path))

    assert result["accepted_records"] == 0
    assert result["rejected_records"] == 1
    assert result["status"] == "BLOCKED"
    assert "non-rule YAML fixtures are not imported" in result["errors"][0]