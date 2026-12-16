"""
PB-GOV-01 (2026-11-29): playbook governance actions are real data the pipeline uses.

Before: the registry started empty, the pipeline never read it (disabling a playbook changed nothing) and "test"
marked any content TEST_PASSED. Now the git playbooks are imported, the pipeline follows the registry (enabled version
content, disabled = not proposed) and the test step validates the content.
"""

from __future__ import annotations

from typing import Any
import uuid

import pytest

from soar.governance.playbook_registry import (
    governed_playbook,
    invalidate_cache,
    sync_repository_playbooks,
    validate_playbook_yaml,
)
from soar.governance.playbook_service import PlaybookGovernanceService as PGS
from soar.iam.db import get_iam_db
from soar.iam.models import PlaybookDefinition
from soc_dashboard.server import service  # importing the app runs the startup sync


def _alert() -> dict:
    uid = uuid.uuid4().hex[:10]
    return {"id": f"pbgov-{uid}", "timestamp": "2026-11-29T08:00:00Z",
            "rule": {"id": "31103", "level": 12, "description": "SQL injection attempt"},
            "agent": {"name": "web-01", "ip": "10.0.0.12"},
            "data": {"srcip": f"198.51.100.{uuid.uuid4().int % 200 + 20}", "url": "/login.php?id=1' OR '1'='1",
                     "method": "GET"}}


def _playbook_rec(alert: dict) -> Any:
    service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=True)
    rec = service.orchestrator.recommendation_store.get_by_alert_id(alert["id"])
    return rec.get("playbook_recommendation") or (rec.get("recommended_playbook") or {}).get("playbook_recommendation")


def test_repository_playbooks_are_registered_and_sync_is_idempotent():
    with get_iam_db() as db:
        report = sync_repository_playbooks(db)
        assert not report["imported"] and not report["new_revisions"], "startup already imported everything"
        rows = {d.playbook_id: d.status for d in db.query(PlaybookDefinition).all()}
    assert all(rows.get(f"WAF-{i:03d}") == "ENABLED" for i in range(1, 11)), rows
    assert all(rows.get(f"EDR-{i:03d}") == "DRAFT" for i in range(1, 6)), "EDR playbooks are DRAFT, never auto-enabled"
    gov = governed_playbook("WAF-001")
    assert gov["status"] == "ENABLED" and gov["spec"]["playbook_id"] == "WAF-001"


def test_disabling_a_playbook_changes_new_recommendations():
    first = _playbook_rec(_alert())
    pid = first["playbook_id"]
    assert first["status"] == "MATCHED" and first["governance"]["status"] == "ENABLED" and first["recommended_steps"]
    with get_iam_db() as db:
        version = governed_playbook(pid)["version"]
        ok, err = PGS.disable_playbook(db, pid, reason="false positives on the payment API")
        assert ok, err
    try:
        second = _playbook_rec(_alert())
        assert second["status"] == "PLAYBOOK_DISABLED" and second["recommended_steps"] == []
        assert "false positives on the payment API" in second["reason_for_selection"]
    finally:
        with get_iam_db() as db:
            ok, err, _ = PGS.activate_version(db, pid, version, reason="re-enabled after test")
            assert ok, err
    assert _playbook_rec(_alert())["status"] == "MATCHED"


def test_activated_new_version_content_is_what_the_pipeline_uses():
    pid = _playbook_rec(_alert())["playbook_id"]
    with get_iam_db() as db:
        current = governed_playbook(pid)
        old_version = current["version"]
        import yaml
        spec = dict(current["spec"])
        marker = f"Verify with the DBA on duty ({uuid.uuid4().hex[:6]})"
        spec["analysis_steps"] = [{"step_id": "S0", "name": marker}] + list(spec["analysis_steps"])
        new_version = f"t-{uuid.uuid4().hex[:6]}"
        ok, err, _ = PGS.create_or_update_draft(db, pid, spec["name"], "test revision",
                                                yaml.safe_dump(spec, allow_unicode=True), new_version)
        assert ok, err
        assert PGS.test_version(db, pid, new_version)[0]
        assert PGS.publish_version(db, pid, new_version)[0]
        assert PGS.activate_version(db, pid, new_version, reason="test")[0]
    try:
        rec = _playbook_rec(_alert())
        assert rec["governance"]["version"] == new_version and rec["recommended_steps"][0] == marker
    finally:
        with get_iam_db() as db:
            assert PGS.activate_version(db, pid, old_version, reason="restore")[0]


@pytest.mark.parametrize("content,needle", [
    ("playbook_id: X-1\nname: x\n", "no steps"),
    ("playbook_id: X-1\nname: x\nanalysis_steps: [a]\nrecommended_actions:\n  - action: BLOCK_IP\n    executed: true\n",
     "not advisory-only"),
    ("playbook_id: X-2\nname: x\nanalysis_steps: [a]\n", "does not match"),
    ("playbook_id: [unclosed\n", "does not parse"),
])
def test_validator_rejects_bad_playbooks(content, needle):
    ok, errors, _ = validate_playbook_yaml(content, expected_id="X-1")
    assert not ok and any(needle in e for e in errors), errors


def test_test_step_is_real_and_blocks_publication():
    pid = f"TST-{uuid.uuid4().hex[:6]}"
    with get_iam_db() as db:
        ok, _, _ = PGS.create_or_update_draft(db, pid, "unsafe", "", f"playbook_id: {pid}\nname: unsafe\n"
                                              "analysis_steps: [a]\nsafety:\n  auto_execute: true\n", "1")
        assert ok
        ok, err, ver = PGS.test_version(db, pid, "1")
        assert not ok and ver.test_status == "TEST_FAILED" and "advisory" in err
        ok, err, _ = PGS.publish_version(db, pid, "1")
        assert not ok
    invalidate_cache()


def test_ai_analysis_never_proposes_a_disabled_playbook():
    """PB-GOV-R1: the analysis block named WAF playbooks the registry had disabled."""
    alert = _alert()
    service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=True)
    rec = service.orchestrator.recommendation_store.get_by_alert_id(alert["id"])
    pid = ((rec.get("analysis") or {}).get("result") or {}).get("playbook_id")
    assert pid, "the offline analyst names a playbook for this alert (baseline)"
    with get_iam_db() as db:
        version = governed_playbook(pid)["version"]
        assert PGS.disable_playbook(db, pid, reason="testing the analysis block")[0]
    try:
        alert = _alert()
        service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=True)
        rec = service.orchestrator.recommendation_store.get_by_alert_id(alert["id"])
        result = (rec.get("analysis") or {}).get("result") or {}
        assert result.get("playbook_id") == "" and pid in result.get("playbook_registry_note", ""), result.get("playbook_id")
    finally:
        with get_iam_db() as db:
            assert PGS.activate_version(db, pid, version, reason="restore")[0]
