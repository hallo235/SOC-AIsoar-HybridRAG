"""
LAB-01 (2026-11-29): the infrastructure lab's detection contract (S1, S2, S4–S8) drives triage.

Before: only 4 of the 13 lab rules were handled correctly — a port scan (100201) became a "web vulnerability scanner"
with risk 85, firewall policy violations (100205/100206) became "HTTP flood"/"directory traversal" (and an internal host
was proposed for blocking), the AD brute force became a web login attack, and the level-12 privileged-group change was
a generic HIGH. Documentation IP ranges stand in for the lab zones (the real ranges are never written to git).
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest

from soar.detection_catalog import CATALOG_PATH, match_detection
from soar.governance.playbook_service import PlaybookGovernanceService as PGS
from soar.iam.db import get_iam_db
from soc_dashboard.server import service

WAN, DMZ, INT, SOC = "198.51.100.66", "192.0.2.10", "203.0.113.20", "203.0.113.140"

CASES = [
    # rule, level, groups, data, expected attack_type, severity, playbook, action (None = no approval), target
    ("100101", 10, ["web", "sqlinjection", "modsecurity"], {"srcip": WAN}, "sql injection", "HIGH", "WAF-001", "BLOCK", WAN),
    ("100110", 10, ["attack", "modsecurity", "access_denied"], {"srcip": WAN}, "waf block (companion)", "MEDIUM", "LAB-WAF-BLOCK", None, None),
    ("100103", 10, ["web", "xss", "modsecurity"], {"srcip": WAN}, "cross-site scripting", "HIGH", "WAF-002", "BLOCK", WAN),
    ("100120", 10, ["authentication_failures", "brute_force"], {"srcip": WAN, "url": "/login.php"}, "web login brute force", "HIGH", "WAF-009", "BLOCK", WAN),
    ("100201", 10, ["scan", "recon"], {"srcip": WAN, "dstip": DMZ}, "port scan / reconnaissance", "MEDIUM", "NET-001", None, None),
    ("100202", 10, ["policy_violation"], {"srcip": WAN, "dstip": INT, "dstport": "445"}, "inter-zone policy violation", "HIGH", "NET-002", "BLOCK", WAN),
    ("100203", 10, ["policy_violation"], {"srcip": WAN, "dstip": SOC}, "inter-zone policy violation", "HIGH", "NET-002", "BLOCK", WAN),
    ("100204", 10, ["policy_violation"], {"srcip": DMZ, "dstip": INT}, "inter-zone policy violation", "HIGH", "NET-002", "INVESTIGATE", DMZ),
    ("100205", 10, ["policy_violation"], {"srcip": DMZ, "dstip": SOC}, "inter-zone policy violation", "HIGH", "NET-002", "INVESTIGATE", DMZ),
    ("100206", 10, ["policy_violation"], {"srcip": INT, "dstip": SOC}, "inter-zone policy violation", "HIGH", "NET-002", "INVESTIGATE", INT),
    ("100301", 10, ["authentication_failures", "brute_force"], {"srcip": WAN}, "smb brute force against active directory", "HIGH", "AD-001", "BLOCK", WAN),
    ("100305", 10, ["adduser"], {"srcip": INT, "win": {"eventdata": {"targetUserName": "svc_new", "subjectUserName": "helpdesk01"}}},
     "active directory user created", "HIGH", "AD-002", "INVESTIGATE", "helpdesk01"),
    ("100304", 12, ["privilege_escalation", "group_changed"], {"srcip": INT, "win": {"eventdata": {"targetUserName": "Domain Admins", "subjectUserName": "helpdesk01"}}},
     "privileged group membership change", "CRITICAL", "AD-003", "INVESTIGATE", "helpdesk01"),
]


def _alert(rule_id, level, groups, data, agent="lab-host"):
    return {"id": f"lab01-{uuid.uuid4().hex[:10]}", "timestamp": "2026-11-28T14:13:00.000+0000",
            "rule": {"id": rule_id, "level": level, "description": f"lab rule {rule_id}", "groups": groups},
            "agent": {"id": "001", "name": agent}, "data": data, "full_log": "lab event"}


def _run(alert):
    res = service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=True)
    rec = service.orchestrator.recommendation_store.get_by_alert_id(alert["id"])
    pr = rec.get("playbook_recommendation") or (rec.get("recommended_playbook") or {}).get("playbook_recommendation")
    return res, rec, pr


@pytest.mark.parametrize("rule_id,level,groups,data,attack,severity,playbook,action,target", CASES,
                         ids=[c[0] for c in CASES])
def test_every_lab_rule_is_triaged_by_the_contract(rule_id, level, groups, data, attack, severity, playbook, action, target):
    res, rec, pr = _run(_alert(rule_id, level, groups, data))
    assert rec["attack_type"] == attack and rec["severity"] == severity
    assert pr["playbook_id"] == playbook and pr["status"] == "MATCHED" and pr["detection"]["rule_id"] == rule_id
    appr = res.approval_request
    if action is None:
        assert appr is None, "MONITOR (already blocked / reconnaissance) never asks for approval"
    else:
        assert appr["action"] == action and appr["target"] == target and appr["executed"] is False


def test_internal_sources_are_never_proposed_for_blocking():
    for rule_id, *_rest, action, target in CASES:
        if action == "BLOCK":
            assert target == WAN, rule_id


def test_internal_cidrs_turn_a_block_into_an_investigation(monkeypatch):
    monkeypatch.setenv("SOAR_INTERNAL_CIDRS", "203.0.113.0/24")
    det = match_detection(_alert("100101", 10, ["sqlinjection"], {"srcip": INT}))
    assert det.action == "INVESTIGATE" and "internal" in det.reason.lower()
    det = match_detection(_alert("100202", 10, ["policy_violation"], {"srcip": WAN}))
    assert det.action == "BLOCK", "a WAN rule keeps its block even with the variable set"


def test_wrapped_webhook_envelope_and_actor_context():
    det = match_detection({"source": "wazuh", "source_mode": "live", "alert": _alert(*CASES[-1][:4])})
    assert det.scenario == "S8" and det.context["subject_user"] == "helpdesk01"
    assert det.context["target_user"] == "Domain Admins" and det.severity == "CRITICAL"


def test_disabling_the_playbook_removes_its_containment_proposal():
    with get_iam_db() as db:
        version = next(v for v in PGS.list_all_playbooks(db) if v["playbook_id"] == "NET-002")["active_version"]
        assert PGS.disable_playbook(db, "NET-002", reason="testing governance on lab playbooks")[0]
    try:
        res, rec, pr = _run(_alert("100202", 10, ["policy_violation"], {"srcip": WAN, "dstip": INT}))
        assert pr["status"] == "PLAYBOOK_DISABLED" and res.approval_request["action"] == "INVESTIGATE"
    finally:
        with get_iam_db() as db:
            assert PGS.activate_version(db, "NET-002", version, reason="restore after test")[0]


def test_catalog_holds_no_lab_addresses():
    text = Path(CATALOG_PATH).read_text(encoding="utf-8")
    assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text), "zone ranges must not be committed"
    for f in Path(CATALOG_PATH).parent.glob("*.yaml"):
        assert not re.search(r"\b10\.10\.\d+\.\d+", f.read_text(encoding="utf-8")), f.name


def test_older_lab_numbering_is_not_misread_as_the_current_contract():
    """The lab renumbered its rules: in the older export 100201 was a ModSecurity SQLi rule (groups modsec/sqli)."""
    old_sqli = _alert("100201", 8, ["modsec", "web", "attack", "sqli"], {"srcip": WAN})
    old_scanner = _alert("100206", 6, ["modsec", "web", "attack", "scanner"], {"srcip": WAN})
    assert match_detection(old_sqli) is None and match_detection(old_scanner) is None
    assert match_detection(_alert("100201", 10, ["scan", "recon"], {"srcip": WAN})).scenario == "S5"
