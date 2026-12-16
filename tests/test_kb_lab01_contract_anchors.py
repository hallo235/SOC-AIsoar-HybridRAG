"""
KB-LAB-01 (2026-12-07): lab rules without `rule.mitre` reach their knowledge through the detection contract.

Live S7/S8 run on the VM (2026-12-07 18:31–18:33): the lab rules 100304/100305 carry no `rule.mitre`, so the graph
channel returned NOT_FOUND and hybrid retrieval ended INSUFFICIENT_EVIDENCE for both S8 alerts (S7 was found through
the web brute-force mapping). The partner contract (playbooks/lab/detection_catalog.yaml, ADR-42) already names the
MITRE techniques and playbooks; they are now retrieval anchors — never reported as MITRE observed in the telemetry.
Alert shapes follow the live alerts; names and addresses are placeholders.
"""

from __future__ import annotations

import pytest

from soar import attack_classifier as ac
from soar import hybrid_rag as hr
from soar.hybrid_rag import HybridRAGRetriever, build_knowledge_index
from soar.knowledge_retriever import Neo4jKnowledgeRetriever

INT = "203.0.113.20"


def _alert(rule_id, level, groups, desc, eventdata, event_id):
    return {"id": f"kb-lab01-{rule_id}", "timestamp": "2026-12-07T11:33:02.000+0000",
            "rule": {"id": rule_id, "level": level, "description": desc, "groups": ["soc_lab", "windows", "ad", *groups]},
            "agent": {"id": "002", "name": "dc01"}, "data": {"srcip": INT, "win": {
                "system": {"eventID": event_id, "channel": "Security"}, "eventdata": eventdata}},
            "full_log": "lab event"}


S8_USER = _alert("100305", 10, ["adduser"], "S8 tạo user AD mới lab_user bởi lab_admin",
                 {"targetUserName": "lab_user", "subjectUserName": "lab_admin"}, "4720")
S8_GROUP = _alert("100304", 12, ["privilege_escalation", "group_changed"],
                  "S8 thêm thành viên vào nhóm đặc quyền Domain Admins bởi lab_admin",
                  {"targetUserName": "Domain Admins", "subjectUserName": "lab_admin"}, "4728")
S7 = _alert("100301", 10, ["authentication_failures", "brute_force"],
            "S7 brute force AD: >=8 lần đăng nhập thất bại (4625) từ cùng IP trên dc01 trong 120 s", {}, "4625")


@pytest.fixture(scope="module")
def index():
    return build_knowledge_index(include_governed=False)


def _titles(res):
    return [e.title for e in res.evidence]


def test_contract_ids_are_anchors_but_not_observed_telemetry():
    assert ac.extract_alert_mitre_ids(S8_GROUP) == []  # what the lab sends
    assert ac.lab_contract_mitre_ids(S8_GROUP) == ["T1098", "T1078.002"]
    assert ac.retrieval_mitre_anchors(S8_USER) == ["T1136.002"]
    tagged = {**S8_GROUP, "rule": {**S8_GROUP["rule"], "mitre": {"id": ["T1484"]}}}
    assert ac.retrieval_mitre_anchors(tagged) == ["T1484"]  # Wazuh tags win over the contract
    assert ac.lab_contract_mitre_ids({"rule": {"id": "5710", "groups": ["sshd"]}}) == []


@pytest.mark.parametrize("alert,playbook,technique", [(S8_USER, "AD-002", "T1136"), (S8_GROUP, "AD-003", "T1098")],
                         ids=["100305", "100304"])
def test_s8_reaches_its_playbook_and_attack_technique(index, monkeypatch, alert, playbook, technique):
    after = HybridRAGRetriever(index=index).retrieve(alert)
    titles = " | ".join(_titles(after))
    assert playbook in titles, titles
    assert any(technique in t for t in _titles(after)), titles
    assert after.status != "INSUFFICIENT_EVIDENCE"
    assert any(t.startswith(technique) for t in after.supported_mitre_ids), after.supported_mitre_ids
    assert after.classification["alert_mitre_ids"] == []  # still nothing claimed as observed telemetry
    assert after.classification["contract_mitre_ids"]

    monkeypatch.setattr(hr, "lab_contract_mitre_ids", lambda _a: [])  # the code before KB-LAB-01
    before = HybridRAGRetriever(index=index).retrieve(alert)
    assert before.status == "INSUFFICIENT_EVIDENCE"
    assert not any(technique in t for t in _titles(before))


def test_s7_retrieval_is_unchanged_by_the_contract_anchor(index):
    res = HybridRAGRetriever(index=index).retrieve(S7)
    assert any("AD-001" in t or "T1110" in t for t in _titles(res)), _titles(res)


def test_graph_channel_queries_neo4j_with_contract_ids(monkeypatch):
    kr = Neo4jKnowledgeRetriever(uri="neo4j+s://example.invalid", user="u", password="p")
    asked = []

    def fake_live(tid, ip=None, process=None):
        asked.append(tid)
        return [{"id": tid, "title": "x", "tactics": ["persistence"], "tools": []}], [], []

    monkeypatch.setattr(kr, "_query_live_neo4j", fake_live)
    monkeypatch.setattr(kr, "detect_attack_type", lambda _a: "unknown")
    got = kr.retrieve_for_alert(S8_GROUP, allow_live=True)
    assert asked == ["T1098", "T1078.002"]
    assert got.status == "SUCCESS"
    assert "Wazuh" not in got.summary  # the IDs came from the contract, not from the alert's rule.mitre
