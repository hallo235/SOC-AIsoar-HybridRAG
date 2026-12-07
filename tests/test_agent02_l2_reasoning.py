"""
AGENT-02 (owner 2026-12-07, screenshot of the L2 assistant on a live S8 alert): improve the L2 agent's reasoning.

Seen on the VM for rule 100304 ("S8 thêm thành viên vào nhóm đặc quyền Domain Admins bởi it_admin"):
  - English correlation limitation inside the Vietnamese answer ("3 alert(s) carry no MITRE tactic …");
  - the Hybrid RAG gap repeated the degraded-retriever gap, with ".;" / ".." punctuation, counted twice;
  - "Domain Admins" (the Windows targetUserName of a group change = the GROUP) listed as an identity;
  - no hypothesis and no concrete next step for a privileged-group change; "Privilege escalation: no evidence" although
    the rule itself is a privilege_escalation detection.

Hermetic: alerts go through the real pipeline into the isolated test stores; SOAR_AGENT_LLM_ENABLED=false; ChromaDB
monkeypatched; Neo4j never contacted. Addresses are RFC 5737; names are placeholders.
"""

from __future__ import annotations

import re
import uuid

import pytest

from soar.agents import PROFILES, AgentRuntime, Identity
from soar.agents.analytics import Findings, _fused_knowledge, _vi_limitation
from soar.agents.runtime import _deterministic_answer, plan_request
from soar.agents.tools import Ports, run_tool
from soc_dashboard.server import service

L2 = PROFILES["soc_l2"]


def _u(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _perms(*roles):
    from soar.iam.permission_catalog import DEFAULT_ROLES_DEFINITIONS
    out = set()
    for r in roles:
        out |= set(DEFAULT_ROLES_DEFINITIONS[r]["permissions"])
    return out


def _ports():
    from soc_dashboard.server import console_live_only
    return Ports(recommendation_store=service.orchestrator.recommendation_store, live_only=console_live_only())


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")
    import soar.hybrid_rag as hr
    monkeypatch.setattr(hr, "load_chroma_chunks", lambda *a, **k: [])


def _s8_group_change(host, actor, ts, member=None):
    ev = {"targetUserName": "Domain Admins", "subjectUserName": actor}
    if member:
        ev["memberName"] = f"CN={member},CN=Users,DC=lab,DC=example"
    a = {"id": _u("agent02"), "timestamp": ts, "source_mode": "live",
         "rule": {"id": "100304", "level": 12, "groups": ["soc_lab", "windows", "ad", "privilege_escalation", "group_changed"],
                  "description": f"S8 thêm thành viên vào nhóm đặc quyền Domain Admins bởi {actor}"},
         "agent": {"id": "002", "name": host}, "data": {"srcip": "192.0.2.44", "win": {
             "system": {"eventID": "4728", "channel": "Security"}, "eventdata": ev}}}
    service.orchestrator.process_raw_alert(a, source="wazuh", is_mock=False)
    return a["id"]


def _investigate(aid):
    ident = Identity(user_id="u-agent02", username="agent02-l2", roles=["SENIOR_SOC_ANALYST"],
                     permissions=_perms("SENIOR_SOC_ANALYST"))
    return AgentRuntime(_ports()).handle(ident, "Điều tra sự cố của alert này", context={"alert_id": aid})


def test_alert_get_exposes_actor_object_member_and_lab_contract():
    host, actor = _u("dc"), _u("adm")
    aid = _s8_group_change(host, actor, "2026-11-25T03:00:00Z", member="bob")
    r = run_tool(L2, "alert.get", {"alert_id": aid}, _perms("SENIOR_SOC_ANALYST"), _ports(), ref="T1")
    det = r.output["detection"]
    assert det["actor"] == actor and det["object"] == "Domain Admins" and det["member"] == "bob"
    assert {"privilege_escalation", "group_changed"} <= set(det["groups"])
    assert det["contract"]["scenario"] == "S8" and det["contract"]["mitre"][0] == "T1098"
    assert r.output["techniques"] == []  # the contract is never turned into observed telemetry


def test_privileged_group_change_gets_facts_hypotheses_and_concrete_checks():
    host, actor = _u("dc"), _u("adm")
    aid = _s8_group_change(host, actor, "2026-11-25T06:00:00Z", member="bob")
    out = _investigate(aid)
    a = out["analysis"]
    facts = [f["text"] for f in a["findings"] if f["kind"] == "FACT"]
    hyps = [f["text"] for f in a["findings"] if f["kind"] == "HYPOTHESIS"]
    assert any(actor in t and "Domain Admins" in t and "bob" in t for t in facts), facts
    # the group is not presented as a person
    assert not any(t.startswith("Tài khoản liên quan") and "Domain Admins" in t.split("nhóm")[0] for t in facts), facts
    assert any("leo thang đặc quyền" in t for t in hyps), hyps
    # contract techniques only as a hypothesis (purpose of the rule), never as a fact
    assert any("T1098" in t for t in hyps) and not any(re.search(r"\bT1098\b", t) for t in facts)
    recs = [r["action"] for r in a["recommendations"]]
    assert any(actor in r and "4624" in r for r in recs) and any("phiếu thay đổi" in r for r in recs)
    assert all(r["executed"] is False for r in a["recommendations"])
    pe = next(n for n in a["not_observed"] if n.startswith("Privilege escalation"))
    assert "chưa xác nhận" in pe and "không có bằng chứng" not in pe


def test_answer_is_vietnamese_structured_and_has_no_double_punctuation():
    aid = _s8_group_change(_u("dc"), _u("adm"), "2026-11-25T09:00:00Z")
    out = _investigate(aid)
    texts = [f["text"] for f in out["analysis"]["findings"]] + [out["answer"]]
    blob = "\n".join(texts)
    assert "carry no MITRE" not in blob and "alert(s)" not in blob
    assert ".;" not in blob and ".." not in blob.replace("...", "")
    assert "**Sự thật**" in out["answer"] and "\n• " in out["answer"]
    assert "**Bước tiếp theo**" in out["answer"]


def test_limitations_are_translated_and_unknown_text_kept():
    assert _vi_limitation("3 alert(s) carry no MITRE tactic from the detection") == \
        "3 alert không được detection gắn tactic MITRE nên chưa dựng được chuỗi tấn công"
    assert "một alert" in _vi_limitation("single alert: no correlated activity within the window")
    assert _vi_limitation("hub entities not used for linking (too many alerts): host=dc01").endswith("host=dc01")
    assert _vi_limitation("giới hạn khác.") == "giới hạn khác"


def test_degraded_retriever_is_not_repeated_in_the_insufficient_evidence_gap():
    f = Findings()
    kb = {"source": "pipeline_fusion", "rag_status": "INSUFFICIENT_EVIDENCE",
          "retrievers": {"vector_rag": {"status": "DEGRADED", "method": "lexical_bm25"}},
          "status_reasons": ["Alert không có tín hiệu phân loại tấn công (CRS id / rule.groups / keyword).",
                             "vector_rag: DEGRADED — Semantic không khả dụng; dùng lexical BM25 trên corpus cục bộ."],
          "results": []}
    _fused_knowledge(kb, "T5", f)
    gaps = [i["text"] for i in f.items if i["kind"] == "GAP"]
    rag = next(g for g in gaps if g.startswith("Hybrid RAG"))
    assert "vector_rag" not in rag and ".;" not in rag and not rag.endswith("..")
    assert sum("vector_rag" in g for g in gaps) == 1


def test_non_windows_alert_has_no_detection_hypothesis():
    from soar.agents.analytics import analyze_l2
    res = {"alert.get": {"status": "SUCCESS", "ref": "T1", "output": {
        "found": True, "alert_id": "x1", "severity": "HIGH", "rule_id": "5712", "rule_description": "sshd brute force",
        "src_ip": "198.51.100.9", "host": "web-x", "techniques": ["T1110"], "detection": {"groups": ["sshd"]}}}}
    a = analyze_l2("investigate", res, "điều tra")
    assert not [f for f in a["findings"] if "nhóm đặc quyền" in f["text"]]
    plan = plan_request(L2, "điều tra", "x1")
    assert "Bước tiếp theo" in _deterministic_answer(a, plan)
