"""
AGENT-03 (owner 2026-12-07): "đảm bảo agent được cải thiện đưa ra kiến nghị điều tra sâu, nói chung là các nghiệp vụ phải
chuẩn hoá chấm điểm đạt 9.0 / 10".

Every lab scenario (S1, S2, S4–S8) plus the built-in Wazuh rules seen live (31151 sqlmap, 31151 Hydra, 5710 SSH) goes
through the real pipeline into the hermetic stores, then the L1 triage and the L2 investigation answers are scored with
soar/agents/quality.py. The suite fails below 9.0/10 overall or below 8.0 for any single answer.

Set SOAR_AGENT_QUALITY_REPORT=<path.json> to write the score table (used for the acceptance report).
Hermetic: SOAR_AGENT_LLM_ENABLED=false, ChromaDB monkeypatched, Neo4j never contacted. Addresses are RFC 5737.
"""

from __future__ import annotations

import json
import os
import uuid

import pytest

from soar.agents import AgentRuntime, Identity
from soar.agents.investigation import deep_investigation, investigation_class
from soar.agents.quality import TARGET, score_answer, summarize
from soar.agents.tools import Ports
from soc_dashboard.server import service

SQLMAP = "/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271&Submit=Submit"


def _perms(*roles):
    from soar.iam.permission_catalog import DEFAULT_ROLES_DEFINITIONS
    out = set()
    for r in roles:
        out |= set(DEFAULT_ROLES_DEFINITIONS[r]["permissions"])
    return out


def _web(rule, level, desc, groups, url, status="403", ua="Mozilla/5.0", host="web01", ip="198.51.100.66"):
    return {"rule": {"id": rule, "level": level, "description": desc, "groups": groups},
            "agent": {"id": "001", "name": host},
            "data": {"srcip": ip, "url": url, "id": status, "user_agent": ua}, "decoder": {"name": "web-accesslog"}}


def _win(rule, level, desc, groups, event_id, ev, host="dc01", ip="192.0.2.44"):
    return {"rule": {"id": rule, "level": level, "description": desc, "groups": groups},
            "agent": {"id": "002", "name": host},
            "data": {"srcip": ip, "win": {"system": {"eventID": event_id, "channel": "Security"}, "eventdata": ev}}}


# (case, alert, expected class, key artefacts the answer must name, L1 should escalate)
CASES = [
    ("S1 SQLi 100101", _web("100101", 12, "S1 SQL injection bị WAF chặn", ["soc_lab", "web", "sqlinjection"], SQLMAP),
     "sqli", ["200", "WAF", "information_schema", "sqlmap"], True),
    ("SQLi 31151 sqlmap", _web("31151", 10, "Multiple web server 400 error codes from same source ip.",
                                ["web", "accesslog", "web_scan", "recon"], SQLMAP, ua="sqlmap/1.8.11#stable"),
     "sqli", ["200", "WAF", "information_schema"], True),
    ("S2 XSS 100103", _web("100103", 12, "S2 XSS bị WAF chặn", ["soc_lab", "web", "xss"],
                           "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E"),
     "web_attack", ["200", "WAF", "tiến trình"], True),
    ("S4 web brute force 100120", _web("100120", 10, "S4 brute force đăng nhập web",
                                       ["soc_lab", "web", "brute_force", "authentication_failures"], "/login.php",
                                       ua="Mozilla/5.0 (Hydra)"),
     "web_bruteforce", ["302", "spraying", "đăng nhập"], True),
    ("31151 Hydra login.php", _web("31151", 10, "Multiple web server 400 error codes from same source ip.",
                                    ["web", "accesslog", "web_scan", "recon"], "/login.php", ua="Mozilla/5.0 (Hydra)"),
     "web_bruteforce", ["302", "đăng nhập"], True),
    ("S5 port scan 100201", {"rule": {"id": "100201", "level": 8, "description": "S5 quét cổng từ WAN",
                                      "groups": ["soc_lab", "scan", "recon"]},
                             "agent": {"id": "003", "name": "pfsense"}, "data": {"srcip": "203.0.113.9"}},
     "port_scan", ["accept", "cổng"], False),
    ("S6 zone violation 100202", {"rule": {"id": "100202", "level": 10, "description": "S6 vi phạm phân vùng WAN → Internal",
                                           "groups": ["soc_lab", "policy_violation"]},
                                  "agent": {"id": "003", "name": "pfsense"}, "data": {"srcip": "203.0.113.10"}},
     "zone_violation", ["tường lửa", "tiến trình"], True),
    ("S7 SMB brute force 100301", _win("100301", 10, "S7 SMB brute force vào Active Directory",
                                       ["soc_lab", "windows", "authentication_failures", "brute_force"], "4625",
                                       {"targetUserName": "alice", "logonType": "3"}),
     "ad_bruteforce", ["4625", "4624", "4740", "spraying"], True),
    ("S8 user created 100305", _win("100305", 10, "S8 tạo tài khoản domain mới", ["soc_lab", "windows", "adduser"],
                                    "4720", {"targetUserName": "svc_backup2", "subjectUserName": "it_admin"}),
     "account_created", ["4722", "4728", "4624", "phiếu"], True),
    ("S8 Domain Admins 100304", _win("100304", 12, "S8 thêm thành viên vào nhóm đặc quyền Domain Admins bởi it_admin",
                                     ["soc_lab", "windows", "ad", "privilege_escalation", "group_changed"], "4728",
                                     {"targetUserName": "Domain Admins", "subjectUserName": "it_admin",
                                      "memberName": "CN=svc_backup2,CN=Users,DC=lab,DC=example"}),
     "priv_group_change", ["4728", "4672", "4624", "phiếu", "svc_backup2"], True),
    ("5710 SSH non-existent user", {"rule": {"id": "5710", "level": 5,
                                             "description": "sshd: Attempt to login using a non-existent user",
                                             "groups": ["syslog", "sshd", "authentication_failed", "invalid_login"]},
                                    "agent": {"id": "004", "name": "app02"}, "data": {"srcip": "203.0.113.21",
                                                                                      "srcuser": "oracle"}},
     "host_bruteforce", ["authentication_success", "sudo"], False),
]


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")
    import soar.hybrid_rag as hr
    monkeypatch.setattr(hr, "load_chroma_chunks", lambda *a, **k: [])


def _ingest(alert):
    a = json.loads(json.dumps(alert))
    a["id"] = f"agent03-{uuid.uuid4().hex[:10]}"
    a["timestamp"] = "2026-12-07T09:37:00.000+0000"
    a["source_mode"] = "live"
    service.orchestrator.process_raw_alert(a, source="wazuh", is_mock=False)
    return a


def _ask(role, aid, msg):
    from soc_dashboard.server import console_live_only
    roles = {"l1": "SOC_ANALYST_L1", "l2": "SENIOR_SOC_ANALYST"}[role]
    ident = Identity(user_id=f"u-agent03-{role}", username=f"agent03-{role}", roles=[roles], permissions=_perms(roles))
    ports = Ports(recommendation_store=service.orchestrator.recommendation_store, live_only=console_live_only())
    return AgentRuntime(ports).handle(ident, msg, context={"alert_id": aid})


def _run_all(mp, baseline=False):
    """baseline=True removes the AGENT-03 procedures (empty plan, the old generic "verify on Wazuh" advice) to measure
    the state before this change with the same rubric."""
    if baseline:
        import soar.agents.analytics as an
        empty = lambda alert, depth="l2": {"class": None, "steps": [], "containment": None}  # noqa: E731
        mp.setattr(an, "deep_investigation", empty)
        mp.setattr(an, "plan_recommendations", lambda plan, limit=4: [
            {"action": "Xác minh các giả thuyết bằng truy vấn trên Wazuh trước khi kết luận", "requires_approval": False,
             "executed": False}])
    scores = []
    for case, alert, cls, terms, esc in CASES:
        a = _ingest(alert)
        l1 = _ask("l1", a["id"], "Triage alert này")
        scores.append(score_answer(l1, case=case, role="l1", alert=a, expected_class=cls, key_terms=terms,
                                   expect_escalation=esc))
        l2 = _ask("l2", a["id"], "Điều tra sâu sự cố của alert này")
        scores.append(score_answer(l2, case=case, role="l2", alert=a, expected_class=cls, key_terms=terms))
    return scores


@pytest.fixture(scope="module")
def scored():
    mp = pytest.MonkeyPatch()
    mp.setenv("SOAR_AGENT_LLM_ENABLED", "false")
    import soar.hybrid_rag as hr
    mp.setattr(hr, "load_chroma_chunks", lambda *a, **k: [])
    try:
        base = summarize(_run_all(mp, baseline=True))
    finally:
        mp.undo()
    mp = pytest.MonkeyPatch()
    mp.setenv("SOAR_AGENT_LLM_ENABLED", "false")
    mp.setattr(hr, "load_chroma_chunks", lambda *a, **k: [])
    try:
        scores = _run_all(mp)
    finally:
        mp.undo()
    summary = summarize(scores)
    summary["baseline_before_agent03"] = base
    path = os.getenv("SOAR_AGENT_QUALITY_REPORT")
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"summary": summary, "scores": [s.to_dict() for s in scores]}, fh, ensure_ascii=False, indent=2)
    return scores, summary


def test_overall_business_quality_reaches_target(scored):
    scores, summary = scored
    table = "\n".join(f"{s.case:32s} {s.role} {s.total:5.2f} {'; '.join(s.notes)[:160]}" for s in scores)
    assert summary["overall"] >= TARGET, f"{summary}\n{table}"
    assert all(v >= TARGET for v in summary["by_role"].values()), f"{summary}\n{table}"


def test_procedures_improve_on_the_baseline(scored):
    _, summary = scored
    base = summary["baseline_before_agent03"]
    assert summary["overall"] > base["overall"] and summary["criteria_avg"]["depth"] > base["criteria_avg"]["depth"]


def test_no_single_answer_below_8(scored):
    scores, _ = scored
    low = [(s.case, s.role, s.total, s.notes) for s in scores if s.total < 8.0]
    assert not low, low


@pytest.mark.parametrize("case,alert,cls,terms,esc", CASES, ids=[c[0] for c in CASES])
def test_procedure_class_per_scenario(case, alert, cls, terms, esc):
    det = {"groups": alert["rule"]["groups"], "url": (alert.get("data") or {}).get("url"),
           "user_agent": (alert.get("data") or {}).get("user_agent")}
    a = {"rule_id": alert["rule"]["id"], "rule_description": alert["rule"]["description"], "detection": det}
    if alert["rule"]["id"] in ("100101", "100103", "100120", "100201", "100202", "100301", "100305", "100304"):
        from soar.detection_catalog import match_detection
        d = match_detection(alert)
        det["contract"] = {"attack_type": d.attack_type, "category": d.category} if d else None
    if alert["rule"]["id"] == "31151" and "sqli" in str(det["url"]):
        a["attack_type"] = "sql injection"  # what the classifier stores (SQLI-02)
    assert investigation_class(a) == cls


def test_plan_steps_are_read_only_and_containment_needs_four_eyes():
    alert = {"rule_id": "100304", "src_ip": "192.0.2.44", "host": "dc01", "timestamp": "2026-12-07T09:37:00+00:00",
             "detection": {"groups": ["group_changed"], "actor": "it_admin", "object": "Domain Admins",
                           "member": "svc_backup2"}}
    plan = deep_investigation(alert)
    assert plan["class"] == "priv_group_change" and len(plan["steps"]) >= 4
    assert plan["containment"] == {"action": plan["containment"]["action"], "requires_approval": True, "executed": False}
    assert all(s["query"] and "→" in s["decide"] for s in plan["steps"])
    assert "2026-12-06 09:37 → 2026-12-08 09:37 UTC" in plan["steps"][1]["window"]
    assert any("svc_backup2" in s["query"] for s in plan["steps"])


def test_unknown_entities_are_never_invented():
    plan = deep_investigation({"rule_id": "999", "rule_description": "something odd"})
    assert plan["class"] == "generic" and set(plan["missing_inputs"]) == {"IP nguồn", "host", "thời điểm"}
    assert not any("data.srcip" in s["query"] for s in plan["steps"])


def test_print_sample_answer_for_review(capsys):
    """Readable sample for the owner (pytest -s): the S8 Domain Admins L2 answer and the L1 triage of S7."""
    a = _ingest(CASES[9][1])
    out = _ask("l2", a["id"], "Điều tra sâu sự cố của alert này")
    b = _ingest(CASES[7][1])
    out1 = _ask("l1", b["id"], "Triage alert này")
    path = os.getenv("SOAR_AGENT_SAMPLE_ANSWER")
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(out["answer"] + "\n\n===== L1 S7 =====\n" + out1["answer"])
    assert "Điều tra sâu" in out["answer"] and "Điều tra sâu" in out1["answer"]
