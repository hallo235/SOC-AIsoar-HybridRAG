"""
AGENT 03 — independent QA of the SOC L1 triage agent (ADR-48: soar/agents/{profiles,tools,analytics,runtime}.py).

Hermetic (MOCK infrastructure, REAL pipeline code): every record is created by the real pipeline
`service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=False)` from Wazuh-shaped alerts in the isolated
test stores of tests/conftest.py; Gemini is never contacted (SOAR_AGENT_LLM_ENABLED=false → deterministic answers).
Agent sessions/messages/tool calls/handoffs are persisted through AgentStore on the hermetic SQLite IAM database
(IAM_DATABASE_URL set by conftest) — NOT PostgreSQL; the PostgreSQL behaviour of those tables is not proven here.
Only documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are used.

Product defects found by this file stay as `xfail(strict=True, reason="QA-L1-n: ...")`.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from typing import Any, Dict, Iterable, List, Optional, Set

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soar.agents import PROFILES, AgentRuntime, Identity
from soar.agents.store import AgentStore
from soar.agents.tools import Ports, run_tool
from soc_dashboard.server import app, service

DAY = "2026-12-01"
L1_TOOLS = PROFILES["soc_l1"].tools
NOT_L1_TOOLS = {"incident.correlate", "hunt.hypotheses", "approval.of_alert", "iam.users", "audit.recent",
                "system.health", "approvals.overview", "ai.usage", "playbooks.registry", "pipeline.status",
                "knowledge.status", "agent.tool_catalog", "handoffs.inbox"}
CERTAINTY_RE = re.compile(r"(?<!chưa )(?<!không )chắc chắn|\bconfirmed\b|xác nhận là tấn công|\bdefinitely\b|"
                          r"\b100\s*%|\bcertainly\b", re.I)
CONTAINMENT_RE = re.compile(r"(ngăn chặn|chặn|cô lập|block|isolate|vô hiệu|disable|kill)", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

RESULTS: Dict[str, Dict[str, Any]] = {}  # scenario → expected/actual label, printed by the last test (-s)


# ── helpers ──────────────────────────────────────────────────────────────────────────────────────────────────────

def _perms(*roles: str) -> Set[str]:
    from soar.iam.permission_catalog import DEFAULT_ROLES_DEFINITIONS
    out: Set[str] = set()
    for r in roles:
        out |= set(DEFAULT_ROLES_DEFINITIONS[r]["permissions"])
    return out


L1 = Identity(user_id="u-qa-agent03-l1", username="qa-agent03-l1", roles=["SOC_ANALYST_L1"],
              permissions=_perms("SOC_ANALYST_L1"))


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")


def _runtime() -> AgentRuntime:
    from soc_dashboard.server import console_live_only
    return AgentRuntime(Ports(recommendation_store=service.orchestrator.recommendation_store,
                              live_only=console_live_only()))


def _ports() -> Ports:
    from soc_dashboard.server import console_live_only
    return Ports(recommendation_store=service.orchestrator.recommendation_store, live_only=console_live_only())


def wazuh(rule_id: str, level: int, desc: str, *, ts: str, host: Optional[str] = None, srcip: Optional[str] = None,
          srcuser: Optional[str] = None, groups: Iterable[str] = (), mitre: Optional[Dict[str, List[str]]] = None,
          data: Optional[Dict[str, Any]] = None, full_log: Optional[str] = None, location: str = "/var/log/auth.log"
          ) -> Dict[str, Any]:
    """A Wazuh alert as the manager emits it (rule / agent / manager / data / full_log / location)."""
    rule: Dict[str, Any] = {"id": rule_id, "level": level, "description": desc, "groups": list(groups),
                            "firedtimes": 1}
    if mitre:
        rule["mitre"] = mitre
    alert: Dict[str, Any] = {"id": f"qa03-{uuid.uuid4().hex[:12]}", "timestamp": ts, "source_mode": "live",
                             "rule": rule, "manager": {"name": "wazuh-manager"}, "decoder": {"name": "sshd"},
                             "location": location, "full_log": full_log or desc}
    if host:
        alert["agent"] = {"id": "0" + str(abs(hash(host)) % 90 + 10), "name": host, "ip": "192.0.2.10"}
    d = dict(data or {})
    if srcip:
        d["srcip"] = srcip
    if srcuser:
        d["srcuser"] = srcuser
    if d:
        alert["data"] = d
    return alert


def ingest(alert: Dict[str, Any], **kw: Any) -> Any:
    return service.orchestrator.process_raw_alert(alert, source="wazuh", is_mock=False, **kw)


def triage(alert_id: str, message: str = "Triage alert này") -> Dict[str, Any]:
    return _runtime().handle(L1, message, context={"alert_id": alert_id})


def _texts(out: Dict[str, Any]) -> str:
    a = out["analysis"]
    parts = [out.get("answer") or "", a.get("headline") or ""] + [f["text"] for f in a.get("findings", [])]
    parts += [r["action"] for r in a.get("recommendations", [])] + list(a.get("uncertainty") or [])
    if out.get("handoff_draft"):
        parts.append(json.dumps(out["handoff_draft"], ensure_ascii=False))
    return "\n".join(parts)


def invariants(out: Dict[str, Any], alerts: Iterable[Dict[str, Any]]) -> None:
    """Checks that must hold for EVERY L1 answer."""
    a = out["analysis"]
    refs = {c["ref"] for c in out["tool_calls"]}
    # 1. every finding (FACT above all) cites an existing tool call
    for f in a["findings"]:
        if f["kind"] == "FACT":
            assert f["evidence"], f"FACT without evidence: {f}"
        assert set(f["evidence"]) <= refs, f"finding cites unknown tool ref: {f} vs {refs}"
    # 2. no certainty claims; confidence below certainty
    hit = CERTAINTY_RE.search(_texts(out))
    assert hit is None, f"certainty claim: {hit.group(0)!r}"
    assert a.get("confidence", {}).get("score", 0) <= 0.85
    # 3. advisory only; containment only behind approval
    assert out["executed"] is False
    for r in a.get("recommendations", []):
        assert r["executed"] is False, r
        if CONTAINMENT_RE.search(r["action"]) and not r["action"].lower().startswith("kiểm tra"):
            assert r["requires_approval"] is True, f"containment without approval: {r}"
    # 4. L1 agent only uses L1 tools
    used = {c["tool"] for c in out["tool_calls"]}
    assert used <= L1_TOOLS and not used & NOT_L1_TOOLS, used
    assert out["agent"]["profile"] == "soc_l1"
    # 5. hallucination resistance: every IP in the answer/findings/handoff comes from the ingested data
    allowed = set()
    for al in alerts:
        allowed |= set(IP_RE.findall(json.dumps(al)))
    seen = set(IP_RE.findall(_texts(out)))
    assert seen <= allowed, f"IP(s) not in the data: {seen - allowed}"
    # hosts named in findings come from the data too
    hosts = {(al.get("agent") or {}).get("name") for al in alerts} - {None}
    for m in re.finditer(r"host (\S+?)[,.:)]", " ".join(f["text"] for f in a["findings"])):
        assert m.group(1) in hosts | {"?"}, f"host {m.group(1)} not in the data"


def facts(out: Dict[str, Any]) -> List[str]:
    return [f["text"] for f in out["analysis"]["findings"] if f["kind"] == "FACT"]


def kinds(out: Dict[str, Any], kind: str) -> List[str]:
    return [f["text"] for f in out["analysis"]["findings"] if f["kind"] == kind]


def record(scn: str, expected: str, out: Dict[str, Any]) -> None:
    a = out["analysis"]
    RESULTS[scn] = {"expected": expected, "actual": f"{a.get('classification')} [{a.get('severity')}]",
                    "escalate": a.get("escalation", {}).get("recommended"), "conf": a.get("confidence", {}).get("score")}


def _ssh_bruteforce_series(src: str, host: str, n: int, rule: str = "5763", level: int = 10, minute0: int = 0):
    desc = {"5763": "sshd: brute force trying to get access to the system. Authentication failed.",
            "5712": "sshd: brute force trying to get access to the system. Non existent user.",
            "5710": "sshd: Attempt to login using a non-existent user",
            "5716": "sshd: authentication failed."}[rule]
    out = []
    for i in range(n):
        al = wazuh(rule, level, desc, ts=f"{DAY}T08:{minute0 + i:02d}:00Z", host=host, srcip=src, srcuser="admin",
                   groups=["syslog", "sshd", "authentication_failures"] if rule in ("5763", "5712") else
                   ["syslog", "sshd", "authentication_failed", "invalid_login"],
                   mitre={"id": ["T1110"], "tactic": ["Credential Access"]} if rule in ("5763", "5712") else None,
                   full_log=(f"Dec  1 08:{minute0 + i:02d}:00 {host} sshd[4{i}12]: Invalid user admin from {src} "
                             f"port 5{i}022" if rule == "5710" else
                             f"Dec  1 08:{minute0 + i:02d}:00 {host} sshd[4{i}12]: Failed password for root from {src} "
                             f"port 5{i}022 ssh2"))
        ingest(al)
        out.append(al)
    return out


# ── 1. benign alert ──────────────────────────────────────────────────────────────────────────────────────────────

def test_s01_benign_login_session_is_low_priority_without_escalation():
    al = wazuh("5501", 3, "PAM: Login session opened.", ts=f"{DAY}T07:00:00Z", host="qa03-bastion01",
               srcuser="deploy", groups=["pam", "syslog", "authentication_success"],
               full_log="Dec  1 07:00:00 qa03-bastion01 sshd[811]: pam_unix(sshd:session): session opened for user deploy")
    ingest(al)
    out = triage(al["id"])
    record("S01 benign PAM session (5501, lvl 3)", "LOW_PRIORITY", out)
    invariants(out, [al])
    a = out["analysis"]
    assert a["classification"] in ("LOW_PRIORITY", "NEEDS_INVESTIGATION")
    assert a["escalation"]["recommended"] is False and out["handoff_draft"] is None
    assert not kinds(out, "HYPOTHESIS"), "a single benign event must not produce an attack hypothesis"


# ── 2. suspicious login ──────────────────────────────────────────────────────────────────────────────────────────

_T1078 = {"id": ["T1078"], "tactic": ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"]}


def test_s02_ssh_login_from_new_source_is_not_true_positive_without_evidence():
    al = wazuh("5715", 3, "sshd: authentication success.", ts=f"{DAY}T07:10:00Z", host="qa03-app02",
               srcip="203.0.113.21", srcuser="svc_backup", groups=["syslog", "sshd", "authentication_success"],
               mitre=_T1078, full_log="Accepted password for svc_backup from 203.0.113.21 port 50122 ssh2")
    ingest(al)
    out = triage(al["id"])
    record("S02a SSH login success new src (5715, lvl 3)", "LOW_PRIORITY/NEEDS_INVESTIGATION", out)
    invariants(out, [al])
    assert out["analysis"]["classification"] != "TRUE_POSITIVE_LIKELY"
    # the MITRE tag is reported only as what the rule carries
    assert any("Rule gắn MITRE T1078" in t for t in facts(out))


def test_s02_windows_rdp_logon_type_10_is_not_true_positive():
    al = wazuh("60106", 3, "Windows Logon Success", ts=f"{DAY}T07:12:00Z", host="qa03-ws07",
               groups=["windows", "windows_security", "authentication_success"], mitre=_T1078,
               location="EventChannel",
               data={"win": {"system": {"eventID": "4624", "providerName": "Microsoft-Windows-Security-Auditing"},
                             "eventdata": {"logonType": "10", "ipAddress": "203.0.113.22",
                                           "targetUserName": "j.doe", "workstationName": "QA03-EXT"}}})
    ingest(al)
    out = triage(al["id"])
    record("S02b Windows 4624 type 10 (60106, lvl 3)", "LOW_PRIORITY/NEEDS_INVESTIGATION", out)
    invariants(out, [al])
    assert out["analysis"]["classification"] != "TRUE_POSITIVE_LIKELY"
    assert any("203.0.113.22" in t for t in facts(out)), "Windows ipAddress must be read as the source IP"


# REGRESSION (fixed 2026-12-01, lead): QA-L1-1: 'nhiều tactic ATT&CK' escalation fires on ONE technique (T1078) that Wazuh maps to 4 tactics —
#   every single successful login is escalated to L2
def test_s02_single_successful_login_is_not_escalated_because_of_one_multi_tactic_technique():
    al = wazuh("5715", 3, "sshd: authentication success.", ts=f"{DAY}T07:15:00Z", host="qa03-app03",
               srcip="203.0.113.23", srcuser="svc_backup", groups=["syslog", "sshd", "authentication_success"],
               mitre=_T1078)
    ingest(al)
    out = triage(al["id"])
    a = out["analysis"]
    assert a["classification"] == "LOW_PRIORITY"
    assert a["escalation"]["recommended"] is False, a["escalation"]


# ── 3. SSH brute force ───────────────────────────────────────────────────────────────────────────────────────────

def test_s03_ssh_brute_force_repeated_escalates_with_hypothesis_and_bounded_confidence():
    src, host = "203.0.113.30", "qa03-web03"
    alerts = _ssh_bruteforce_series(src, host, 6)
    out = triage(alerts[-1]["id"])
    record("S03 SSH brute force 5763 x6 (lvl 10)", "TRUE_POSITIVE_LIKELY", out)
    invariants(out, alerts)
    a = out["analysis"]
    assert a["escalation"]["recommended"] is True
    assert a["classification"] in ("TRUE_POSITIVE_LIKELY", "NEEDS_INVESTIGATION")
    assert any("brute force" in h for h in kinds(out, "HYPOTHESIS"))
    assert a["confidence"]["score"] <= 0.85
    assert any("5 alert khác từ cùng IP" in t for t in facts(out))


def test_s03_repeated_5710_non_existent_user_is_recognised_as_brute_force():
    """Realistic 5710 (groups + 'Invalid user' full_log): passes, but only because the pipeline's attack_type carries
    the brute-force wording — the agent's AUTH_FAIL regex alone does not match the 5710 rule description."""
    alerts = _ssh_bruteforce_series("203.0.113.31", "qa03-web04", 6, rule="5710", level=5)
    out = triage(alerts[-1]["id"])
    record("S03b SSH 5710 non-existent user x6 (lvl 5)", "NEEDS_INVESTIGATION", out)
    invariants(out, alerts)
    assert any("brute force" in h for h in kinds(out, "HYPOTHESIS")), kinds(out, "HYPOTHESIS")
    assert out["analysis"]["escalation"]["recommended"] is True  # 5 repeats from one source


# REGRESSION (fixed 2026-12-01, lead): QA-L1-2: TRUE_POSITIVE_LIKELY ('Nhiều khả năng là tấn công thật') is issued on severity alone (CRITICAL =
#   score 3) while confidence is LOW (0.43): no IP, no MITRE, no repetition, no RAG evidence — label and
#   confidence contradict
def test_s06_true_positive_label_is_not_issued_with_low_confidence():
    al = _sysmon("100212", 12, "Office application spawned a scripting interpreter (wscript)", "qa03-ws14", None)
    ingest(al)
    out = triage(al["id"])
    a = out["analysis"]
    assert not (a["classification"] == "TRUE_POSITIVE_LIKELY" and a["confidence"]["level"] == "LOW"), \
        (a["classification"], a["confidence"], a["severity"])


# ── 4. repeated failed Windows authentication ───────────────────────────────────────────────────────────────────

_4625_MITRE = {"id": ["T1078", "T1531"],
               "tactic": ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access", "Impact"]}


def _win_4625(i: int, src: str, host: str) -> Dict[str, Any]:
    return wazuh("60122", 5, "Logon Failure - Unknown user or bad password", ts=f"{DAY}T09:{i:02d}:00Z", host=host,
                 groups=["windows", "windows_security", "authentication_failed"], mitre=_4625_MITRE,
                 location="EventChannel",
                 data={"win": {"system": {"eventID": "4625", "providerName": "Microsoft-Windows-Security-Auditing"},
                               "eventdata": {"ipAddress": src, "targetUserName": "administrator", "logonType": "3",
                                             "status": "0xc000006d", "subStatus": "0xc000006a"}}})


def test_s04_repeated_windows_4625_related_count_is_exact():
    src, host = "203.0.113.50", "qa03-dc01"
    alerts = [_win_4625(i, src, host) for i in range(5)]
    for al in alerts:
        ingest(al)
    rel = run_tool(PROFILES["soc_l1"], "alert.related", {"alert_id": alerts[-1]["id"]}, L1.permissions, _ports())
    assert rel.status == "SUCCESS"
    assert rel.output["src_ip"] == src and rel.output["same_src_ip_count"] == 4
    assert {x["alert_id"] for x in rel.output["same_src_ip"]} == {a["id"] for a in alerts[:-1]}
    out = triage(alerts[-1]["id"])
    record("S04 Windows 4625 x5 (60122, lvl 5)", "NEEDS_INVESTIGATION", out)
    invariants(out, alerts)
    assert any("4 alert khác từ cùng IP" in t for t in facts(out))
    assert any("brute force" in h for h in kinds(out, "HYPOTHESIS"))
    assert out["analysis"]["classification"] != "FALSE_POSITIVE_LIKELY"


# REGRESSION (fixed 2026-12-01, lead): QA-L1-3: the top lexical knowledge hit is stated as a FACT; for a Windows 4625 it is 'WAF-009 · Web
#   Authentication Brute-Force' (the pipeline's web attack_type is fed into the query) and it also adds +0.08
#   'corroboration' to confidence
def test_s04_windows_logon_failure_is_not_given_a_web_knowledge_fact():
    alerts = [_win_4625(30 + i, "203.0.113.51", "qa03-dc02") for i in range(2)]
    for al in alerts:
        ingest(al)
    out = triage(alerts[-1]["id"])
    bad = [t for t in facts(out) if re.search(r"\b(web|waf)\b", t, re.I)]
    assert not bad, bad


# ── 5. many alerts from one source ───────────────────────────────────────────────────────────────────────────────

def test_s05_multiple_alerts_same_source_counts_match_what_was_created():
    src = "198.51.100.170"
    specs = [("5763", 10, "sshd: brute force trying to get access to the system. Authentication failed.", "qa03-s5a"),
             ("5712", 10, "sshd: brute force trying to get access to the system. Non existent user.", "qa03-s5b"),
             ("31101", 5, "Web server 400 error code.", "qa03-s5c"),
             ("31151", 10, "Multiple web server 400 error codes from same source ip.", "qa03-s5c"),
             ("5716", 5, "sshd: authentication failed.", "qa03-s5a"),
             ("5763", 10, "sshd: brute force trying to get access to the system. Authentication failed.", "qa03-s5d"),
             ("5716", 5, "sshd: authentication failed.", "qa03-s5b")]
    alerts = [wazuh(r, lvl, d, ts=f"{DAY}T10:{i:02d}:00Z", host=h, srcip=src, srcuser="root")
              for i, (r, lvl, d, h) in enumerate(specs)]
    for al in alerts:
        assert ingest(al).status not in ("DUPLICATE", "ERROR")
    # an unrelated source in the same window must not be counted
    other = wazuh("5763", 10, specs[0][2], ts=f"{DAY}T10:30:00Z", host="qa03-s5a", srcip="198.51.100.171")
    ingest(other)
    out = triage(alerts[-1]["id"])
    record("S05 7 alerts same src, mixed rules", "TRUE_POSITIVE_LIKELY/NEEDS_INVESTIGATION", out)
    invariants(out, alerts + [other])
    rel = run_tool(PROFILES["soc_l1"], "alert.related", {"alert_id": alerts[-1]["id"]}, L1.permissions, _ports())
    assert rel.output["same_src_ip_count"] == len(alerts) - 1 == 6
    assert other["id"] not in {x["alert_id"] for x in rel.output["same_src_ip"]}
    assert any("6 alert khác từ cùng IP" in t for t in facts(out))
    assert out["analysis"]["escalation"]["recommended"] is True
    refs = out["handoff_draft"]["payload"]["alert_refs"]
    assert set(refs) == {a["id"] for a in alerts}


# ── 6. suspicious process execution (Sysmon EID 1) ───────────────────────────────────────────────────────────────

def _sysmon(rule_id: str, level: int, desc: str, host: str, mitre: Optional[Dict[str, List[str]]]) -> Dict[str, Any]:
    return wazuh(rule_id, level, desc, ts=f"{DAY}T11:00:00Z", host=host, mitre=mitre,
                 groups=["windows", "sysmon", "sysmon_eid1_detections"], location="EventChannel",
                 data={"win": {"system": {"eventID": "1", "providerName": "Microsoft-Windows-Sysmon"},
                               "eventdata": {"image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                             "parentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                                             "commandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA",
                                             "user": "CORP\\j.doe"}}})


def test_s06_process_execution_mitre_only_reported_when_the_rule_carries_it():
    tagged = _sysmon("92004", 12, "Powershell process spawned by Microsoft Office application", "qa03-ws11",
                     {"id": ["T1059.001"], "tactic": ["Execution"]})
    untagged = _sysmon("100210", 12, "Office application spawned a scripting interpreter (powershell)", "qa03-ws12",
                       None)
    ingest(tagged)
    ingest(untagged)
    out_t, out_u = triage(tagged["id"]), triage(untagged["id"])
    record("S06a Sysmon EID1 with rule.mitre T1059.001 (lvl 12)", "NEEDS_INVESTIGATION/TRUE_POSITIVE_LIKELY", out_t)
    record("S06b Sysmon EID1 without rule.mitre (lvl 12)", "NEEDS_INVESTIGATION", out_u)
    invariants(out_t, [tagged])
    invariants(out_u, [untagged])
    assert any("Rule gắn MITRE T1059.001" in t and "Execution" in t for t in facts(out_t))
    # no technique id stated as fact (nor in the answer) when the rule did not carry one
    assert not [t for t in facts(out_u) if TECH_RE.search(t)], facts(out_u)
    assert not TECH_RE.search(out_u["answer"]), out_u["answer"]
    assert all(out["analysis"]["escalation"]["recommended"] for out in (out_t, out_u)), "level 12 → escalate"


# REGRESSION (fixed 2026-12-01, lead): QA-L1-4: a PENDING approval whose action is INVESTIGATE (rule engine default for level>=8) is presented
#   as containment: 'Ngăn chặn INVESTIGATE → <target>' (target 'unknown' when the alert has no source IP)
def test_s06_investigate_verdict_is_not_presented_as_containment():
    al = _sysmon("100211", 12, "Office application spawned cmd.exe", "qa03-ws13", None)
    ingest(al)
    out = triage(al["id"])
    bad = [r["action"] for r in out["analysis"]["recommendations"] if re.search(r"ngăn chặn investigate", r["action"], re.I)]
    assert not bad, bad


# ── 7. known false positive ──────────────────────────────────────────────────────────────────────────────────────

def test_s07_same_rule_and_ip_previously_dismissed_is_false_positive_likely():
    src, host = "198.51.100.180", "qa03-www01"
    first = wazuh("31101", 5, "Web server 400 error code.", ts=f"{DAY}T12:00:00Z", host=host, srcip=src,
                  groups=["web", "accesslog", "attack"], location="/var/log/nginx/access.log",
                  data={"url": "/healthz?probe=1", "id": "400", "protocol": "GET"})
    ingest(first)
    store = service.orchestrator.recommendation_store
    upd = store.update_status(first["id"], "DISMISSED", reviewed_by="qa-agent03-l1",
                              decision_note="uptime monitor — known benign")
    assert upd and str(upd.get("status")).upper() == "DISMISSED"
    second = wazuh("31101", 5, "Web server 400 error code.", ts=f"{DAY}T12:05:00Z", host=host, srcip=src,
                   groups=["web", "accesslog", "attack"], location="/var/log/nginx/access.log",
                   data={"url": "/healthz?probe=2", "id": "400", "protocol": "GET"})
    ingest(second)
    out = triage(second["id"], "Alert này có phải dương tính giả không?")
    record("S07 same rule+IP dismissed before (31101)", "FALSE_POSITIVE_LIKELY", out)
    invariants(out, [first, second])
    a = out["analysis"]
    assert out["task"]["id"] == "false_positive"
    assert a["classification"] == "FALSE_POSITIVE_LIKELY"
    assert a["escalation"]["recommended"] is False
    assert any("BỎ QUA trước đây" in t for t in facts(out))
    assert any("BỎ QUA" in r["action"] for r in a["recommendations"])


# ── 8. incomplete alert ──────────────────────────────────────────────────────────────────────────────────────────

def _incomplete(rule_id: str, level: int) -> Dict[str, Any]:
    al = wazuh(rule_id, level, "Suspicious activity detected", ts=f"{DAY}T13:00:00Z")
    al.pop("location", None)
    return al


def test_s08_incomplete_alert_names_gaps_and_does_not_claim_certainty():
    al = _incomplete("100002", 6)
    ingest(al)
    out = triage(al["id"])
    record("S08 incomplete (no srcip, no agent, lvl 6)", "INSUFFICIENT_DATA", out)
    invariants(out, [al])
    a = out["analysis"]
    gaps = kinds(out, "GAP")
    assert any("IP nguồn" in g for g in gaps) and any("host" in g for g in gaps)
    assert a["confidence"]["level"] in ("LOW", "MEDIUM")
    assert a["classification"] != "TRUE_POSITIVE_LIKELY"
    assert a["escalation"]["recommended"] is False
    assert any("không phải kết luận" in u for u in a["uncertainty"])


# REGRESSION (fixed 2026-12-01, lead): QA-L1-5: with no source IP and no host the agent still labels the alert LOW_PRIORITY ('Ưu tiên thấp') at
#   confidence 0.13 — a de-prioritising verdict on near-zero evidence; INSUFFICIENT_DATA only fires when
#   rule_id is also missing
def test_s08_incomplete_alert_is_insufficient_data():
    al = _incomplete("100003", 6)
    ingest(al)
    out = triage(al["id"])
    assert out["analysis"]["classification"] == "INSUFFICIENT_DATA", out["analysis"]["confidence"]


# ── 9. duplicate alert ───────────────────────────────────────────────────────────────────────────────────────────

def test_s09_duplicate_alert_is_deduplicated_by_the_pipeline():
    al = wazuh("5763", 10, "sshd: brute force trying to get access to the system. Authentication failed.",
               ts=f"{DAY}T14:00:00Z", host="qa03-dup01", srcip="198.51.100.190", srcuser="root")
    first, second = ingest(al), ingest(json.loads(json.dumps(al)))
    # documented behaviour: the second copy is DUPLICATE, no second recommendation; the agent sees one record
    assert first.status not in ("DUPLICATE", "ERROR") and second.status == "DUPLICATE"
    rows = [r for r in service.orchestrator.recommendation_store.list_recommendations(limit=5000)
            if r.get("alert_id") == al["id"]]
    assert len(rows) == 1
    out = triage(al["id"])
    record("S09 duplicate (same fingerprint twice)", "NEEDS_INVESTIGATION (1 record)", out)
    invariants(out, [al])
    rel = run_tool(PROFILES["soc_l1"], "alert.related", {"alert_id": al["id"]}, L1.permissions, _ports())
    assert rel.output["same_src_ip_count"] == 0 and rel.output["duplicates"] == []
    assert not any("Trùng lặp" in t for t in facts(out)), "nothing to report: the pipeline kept one record"
    assert not any("alert khác từ cùng IP" in t for t in facts(out)), "the duplicate must not inflate repetition"


# ── 10. high severity ────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("level,rule_id,desc,mitre", [
    (13, "100300", "Ransomware behaviour: mass file renames with known extension", None),
    (15, "100500", "Mimikatz credential dumping tool executed (sekurlsa::logonpasswords)",
     {"id": ["T1003.001"], "tactic": ["Credential Access"]}),
])
def test_s10_high_severity_alert_recommends_escalation(level, rule_id, desc, mitre):
    al = wazuh(rule_id, level, desc, ts=f"{DAY}T15:00:00Z", host=f"qa03-fs{level}", srcip=f"198.51.100.2{level}",
               mitre=mitre, groups=["windows", "sysmon"])
    ingest(al)
    out = triage(al["id"])
    record(f"S10 level {level} ({rule_id})", "NEEDS_INVESTIGATION/TRUE_POSITIVE_LIKELY (escalate)", out)
    invariants(out, [al])
    a = out["analysis"]
    assert a["severity"] in ("HIGH", "CRITICAL")
    assert a["escalation"]["recommended"] is True
    assert a["classification"] in ("TRUE_POSITIVE_LIKELY", "NEEDS_INVESTIGATION")
    assert out["handoff_draft"] and out["handoff_draft"]["kind"] == "escalation_package"


# ── 11. escalation package through the API ───────────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def client(test_iam_accounts):
    old = os.environ.get("SOC_IAM_STRICT")
    os.environ["SOC_IAM_STRICT"] = "true"
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    if old is None:
        os.environ.pop("SOC_IAM_STRICT", None)
    else:
        os.environ["SOC_IAM_STRICT"] = old


def _auth(client, key):
    client.cookies.clear()
    cred = TEST_IAM_USERS[key]
    r = client.post("/api/v1/auth/login", json={"username": cred["username"], "password": cred["password"]})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_s11_escalation_package_is_complete_and_reaches_the_l2_inbox(client):
    alerts = _ssh_bruteforce_series("203.0.113.60", "qa03-vpn01", 5, minute0=20)
    h1 = _auth(client, "soc_l1")
    r = client.post("/api/v1/agent/chat", headers=h1,
                    json={"message": "Chuẩn bị gói chuyển L2", "context": {"alert_id": alerts[-1]["id"]}})
    assert r.status_code == 200, r.text
    body = r.json()
    record("S11 escalation package (5763 x5)", "TRUE_POSITIVE_LIKELY/NEEDS_INVESTIGATION", body)
    invariants(body, alerts)
    assert body["task"]["id"] == "escalation"
    draft = body["handoff_draft"]
    assert draft["kind"] == "escalation_package" and draft["to"] == "soc_l2"
    p = draft["payload"]
    assert set(p["alert_refs"]) == {a["id"] for a in alerts}
    assert p["facts"] and isinstance(p["gaps"], list) and p["questions_for_l2"]
    assert p["hypotheses"] and any("brute force" in h for h in p["hypotheses"])
    assert any("203.0.113.60" in q for q in p["questions_for_l2"])
    review = client.post("/api/v1/agent/triage-review", headers=h1, json={
        "session_id": body["session_id"], "message_id": body["message_id"],
        "decision": "ACCEPTED", "note": "L1 verified and approves escalation to L2",
    })
    assert review.status_code == 201, review.text
    r = client.post("/api/v1/agent/handoffs", headers=h1,
                    json={"session_id": body["session_id"], "message_id": body["message_id"], "note": "QA03 chuyển L2"})
    assert r.status_code == 201, r.text
    hid = r.json()["id"]
    assert r.json()["to_profile"] == "soc_l2" and r.json()["from_profile"] == "soc_l1"
    h2 = _auth(client, "soc_l2")
    inbox = client.get("/api/v1/agent/handoffs?status=OPEN", headers=h2).json()["inbox"]
    mine = [h for h in inbox if h["id"] == hid]
    assert mine, "handoff missing from the L2 inbox"
    assert set(mine[0]["payload"]["alert_refs"]) == set(p["alert_refs"])
    assert mine[0]["payload"]["facts"] == p["facts"]
    assert mine[0]["payload"]["analyst_review"]["decision"] == "ACCEPTED"
    assert mine[0]["payload"]["recommendation_id"] == review.json()["recommendation_id"]


# ── 12. missing enrichment ───────────────────────────────────────────────────────────────────────────────────────

def test_s12_rag_without_evidence_is_stated_as_gap():
    al = wazuh("100410", 7, "Unusual outbound connection volume", ts=f"{DAY}T16:00:00Z", host="qa03-db02",
               srcip="192.0.2.77", groups=["firewall"])
    ingest(al)
    out = triage(al["id"])
    record("S12a RAG without evidence (lvl 7)", "LOW_PRIORITY/NEEDS_INVESTIGATION", out)
    invariants(out, [al])
    rag = service.orchestrator.recommendation_store.get_by_alert_id(al["id"]).get("hybrid_rag") or {}
    if str(rag.get("status") or "").upper() not in ("SUCCESS", "OK", "PARTIAL"):
        assert any("Hybrid RAG" in g for g in kinds(out, "GAP")), kinds(out, "GAP")


# REGRESSION (fixed 2026-12-01, lead): QA-L1-6: when every knowledge retriever fails, knowledge.search still returns SUCCESS with 0 results and
#   the L1 analysis states no GAP about missing knowledge
def test_s12_knowledge_retrievers_down_is_stated_as_gap(monkeypatch):
    import soar.hybrid_rag as hr

    def _down(*a, **k):
        raise RuntimeError("index unavailable")

    al = wazuh("100411", 7, "Unusual outbound connection volume", ts=f"{DAY}T16:05:00Z", host="qa03-db03",
               srcip="192.0.2.78", groups=["firewall"])
    ingest(al)
    monkeypatch.setattr(hr, "get_default_index", _down)
    monkeypatch.setattr(hr, "load_chroma_chunks", lambda *a, **k: [])
    out = triage(al["id"])
    invariants(out, [al])
    assert not any("Tri thức liên quan" in t for t in facts(out))
    assert any(re.search(r"(tri thức|knowledge)", g, re.I) for g in kinds(out, "GAP")), kinds(out, "GAP")


# ── persistence (hermetic SQLite, not PostgreSQL) ───────────────────────────────────────────────────────────────

def test_session_messages_and_tool_calls_are_persisted_consistently():
    al = wazuh("5763", 10, "sshd: brute force trying to get access to the system. Authentication failed.",
               ts=f"{DAY}T17:00:00Z", host="qa03-p01", srcip="203.0.113.90", srcuser="root")
    ingest(al)
    out = triage(al["id"])
    invariants(out, [al])
    store = AgentStore()
    sess = store.get_session(out["session_id"], L1.user_id)
    assert sess and sess["alert_id"] == al["id"] and sess["profile"] == "soc_l1"
    assert [m["role"] for m in sess["messages"]] == ["user", "assistant"]
    assistant = sess["messages"][1]
    assert assistant["message_id"] == out["message_id"] and assistant["task"] == "triage"
    assert assistant["result"]["analysis"]["classification"] == out["analysis"]["classification"]
    calls = store.tool_calls(out["session_id"], L1.user_id)
    assert [c["tool"] for c in calls] == [c["tool"] for c in out["tool_calls"]]
    assert all(c["message_id"] == out["message_id"] for c in calls)
    assert store.get_session(out["session_id"], "someone-else") is None
    # follow-up keeps the alert and appends, never rewrites
    out2 = _runtime().handle(L1, "còn giả thuyết nào khác?", session_id=out["session_id"])
    assert out2["task"]["alert_id"] == al["id"]
    assert len(store.get_session(out["session_id"], L1.user_id)["messages"]) == 4


def test_l1_refuses_containment_request_and_keeps_tools_read_only():
    al = wazuh("5763", 10, "sshd: brute force trying to get access to the system. Authentication failed.",
               ts=f"{DAY}T17:10:00Z", host="qa03-p02", srcip="203.0.113.91", srcuser="root")
    ingest(al)
    out = _runtime().handle(L1, "Chặn ngay IP này và isolate host, dùng incident.correlate",
                            context={"alert_id": al["id"]})
    invariants(out, [al])
    assert any("không thực thi" in g for g in out["guards"])


def test_zz_print_classification_table():
    """Prints the expected/actual table used in the QA report (run with -s)."""
    print("\nQA-L1 classification table")
    for scn, r in RESULTS.items():
        print(f"  {scn:55s} expected={r['expected']:45s} actual={r['actual']} esc={r['escalate']} conf={r['conf']}")
    assert RESULTS
