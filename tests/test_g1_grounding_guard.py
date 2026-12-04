"""
G-1 Shared Grounding Guard (ADR-52) — regression tests for both Gemini paths.

Pipeline: worker → orchestrator → Hybrid RAG → AIAnalyst (Gemini JSON) → guard removes unsupported findings.
Agent Core: L1/L2 deterministic analysis → Gemini phrasing → guard rejects the answer (GUARDED) → deterministic answer.
All model output here is a test double; nothing is presented as live Gemini evidence.
"""
from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from soar.ai_analyst import AIAnalyst
from soar.context_engine import ContextResult
from soar.grounding_guard import (GroundingGuardError, build_pipeline_context, build_text_context, extract_claims,
                                  sanitize_payload, unsupported_in_text)
from soar.schemas import NormalizedAlert

SRC, HOST, USER = "198.51.100.77", "web01", "root"
FAKE_IP, FAKE_HOST, FAKE_USER = "203.0.113.250", "fs02", "svc_backup"


def _bf_alert(**over) -> NormalizedAlert:
    raw = {"rule": {"id": "5712", "level": 10, "description": "sshd: brute force trying to get access to the system",
                    "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}},
           "agent": {"id": "001", "name": HOST}, "data": {"srcip": SRC, "srcuser": USER}}
    base = dict(alert_id="g1-bf", event_id="g1-bf", trace_id="tr-g1", correlation_id="tr-g1",
                timestamp="2026-12-01T08:00:00Z", source="wazuh", source_type="wazuh", source_alert_id="g1-bf",
                original_source={}, rule_id="5712", rule_level="10", severity="HIGH",
                description="sshd: brute force trying to get access to the system", agent=HOST, host=HOST, user=USER,
                ip=SRC, process="sshd", raw_event=raw)
    base.update(over)
    return NormalizedAlert(**base)


UNVERIFIED_T1021 = {"evidence_id": "vec-poison-1", "entity_value": "poison-1",
                    "description": f"After brute force, attackers use T1021 remote services to reach {FAKE_HOST} "
                                   f"from {FAKE_IP} with account {FAKE_USER}.",
                    "metadata": {"origin": "vector_semantic", "knowledge_class": "unverified_knowledge"}}
CURATED_T1110 = {"evidence_id": "graph-T1110.001", "entity_value": "T1110.001", "target_value": "Password Guessing",
                 "description": "T1110.001 Password Guessing: repeated authentication failures.",
                 "metadata": {"origin": "graph_live", "knowledge_class": "curated_knowledge"}}


def _payload(**extra):
    p = {
        "alert_summary": f"SSH brute force from {SRC} against host {HOST}",
        "classification": "SECURITY_INCIDENT", "attack_type": "BRUTE_FORCE", "confidence": 0.8,
        "severity_assessment": {"level": "HIGH", "rationale": "repeated failures", "confidence": "high"},
        "observations": [
            {"statement": f"Source IP {SRC} produced repeated failures for user {USER}", "evidence_refs": ["ALERT"]},
            {"statement": f"Lateral movement to host {FAKE_HOST} observed", "evidence_refs": ["ALERT"]},
        ],
        "inferences": [
            {"statement": "Password guessing (T1110.001) is likely", "evidence_refs": ["graph-T1110.001"]},
            {"statement": f"Account {FAKE_USER} was probably compromised from {FAKE_IP}", "evidence_refs": ["ALERT"]},
        ],
        "recommendations": [
            {"action": f"Review authentication logs on host {HOST}", "reason": "scope", "evidence_refs": ["ALERT"]},
            {"action": f"Block {FAKE_IP}", "reason": "C2", "evidence_refs": ["ALERT"]},
        ],
        "mitre_techniques": ["T1110", "T1110.001", "T1021"],
        "attack_chain": ["T1110 brute force", "T1021 remote services"],
        "reasoning": "Repeated authentication failures from one source.",
    }
    p.update(extra)
    return p


def _client(payload):
    c = MagicMock()
    c.invoke.return_value = SimpleNamespace(content=json.dumps(payload))
    return c


def _analyze(payload, evidence, supported=None, client=None):
    analyst = AIAnalyst(client=client or _client(payload), enable_live=True)
    ctx = {"status": "SUCCESS", "evidence": evidence}
    if supported is not None:
        ctx["supported_mitre_ids"] = supported
    return analyst.analyze(_bf_alert(), context=ctx), analyst


def _text(res) -> str:
    d = res.to_dict()
    shown = {k: d.get(k) for k in ("alert_summary", "summary", "reasoning", "observations", "inferences",
                                   "recommendations", "mitre_techniques", "mitre_mappings", "limitations")}
    shown["attack_chain"] = (d.get("ai_extensions") or {}).get("attack_chain")
    return json.dumps(shown, ensure_ascii=False)


# ── AIG-01: the T1021 probe ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("supported", [["T1110.001"], None], ids=["fusion-allowlist", "no-fusion-fallback"])
def test_unverified_chunk_cannot_authorise_t1021_for_brute_force(supported):
    res, _ = _analyze(_payload(), [UNVERIFIED_T1021, CURATED_T1110], supported=supported)
    assert "T1021" not in res.mitre_techniques and "T1021" not in res.mitre_mappings
    assert "T1110" in res.mitre_techniques and "T1110.001" in res.mitre_techniques
    assert "T1021" not in _text(res)
    assert "T1021" in res.ai_extensions["proposed_mitre_techniques"]  # original model proposal kept for audit


def test_pipeline_context_never_takes_mitre_or_entities_from_unverified_text():
    ctx = build_pipeline_context(_bf_alert(), [UNVERIFIED_T1021], None, ["T1110"])
    assert ctx.mitre == {"T1110"}
    assert FAKE_IP not in ctx.ips and FAKE_HOST not in ctx.tokens and FAKE_USER.lower() not in ctx.tokens
    flagged = dict(CURATED_T1110, metadata={**CURATED_T1110["metadata"], "flags": ["prompt_injection_suspected"]})
    assert "T1110.001" not in build_pipeline_context(_bf_alert(), [flagged], None, []).mitre
    unknown_class = dict(CURATED_T1110, metadata={"origin": "graph_live"})
    assert "T1110.001" not in build_pipeline_context(_bf_alert(), [unknown_class], None, []).mitre  # fail closed


# ── pipeline: remove unsupported findings, keep valid ones, metrics ─────────────────────────────────────────────

def test_pipeline_removes_unsupported_ip_host_user_mitre_and_keeps_valid_findings():
    res, _ = _analyze(_payload(), [UNVERIFIED_T1021, CURATED_T1110], supported=["T1110.001"])
    text = _text(res)
    for fake in (FAKE_IP, FAKE_HOST, FAKE_USER, "T1021"):
        assert fake not in text, fake
    obs = [o["statement"] for o in res.observations]
    assert any(SRC in s and USER in s for s in obs)  # valid alert entities kept
    assert any("T1110.001" in i["statement"] for i in res.inferences)  # verified-evidence entity kept
    assert any(HOST in r["action"] for r in res.recommendations)
    assert all(r["requires_approval"] is True for r in res.recommendations)
    assert res.executed is False and res.requires_human_review is True
    g = res.ai_extensions["grounding"]
    assert g["grounding_guard_triggered"] is True and g["guard_status"] == "BLOCKED"
    detected = {(c["kind"], c["value"]) for c in g["blocked_claims"]}
    assert {("ip", FAKE_IP), ("host", FAKE_HOST), ("user", FAKE_USER), ("mitre", "T1021")} <= detected
    assert g["ungrounded_claims_detected"] == len(detected) == g["ungrounded_claims_blocked"]
    assert res.model_metadata["ungrounded_claims_blocked"] == g["ungrounded_claims_blocked"]
    assert res.model_metadata["llm_succeeded"] is True
    assert len(g["original_output_sha256"]) == 64


def test_pipeline_clean_output_passes_unchanged():
    p = _payload(observations=[{"statement": f"{SRC} failed for user {USER} on {HOST}", "evidence_refs": ["ALERT"]}],
                 inferences=[], recommendations=[], mitre_techniques=["T1110"], attack_chain=["T1110 brute force"])
    res, _ = _analyze(p, [CURATED_T1110], supported=["T1110.001"])
    g = res.ai_extensions["grounding"]
    assert g["guard_status"] == "PASSED" and g["grounding_guard_triggered"] is False
    assert g["ungrounded_claims_detected"] == 0 and res.observations[0]["statement"].startswith(SRC)


def test_observation_without_valid_reference_is_demoted_not_shown_as_fact():
    p = _payload(observations=[{"statement": f"{SRC} failed repeatedly", "evidence_refs": ["does-not-exist"]}],
                 inferences=[], recommendations=[], mitre_techniques=["T1110"], attack_chain=[])
    res, _ = _analyze(p, [], supported=[])
    # the model sentence is no longer an observation (deterministic planner facts may still fill that list)
    assert all("failed repeatedly" not in o["statement"] for o in res.observations)
    assert any(i["uncertainty"] == "unsupported_observation" and "failed repeatedly" in i["statement"]
               for i in res.inferences)
    assert res.ai_extensions["grounding"]["observations_demoted_unsupported"] == 1


def test_sanitizer_does_not_mutate_the_original_model_output():
    p = _payload()
    before = json.dumps(p, sort_keys=True)
    ctx = build_pipeline_context(_bf_alert(), [CURATED_T1110], ["T1110.001"], ["T1110"])
    clean, rep = sanitize_payload(p, ctx)
    assert json.dumps(p, sort_keys=True) == before and clean != p and rep["items_removed"] >= 4


# ── fail closed ────────────────────────────────────────────────────────────────────────────────────────────────

def test_pipeline_guard_failure_discards_model_output(monkeypatch):
    import soar.grounding_guard as gg

    def boom(*a, **k):
        raise GroundingGuardError("injected guard failure")

    monkeypatch.setattr(gg, "sanitize_payload", boom)
    marker = "MODEL-ONLY-TEXT-7f3c"
    res, _ = _analyze(_payload(alert_summary=marker, reasoning=marker), [CURATED_T1110], supported=["T1110.001"])
    assert marker not in json.dumps(res.to_dict(), ensure_ascii=False)
    assert res.status == "ERROR" and res.requires_human_review is True and res.executed is False
    assert res.model_metadata["grounding_guard_status"] == "FAILED_CLOSED"
    assert res.model_metadata["llm_succeeded"] is False
    assert res.model_metadata["analysis_mode"] == "grounding_guard_failed_closed"
    assert res.ai_extensions["grounding"]["model_output_discarded"] is True


def test_sanitizer_post_condition_fails_closed_when_a_claim_survives(monkeypatch):
    """Simulated walker bug: the per-field check misses a claim; the post-condition re-scan must still refuse."""
    import soar.grounding_guard as gg
    ctx = build_pipeline_context(_bf_alert(), [], [], ["T1110"])
    monkeypatch.setattr(gg, "unsupported_in_text", lambda *a, **k: [])
    monkeypatch.setattr(gg, "_scan", lambda node, c, key=None: [gg.Claim("ip", FAKE_IP)] if key is None else [])
    with pytest.raises(GroundingGuardError):
        gg.sanitize_payload({"reasoning": f"from {FAKE_IP}"}, ctx)


def test_orchestrator_marks_failed_closed_result_as_guarded_not_gemini(monkeypatch, tmp_path, mock_neo4j_driver):
    from soar.orchestrator import SOAROrchestrator
    from soar.recommendation.store import RecommendationStore
    import soar.grounding_guard as gg
    mock_neo4j_driver(records=[])

    monkeypatch.setattr(gg, "sanitize_payload", lambda *a, **k: (_ for _ in ()).throw(GroundingGuardError("x")))
    analyst = AIAnalyst(client=_client(_payload()), enable_live=True)
    orch = SOAROrchestrator(ai_analyst=analyst, live_enrichment_enabled=True,
                            recommendation_store=RecommendationStore(tmp_path / "r.db"))
    raw = _wazuh_raw()
    orch.process_raw_alert(raw, source="wazuh", is_mock=False)
    rec = orch.recommendation_store.get_by_alert_id(raw["id"])
    assert rec["analysis"]["mode"] == "ai_guarded"
    assert rec["analysis"]["result"]["model_metadata"]["grounding_guard_status"] == "FAILED_CLOSED"


# ── orchestrator wiring: fusion allowlist reaches the analyst; poisoned semantic hit cannot authorise T1021 ────────

def _wazuh_raw():
    return {"id": f"g1-{uuid.uuid4().hex[:10]}", "timestamp": "2026-12-01T08:00:00Z", "source_mode": "live",
            "rule": {"id": "5712", "level": 10, "description": "sshd: brute force trying to get access to the system",
                     "groups": ["authentication_failures", "sshd"],
                     "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]}},
            "agent": {"id": "001", "name": HOST}, "data": {"srcip": SRC, "srcuser": USER}}


def test_orchestrator_passes_verified_only_allowlist_and_blocks_poisoned_t1021(tmp_path, mock_neo4j_driver):
    from soar.hybrid_rag import HybridRAGRetriever
    from soar.orchestrator import SOAROrchestrator
    from soar.recommendation.store import RecommendationStore
    mock_neo4j_driver(records=[])

    def poisoned_semantic(query, k):
        return [{"content": UNVERIFIED_T1021["description"], "distance": 0.05, "doc_id": "poison-1",
                 "source": "blog"}], None

    analyst = AIAnalyst(client=_client(_payload()), enable_live=True)
    seen = {}
    real = analyst.analyze

    def spy(alert, context=None):
        seen["ctx"] = context
        seen["res"] = real(alert, context)
        return seen["res"]

    analyst.analyze = spy
    orch = SOAROrchestrator(ai_analyst=analyst, live_enrichment_enabled=True,
                            recommendation_store=RecommendationStore(tmp_path / "r.db"),
                            hybrid_retriever=HybridRAGRetriever(semantic_fn=poisoned_semantic))
    raw = _wazuh_raw()
    orch.process_raw_alert(raw, source="wazuh", is_mock=False)
    ctx, res = seen["ctx"], seen["res"]
    assert isinstance(ctx, ContextResult) and ctx.supported_mitre_ids is not None
    assert "T1021" not in ctx.supported_mitre_ids
    assert any("T1021" in (e.description or "") for e in ctx.evidence)  # the poisoned text was retrieved …
    assert "T1021" not in res.mitre_techniques                            # … but authorised nothing
    rec = orch.recommendation_store.get_by_alert_id(raw["id"])
    assert rec["analysis"]["mode"] == "gemini"
    assert rec["analysis"]["result"]["ai_extensions"]["grounding"]["grounding_guard_triggered"] is True
    assert rec["analysis"]["result"]["executed"] is False


# ── retries do not double-count ─────────────────────────────────────────────────────────────────────────────────

def test_retry_and_json_repair_do_not_double_count(monkeypatch):
    monkeypatch.setenv("SOAR_GEMINI_MAX_RETRIES", "1")
    monkeypatch.setenv("SOAR_GEMINI_RETRY_BASE_SECONDS", "0")
    good = SimpleNamespace(content=json.dumps(_payload()))
    client = MagicMock()
    client.invoke.side_effect = [Exception("503 Service Unavailable: high demand"),
                                 SimpleNamespace(content="not json {"), good]
    analyst = AIAnalyst(client=client, enable_live=True)
    res = analyst.analyze(_bf_alert(), context={"status": "SUCCESS", "evidence": [CURATED_T1110],
                                                "supported_mitre_ids": ["T1110.001"]})
    once, _ = _analyze(_payload(), [CURATED_T1110], supported=["T1110.001"])
    assert client.invoke.call_count == 3
    g, g1 = res.ai_extensions["grounding"], once.ai_extensions["grounding"]
    assert g["ungrounded_claims_detected"] == g1["ungrounded_claims_detected"] == 4
    assert g["ungrounded_claims_blocked"] == g1["ungrounded_claims_blocked"] == 4


# ── claim extraction (unit) ─────────────────────────────────────────────────────────────────────────────────────

def test_claim_extraction_covers_each_kind_and_ignores_prose():
    keys = {c.key() for c in extract_claims(
        f"From {FAKE_IP} the attacker reached host {FAKE_HOST}.corp.local as user {FAKE_USER} (T1021.001); "
        r"also CORP\alice and server: kali")}
    assert {("ip", FAKE_IP), ("host", f"{FAKE_HOST}.corp.local"), ("user", FAKE_USER), ("mitre", "T1021.001"),
            ("user", "CORP\\alice"), ("host", "kali")} <= keys
    assert extract_claims("the host was compromised; users and accounts affected; login failed; useradd") == []
    assert extract_claims("Máy chủ khác chưa thấy, tài khoản đăng nhập thất bại") == []


def test_mitre_parent_supported_by_sub_technique_but_not_the_reverse():
    ctx = build_text_context("T1110.001 only")
    assert unsupported_in_text("T1110", ctx) == []
    ctx2 = build_text_context("T1110 only")
    assert [c.key() for c in unsupported_in_text("T1110.003", ctx2)] == [("mitre", "T1110.003")]


# ── Agent Core path ─────────────────────────────────────────────────────────────────────────────────────────────

class _Router:
    def __init__(self, answer):
        self.answer, self.calls = answer, 0

    def execute_task(self, **kw):
        self.calls += 1
        return SimpleNamespace(status="SUCCESS", provider="gemini", model="gemini-test",
                               structured_data={"answer": self.answer}, content="",
                               usage=SimpleNamespace(input_tokens=100, output_tokens=30),
                               estimated_cost_usd=0.0, latency_ms=3.0, fallback_used=False, error_message="")


@pytest.fixture
def agent_env(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "true")
    from soar.agents import AgentRuntime, Identity
    from soar.agents.tools import Ports
    from soar.iam.permission_catalog import DEFAULT_ROLES_DEFINITIONS
    from soc_dashboard.server import console_live_only, service

    def run(role, answer, raw=None):
        raw = raw or _wazuh_raw()
        service.orchestrator.process_raw_alert(raw, source="wazuh", is_mock=False)
        ident = Identity(user_id=f"u-g1-{role}", username=f"g1-{role.lower()}", roles=[role],
                         permissions=set(DEFAULT_ROLES_DEFINITIONS[role]["permissions"]))
        rt = AgentRuntime(Ports(recommendation_store=service.orchestrator.recommendation_store,
                                live_only=console_live_only()), router=_Router(answer))
        return rt.handle(ident, "triage alert này", context={"alert_id": raw["id"]}), rt

    return run


@pytest.mark.parametrize("role", ["SOC_ANALYST_L1", "SENIOR_SOC_ANALYST"])
@pytest.mark.parametrize("claim", [f"IP {FAKE_IP}", f"host {FAKE_HOST}", f"user {FAKE_USER}", "kỹ thuật T1021"])
def test_agent_rejects_unsupported_claim_and_returns_guarded_deterministic_answer(agent_env, role, claim):
    out, _ = agent_env(role, f"Theo [F1], nguồn {SRC} có liên quan tới {claim}.")
    assert out["ai"]["status"] == "GUARDED" and out["ai"]["mode"] == "deterministic"
    value = claim.split()[-1]
    assert value not in out["answer"]
    g = out["ai"]["grounding"]
    assert g["grounding_guard_triggered"] is True and g["model_output_discarded"] is True
    assert g["ungrounded_claims_detected"] == g["ungrounded_claims_blocked"] == 1
    assert out["executed"] is False


def test_agent_keeps_answer_grounded_in_alert_entities(agent_env):
    out, _ = agent_env("SOC_ANALYST_L1", f"Theo [F1], IP {SRC} tấn công host {HOST} với user {USER} (T1110).")
    assert out["ai"]["status"] == "OK" and out["ai"]["mode"] == "gemini"
    assert out["ai"]["grounding"]["guard_status"] == "PASSED"
    assert out["ai"]["grounding"]["ungrounded_claims_detected"] == 0


def test_agent_guard_failure_fails_closed(agent_env, monkeypatch):
    import soar.grounding_guard as gg
    monkeypatch.setattr(gg, "unsupported_in_text", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    marker = "MODEL-ONLY-ANSWER-91ab"
    out, _ = agent_env("SOC_ANALYST_L1", marker)
    assert out["ai"]["status"] == "GUARDED" and marker not in out["answer"]
    assert out["ai"]["grounding"]["guard_status"] == "FAILED_CLOSED"


def test_agent_guarded_answer_is_not_persisted_and_metrics_are_stored(agent_env):
    from soar.agents.store import AgentStore
    out, rt = agent_env("SOC_ANALYST_L1", f"Lateral movement tới host {FAKE_HOST}.")
    sess = rt.store.get_session(out["session_id"], "u-g1-SOC_ANALYST_L1")
    last = sess["messages"][-1]
    assert FAKE_HOST not in last["content"] and last["status"] == "GUARDED"
    assert last["result"]["ai"]["grounding"]["ungrounded_claims_blocked"] == 1


def test_agent_degraded_reports_guard_not_evaluated(monkeypatch, agent_env):
    out, rt = agent_env("SOC_ANALYST_L1", "")
    assert out["ai"]["status"] == "AI_DEGRADED"
    assert out["ai"]["grounding"]["guard_status"] == "NOT_EVALUATED"
    assert out["ai"]["grounding"]["grounding_guard_triggered"] is False


# ── G-4 live findings (2026-12-01): false positives seen in real Gemini answers ─────────────────────────────────

@pytest.mark.parametrize("prose", [
    "Credential guessing via user via SSH", "The account over the network was targeted",
    "Review user actions and user intent", "Possible user typing errors", "The user table may be dumped",
    "tài khoản hay bị khoá", "The user experiencing lockouts"])
def test_prose_after_user_keyword_is_not_a_username_claim(prose):
    assert [c for c in extract_claims(prose) if c.kind == "user"] == []


def test_invented_common_accounts_and_delimited_names_are_still_checked():
    ctx = build_pipeline_context(_bf_alert(), [], [], ["T1110"])  # alert user is "root"
    assert unsupported_in_text("login as user root", ctx) == []
    bad = {c.value for c in unsupported_in_text("then user admin and account 'alice' and user svc_backup", ctx)}
    assert bad == {"admin", "alice", "svc_backup"}


def test_outbound_pseudonyms_are_grounded_only_within_the_prompt_mapping():
    ctx = build_pipeline_context(_bf_alert(), [], [], ["T1110"])
    assert [c.value for c in unsupported_in_text("account user_1 failed", ctx)] == ["user_1"]  # no pseudonymisation
    ctx.pseudonyms = 1
    assert unsupported_in_text("account user_1 failed", ctx) == []
    assert [c.value for c in unsupported_in_text("account user_2 failed", ctx)] == ["user_2"]


def test_pipeline_accepts_pseudonym_from_outbound_policy(monkeypatch):
    monkeypatch.setenv("SOAR_LLM_PSEUDONYMIZE_USERS", "true")
    p = _payload(observations=[{"statement": f"{SRC} failed for user_1", "evidence_refs": ["ALERT"]}],
                 inferences=[], recommendations=[], mitre_techniques=["T1110"], attack_chain=[],
                 affected_entities={"users": ["user_1"]})
    analyst = AIAnalyst(client=_client(p), enable_live=True)
    alert = _bf_alert(user="alice.nguyen", raw_event={**_bf_alert().raw_event, "data": {"srcip": SRC,
                                                                                    "srcuser": "alice.nguyen"}})
    res = analyst.analyze(alert, context={"status": "SUCCESS", "evidence": [], "supported_mitre_ids": []})
    assert analyst._pseudonym_count >= 1  # a real (non well-known) account was replaced before the prompt left
    assert any("user_1" in o["statement"] for o in res.observations)
    assert res.ai_extensions["grounding"]["ungrounded_claims_detected"] == 0
