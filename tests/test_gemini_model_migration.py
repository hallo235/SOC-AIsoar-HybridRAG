"""
Gemini model migration (2026-11-26): centralized routing, verified fallback, quota/outage degradation, structured
output repair, provenance of the model actually used, and anti-fabrication fixes. Hermetic: no network, no real DB.
"""
from __future__ import annotations

import json
from typing import List

import pytest

from soar import gemini_models as gm
from soar.llm_providers.base import LLMResponse, ProviderType, TaskType, TokenUsage
from soar.llm_providers.gemini_provider import (
    GeminiProvider,
    MalformedModelOutputError,
    parse_and_validate_json,
)
from soar.model_router import ModelRouter, classify_provider_error

ENV_VARS = ["GEMINI_MODEL", "GEMINI_MODEL_FAST", "GEMINI_MODEL_MEDIUM", "GEMINI_MODEL_HIGH",
            "GEMINI_FALLBACK_ENABLED", "SOAR_GEMINI_ROUTER_RETRIES", "SOAR_GEMINI_RETRY_BASE_SECONDS",
            "SOAR_GEMINI_JSON_REPAIR_ATTEMPTS"] + list(gm.WORKLOAD_ENV.values()) + \
           [f"GEMINI_FALLBACK_MODEL_{w.name}" for w in gm.Workload]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for v in ENV_VARS:
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("SOAR_GEMINI_RETRY_BASE_SECONDS", "0")
    gm._WARNED.clear()


# ---------------------------------------------------------------- central configuration

def test_default_routing_uses_only_stable_gemini_models():
    table = gm.routing_table()
    # every workload defaults to the strongest model verified live with this key (benchmark 2026-11-26)
    for w in ("investigation", "cypher", "classification", "extraction", "summarization"):
        assert table[w]["model"] == "models/gemini-3.5-flash-lite"
        assert table[w]["fallback"] == "models/gemini-3.1-flash-lite"
    from soar.llm_providers.gemini_provider import GEMINI_MODEL_CATALOG
    from soar.llm_providers.base import ModelLifecycleState
    for row in table.values():
        for m in (row["model"], row["fallback"]):
            assert "gemini" in m
            assert GEMINI_MODEL_CATALOG[m].lifecycle_state == ModelLifecycleState.STABLE


def test_env_precedence_workload_over_tier_over_legacy(monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.6-flash")
    assert gm.resolve(gm.Workload.INVESTIGATION) == "models/gemini-3.6-flash"
    assert gm.resolve(gm.Workload.CLASSIFICATION) == "models/gemini-3.5-flash-lite"  # GEMINI_MODEL = analyst only
    monkeypatch.setenv("GEMINI_MODEL_HIGH", "models/gemini-3.5-flash-lite")
    assert gm.resolve(gm.Workload.INVESTIGATION) == "models/gemini-3.5-flash-lite"
    monkeypatch.setenv("GEMINI_MODEL_INVESTIGATION", "gemini-3.8-flash")
    assert gm.resolve(gm.Workload.INVESTIGATION) == "models/gemini-3.8-flash"


@pytest.mark.parametrize("legacy", ["gemini-2.5-flash", "models/gemini-2.5-pro", "gemini-2.5-flash-lite",
                                    "gemini-3.5-flash"])
def test_retired_model_ids_are_ignored_not_used(monkeypatch, legacy):
    monkeypatch.setenv("GEMINI_MODEL", legacy)
    assert gm.resolve(gm.Workload.INVESTIGATION) == gm.DEFAULT_WORKLOAD_MODELS[gm.Workload.INVESTIGATION]
    monkeypatch.setenv("GEMINI_MODEL_HIGH", "gemini-3.6-flash")  # a valid lower-precedence source still wins
    assert gm.resolve(gm.Workload.INVESTIGATION) == "models/gemini-3.6-flash"


@pytest.mark.parametrize("bad", ["gpt-4o", "claude-x", "models/gemini-3.8-flash # comment", "  # default gemini"])
def test_gemini_only_and_malformed_env_values_ignored(monkeypatch, bad):
    monkeypatch.setenv("GEMINI_MODEL_INVESTIGATION", bad)
    assert gm.resolve(gm.Workload.INVESTIGATION) == "models/gemini-3.5-flash-lite"


def test_router_policies_follow_central_config(monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL_INVESTIGATION", "gemini-3.8-flash")
    r = ModelRouter()
    assert r.resolve_model_for_task(TaskType.COMPLEX_INVESTIGATION) == "models/gemini-3.8-flash"
    assert r.resolve_model_for_task(TaskType.ALERT_CLASSIFICATION) == "models/gemini-3.5-flash-lite"
    assert r.resolve_model_for_task(TaskType.JSON_EXTRACTION) == "models/gemini-3.5-flash-lite"
    monkeypatch.setenv("GEMINI_MODEL_CLASSIFICATION", "gemini-3.1-flash-lite")
    assert r.resolve_model_for_task(TaskType.ALERT_CLASSIFICATION) == "models/gemini-3.1-flash-lite"
    with pytest.raises(ValueError):
        r.resolve_model_for_task(TaskType.ALERT_CLASSIFICATION, ProviderType.OPENAI)


def test_no_openai_provider_constructed_by_router():
    r = ModelRouter()
    assert set(r.providers) == {ProviderType.GEMINI, ProviderType.MOCK}
    with pytest.raises(ValueError):
        r.set_primary_provider("openai")


# ---------------------------------------------------------------- router resilience

class ScriptedGemini(GeminiProvider):
    """GeminiProvider whose generate() follows a script of exceptions / outputs per model (no network)."""

    def __init__(self, script):
        super().__init__(api_key="test-key-not-real-0000000000")
        self.script = script
        self.calls: List[str] = []

    def generate(self, prompt, system_instruction=None, model=None, temperature=0.1, max_tokens=None, **kw):
        canon = self._canonical_model(model)
        self.calls.append(canon)
        step = self.script[canon].pop(0)
        if isinstance(step, BaseException):
            raise step
        return LLMResponse(content=step, provider="gemini", model=canon, usage=TokenUsage(10, 5, 15))


def _router_with(provider) -> ModelRouter:
    r = ModelRouter()
    r.providers[ProviderType.GEMINI] = provider
    return r


VALID = json.dumps({"classification": "SUSPICIOUS", "confidence": 0.6})
SCHEMA = {"type": "object", "required": ["classification", "confidence"],
          "properties": {"classification": {"type": "string"}, "confidence": {"type": "number"}}}


def test_transient_503_retries_then_uses_verified_fallback_and_records_model(monkeypatch):
    monkeypatch.setenv("SOAR_GEMINI_ROUTER_RETRIES", "1")
    monkeypatch.setenv("GEMINI_MODEL_INVESTIGATION", "gemini-3.8-flash")
    p = ScriptedGemini({
        "models/gemini-3.8-flash": [RuntimeError("503 UNAVAILABLE high demand"), RuntimeError("503 UNAVAILABLE")],
        "models/gemini-3.5-flash-lite": [VALID],
    })
    r = _router_with(p)
    res = r.execute_task(TaskType.COMPLEX_INVESTIGATION, "alert", schema=SCHEMA)
    assert res.status == "SUCCESS" and res.fallback_used is True
    assert res.model == "models/gemini-3.5-flash-lite"
    assert p.calls == ["models/gemini-3.8-flash", "models/gemini-3.8-flash", "models/gemini-3.5-flash-lite"]
    d = r.routing_history[-1]
    assert d.model == "models/gemini-3.5-flash-lite" and d.fallback_used
    assert [a["model"] for a in d.attempts] == p.calls


def test_quota_429_never_falls_back_and_degrades_explicitly(monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL_INVESTIGATION", "gemini-3.8-flash")
    p = ScriptedGemini({"models/gemini-3.8-flash": [RuntimeError("429 RESOURCE_EXHAUSTED quota exceeded")],
                        "models/gemini-3.5-flash-lite": [VALID]})
    r = _router_with(p)
    res = r.execute_task(TaskType.COMPLEX_INVESTIGATION, "alert", schema=SCHEMA)
    assert res.status == "AI_DEGRADED"
    assert res.provider == "deterministic_offline"  # never presented as a Gemini answer
    assert p.calls == ["models/gemini-3.8-flash"]
    assert r.routing_history[-1].error_kind == "rate_limit"


def test_model_404_falls_back_once():
    p = ScriptedGemini({"models/gemini-3.5-flash-lite": [RuntimeError("404 NOT_FOUND no longer available")],
                        "models/gemini-3.1-flash-lite": [VALID]})
    res = _router_with(p).execute_task(TaskType.ALERT_CLASSIFICATION, "alert", schema=SCHEMA)
    assert res.status == "SUCCESS" and res.model == "models/gemini-3.1-flash-lite"


def test_fallback_can_be_disabled(monkeypatch):
    monkeypatch.setenv("GEMINI_FALLBACK_ENABLED", "false")
    monkeypatch.setenv("SOAR_GEMINI_ROUTER_RETRIES", "0")
    monkeypatch.setenv("GEMINI_MODEL_INVESTIGATION", "gemini-3.8-flash")
    p = ScriptedGemini({"models/gemini-3.8-flash": [RuntimeError("503 UNAVAILABLE")]})
    res = _router_with(p).execute_task(TaskType.COMPLEX_INVESTIGATION, "alert", schema=SCHEMA)
    assert res.status == "AI_DEGRADED" and p.calls == ["models/gemini-3.8-flash"]


def test_invalid_output_after_repair_is_degraded_not_success(monkeypatch):
    monkeypatch.setenv("SOAR_GEMINI_JSON_REPAIR_ATTEMPTS", "1")
    p = ScriptedGemini({"models/gemini-3.5-flash-lite": ["not json", '{"classification": "X"}']})
    res = _router_with(p).execute_task(TaskType.ALERT_CLASSIFICATION, "alert", schema=SCHEMA)
    assert res.status == "AI_DEGRADED"
    assert len(p.calls) == 2  # original + exactly one bounded repair, no fallback for malformed output


def test_concurrency_limit_degrades_instead_of_queueing_forever(monkeypatch):
    monkeypatch.setenv("SOAR_GEMINI_SLOT_WAIT_SECONDS", "0.01")
    p = ScriptedGemini({"models/gemini-3.5-flash-lite": [VALID]})
    r = _router_with(p)
    for _ in range(r.max_concurrency):
        r._slots.acquire()
    res = r.execute_task(TaskType.ALERT_CLASSIFICATION, "alert", schema=SCHEMA)
    assert res.status == "AI_DEGRADED" and r.routing_history[-1].error_kind == "concurrency_limit"
    assert p.calls == []


@pytest.mark.parametrize("msg,kind", [
    ("429 RESOURCE_EXHAUSTED", "rate_limit"), ("404 NOT_FOUND", "model_unavailable"),
    ("503 UNAVAILABLE high demand", "unavailable"), ("Read timed out", "timeout"),
    ("API key not valid", "auth"), ("malformed_output: x", "malformed_output"),
])
def test_error_classification(msg, kind):
    assert classify_provider_error(RuntimeError(msg)) == kind


# ---------------------------------------------------------------- structured output

def test_structured_output_repair_then_success(monkeypatch):
    monkeypatch.setenv("SOAR_GEMINI_JSON_REPAIR_ATTEMPTS", "1")
    p = ScriptedGemini({"models/gemini-3.5-flash-lite": ["```json\n{\"classification\": 1}\n```", VALID]})
    res = p.generate_structured("x", SCHEMA, model="gemini-3.5-flash-lite")
    assert res.structured_data == json.loads(VALID)
    assert res.error_message == "json_repaired_after_1_attempt(s)"


def test_structured_output_rejects_after_budget(monkeypatch):
    monkeypatch.setenv("SOAR_GEMINI_JSON_REPAIR_ATTEMPTS", "0")
    p = ScriptedGemini({"models/gemini-3.5-flash-lite": ["[1,2]"]})
    with pytest.raises(MalformedModelOutputError):
        p.generate_structured("x", SCHEMA, model="gemini-3.5-flash-lite")


def test_schema_validator_enforces_enum_and_types():
    schema = {"type": "object", "required": ["verdict"],
              "properties": {"verdict": {"type": "string", "enum": ["TRUE_POSITIVE", "FALSE_POSITIVE"]}}}
    assert parse_and_validate_json('{"verdict": "TRUE_POSITIVE"}', schema)[0] == {"verdict": "TRUE_POSITIVE"}
    assert parse_and_validate_json('{"verdict": "MAYBE"}', schema)[0] is None
    assert parse_and_validate_json('{"verdict": 3}', schema)[0] is None
    assert parse_and_validate_json('{}', schema)[0] is None


def test_deprecated_model_rejected_by_provider():
    p = GeminiProvider(api_key="test-key-not-real-0000000000")
    with pytest.raises(ValueError):
        p.generate("x", model="models/gemini-2.5-flash")


# ---------------------------------------------------------------- AI Analyst

def _alert():
    from soar.schemas import NormalizedAlert
    return NormalizedAlert(alert_id="a1", event_id="e1", trace_id="t1", correlation_id="t1", timestamp="",
                           source="wazuh", source_type="wazuh", source_alert_id="a1", original_source={},
                           rule_id="100200", rule_level="10", severity="HIGH",
                           description="Windows: Failed logon from 192.168.1.10", agent="002", host="vm4",
                           user="lab", ip="192.168.1.10", process="unknown", status="NORMALIZED", raw_event={})


class _Resp:
    def __init__(self, content):
        self.content = content
        self.usage_metadata = {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}
        self.response_metadata = {}


class _Client:
    def __init__(self, script):
        self.script = list(script)
        self.prompts: List[str] = []

    def invoke(self, prompt):
        self.prompts.append(prompt)
        step = self.script.pop(0)
        if isinstance(step, BaseException):
            raise step
        return _Resp(step)


MODEL_OUT = {"alert_summary": "s", "classification": "SUSPECTED_ATTACK", "confidence": 0.95,
             "observations": [{"statement": "x", "evidence_refs": ["NOT-A-REAL-ID"]}],
             "inferences": [], "recommendations": [], "uncertainties": [], "missing_information": [],
             "limitations": [], "mitre_techniques": [], "reasoning": "r", "requires_human_review": True}


def test_analyst_repairs_malformed_json_once(monkeypatch):
    from soar.ai_analyst import AIAnalyst
    c = _Client(["this is not json", json.dumps({**MODEL_OUT, "observations": []})])
    a = AIAnalyst(client=c, enable_live=True)
    res = a.analyze(_alert())
    assert res.model_metadata["llm_succeeded"] is True
    assert len(c.prompts) == 2 and "not a valid JSON object" in c.prompts[1]


def test_analyst_injected_client_never_switches_model(monkeypatch):
    from soar.ai_analyst import AIAnalyst
    c = _Client([RuntimeError("503 UNAVAILABLE high demand")])
    a = AIAnalyst(client=c, enable_live=True)
    monkeypatch.setattr(a, "_make_client", lambda m: pytest.fail("fallback must not be built for injected clients"))
    res = a.analyze(_alert())
    assert res.status == "AI_DEGRADED" and res.model_metadata["llm_succeeded"] is False


def test_analyst_owned_client_uses_verified_fallback_and_records_it(monkeypatch):
    from soar.ai_analyst import AIAnalyst
    primary = _Client([RuntimeError("503 UNAVAILABLE high demand")])
    fallback = _Client([json.dumps({**MODEL_OUT, "observations": []})])
    monkeypatch.setenv("GEMINI_MODEL_INVESTIGATION", "gemini-3.8-flash")
    a = AIAnalyst(client=primary, enable_live=True)
    a._owns_client = True
    built: List[str] = []
    monkeypatch.setattr(a, "_make_client", lambda m: (built.append(m), fallback)[1])
    res = a.analyze(_alert())
    md = res.model_metadata
    assert built == ["models/gemini-3.5-flash-lite"]
    assert md["llm_succeeded"] is True and md["model_fallback_used"] is True
    assert md["llm_model"] == "models/gemini-3.5-flash-lite" and md["model_configured"] == "models/gemini-3.8-flash"


def test_analyst_quota_429_is_degraded_without_fallback(monkeypatch):
    from soar.ai_analyst import AIAnalyst
    a = AIAnalyst(client=_Client([RuntimeError("429 RESOURCE_EXHAUSTED")]), enable_live=True)
    a._owns_client = True
    monkeypatch.setattr(a, "_make_client", lambda m: pytest.fail("429 must not trigger a model switch"))
    res = a.analyze(_alert())
    assert res.status == "AI_DEGRADED" and res.model_metadata["llm_error_kind"] == "rate_limit"


def test_ungrounded_model_confidence_is_capped():
    from soar.ai_analyst import AIAnalyst, UNGROUNDED_CONFIDENCE_CAP
    a = AIAnalyst(client=_Client([json.dumps(MODEL_OUT)]), enable_live=True)
    res = a.analyze(_alert())
    assert res.confidence <= UNGROUNDED_CONFIDENCE_CAP
    assert res.requires_human_review is True


def test_degraded_router_result_is_never_cached(monkeypatch):
    from soar.ai_analyst import AIAnalyst
    from soar.ai_cache import AICache
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key-not-real-0000000000")
    p = ScriptedGemini({"models/gemini-3.5-flash-lite": [RuntimeError("429 RESOURCE_EXHAUSTED")] * 3,
                        "models/gemini-3.1-flash-lite": [RuntimeError("429 RESOURCE_EXHAUSTED")] * 3})
    cache = AICache()
    a = AIAnalyst(enable_live=True, router=_router_with(p), cache=cache, api_key=None)
    a.client = None
    first = a.analyze(_alert())
    assert first.status == "AI_DEGRADED"
    second = a.analyze(_alert())
    assert second.status == "AI_DEGRADED"
    assert (second.model_metadata or {}).get("analysis_mode") != "cache_hit"


def test_deterministic_recommendation_not_labelled_as_gemini():
    from soar.recommendation_engine import recommendation_engine
    rec = recommendation_engine.generate_recommendation({"alert_id": "x", "description": "test"}, {})
    assert "gemini" not in rec.model_version.lower()
    assert rec.executed is False
