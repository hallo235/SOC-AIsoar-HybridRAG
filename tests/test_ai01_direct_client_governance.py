"""
AI-01: the direct Gemini client path of AIAnalyst (the path production takes when the analyst builds its own client from
the API key) is governed like the routed path: model replies are validated against the investigation contract
(schema-invalid ⇒ JSON-repair, then AI_DEGRADED/ERROR — never a raw dict), token budget checked before the call, usage
(tokens, model, cost estimate) recorded, and successful results cached. Fake clients only — no live Gemini.
"""

from __future__ import annotations

import json

import pytest

from soar.ai_analyst import AIAnalyst, _investigation_schema_problem
from soar.ai_cache import AICache
from soar.analyst_schemas import AnalystResult
from tests.test_gemini_model_migration import MODEL_OUT, _alert, _Client

VALID = {**MODEL_OUT, "observations": []}


class _Budget:
    def __init__(self, allow=True):
        self.allow, self.checks, self.usage = allow, [], []

    def check_request_budget(self, **kw):
        self.checks.append(kw)
        if not self.allow:
            raise RuntimeError("daily token budget exhausted")

    def record_usage(self, **kw):
        self.usage.append(kw)


def _analyst(client, **kw):
    return AIAnalyst(client=client, enable_live=True, **kw)


# ── contract validation ───────────────────────────────────────────────────────
@pytest.mark.parametrize("bad", [
    {"status": "ok", "note": "no analysis at all"},                     # no substantive analysis field
    {**VALID, "mitre_techniques": "T1110"},                              # wrong type
    {**VALID, "reasoning": {"nested": True}},                            # wrong type
    {**VALID, "severity_assessment": "HIGH"},                            # must be an object
])
def test_schema_invalid_reply_is_degraded_never_raw(bad):
    c = _Client([json.dumps(bad), json.dumps(bad)])  # first reply + one repair attempt, both invalid
    res = _analyst(c).analyze(_alert())
    assert isinstance(res, AnalystResult)
    assert res.status in ("AI_DEGRADED", "ERROR")
    assert res.model_metadata["llm_succeeded"] is False
    assert len(c.prompts) == 2 and "previous answer was not a valid JSON object" in c.prompts[1]


def test_schema_invalid_then_repaired_succeeds():
    bad = {"note": "no analysis"}
    c = _Client([json.dumps(bad), json.dumps(VALID)])
    res = _analyst(c).analyze(_alert())
    assert res.model_metadata["llm_succeeded"] is True and len(c.prompts) == 2
    assert "schema-invalid model output" in c.prompts[1]


def test_contract_checks():
    assert _investigation_schema_problem(VALID) == ""
    assert _investigation_schema_problem({"reasoning": "r"}) == ""          # partial answers are allowed (4N.33)
    assert "no analysis fields" in _investigation_schema_problem({"x": 1})
    assert "mitre_techniques" in _investigation_schema_problem({**VALID, "mitre_techniques": "T1110"})
    assert _investigation_schema_problem({**VALID, "severity_assessment": {"level": "HIGH", "rationale": "r",
                                                                          "confidence": "high"}}) == ""


# ── governance (production path: owned client, or explicitly injected cache/budget) ─
def test_budget_checked_and_usage_recorded_with_cost():
    budget = _Budget()
    res = _analyst(_Client([json.dumps(VALID)]), cache=AICache(), budget_manager=budget).analyze(_alert())
    assert res.model_metadata["llm_succeeded"] is True
    assert len(budget.checks) == 1 and budget.checks[0]["estimated_input_tokens"] > 0
    assert len(budget.usage) == 1
    u = budget.usage[0]
    assert u["provider"] == "gemini" and u["input_tokens"] == 10 and u["output_tokens"] == 5
    assert u["status"] == "SUCCESS" and u["estimated_cost_usd"] >= 0.0  # ADR-34: upper case (circuit breaker)


def test_budget_exhausted_degrades_without_calling_the_model():
    c = _Client([json.dumps(VALID)])
    res = _analyst(c, cache=AICache(), budget_manager=_Budget(allow=False)).analyze(_alert())
    assert res.status == "AI_DEGRADED" and res.model_metadata["llm_error_kind"] == "budget_exceeded"
    assert c.prompts == []


def test_identical_investigation_served_from_cache():
    c = _Client([json.dumps(VALID)])
    a = _analyst(c, cache=AICache(), budget_manager=_Budget())
    first = a.analyze(_alert())
    second = a.analyze(_alert())
    assert first.model_metadata["llm_succeeded"] is True
    assert second.model_metadata["analysis_mode"] == "cache_hit" and second.model_metadata["llm_calls"] == 0
    assert len(c.prompts) == 1


def test_degraded_result_is_not_cached():
    c = _Client([RuntimeError("503 UNAVAILABLE"), RuntimeError("503 UNAVAILABLE"), RuntimeError("503 UNAVAILABLE"),
                 json.dumps(VALID)])
    cache = AICache()
    a = _analyst(c, cache=cache, budget_manager=_Budget())
    a.analyze(_alert())
    again = a.analyze(_alert())
    assert again.model_metadata.get("analysis_mode") != "cache_hit"


def test_injected_client_without_governance_never_uses_shared_cache():
    c = _Client([json.dumps(VALID), json.dumps(VALID)])
    a = _analyst(c)
    a.analyze(_alert())
    a.analyze(_alert())
    assert len(c.prompts) == 2
