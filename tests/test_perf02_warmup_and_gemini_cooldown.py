"""
PERF-02 (2026-12-07): measured on the VM during the live S7/S8 run.

* WARM-01 — the first alert after a worker restart spent 10.8 s in INGESTION and 8.2 s in GRAPH_ENRICHMENT (BM25 index
  build, module imports, Neo4j driver), the next alerts < 4 s. The worker now pays these costs once before the first
  claim; a failing warm-up step never stops the worker.
* GEM-CD-01 — Google answered 503 to 4 of 5 calls; every alert called the failing primary again before its fallback.
  A model that answered 503/timeout is skipped for SOAR_GEMINI_UNAVAILABLE_COOLDOWN_SECONDS (default 30).
Hermetic: no network, no real DB.
"""
from __future__ import annotations

import json
from typing import List

import pytest

from soar.llm_providers.base import LLMResponse, ProviderType, TaskType, TokenUsage
from soar.llm_providers.gemini_provider import GeminiProvider
from soar.model_router import ModelRouter
from soar.orchestrator import SOAROrchestrator
from soar.worker import SoarEventWorker

PRIMARY, FALLBACK = "models/gemini-3.5-flash-lite", "models/gemini-3.1-flash-lite"
VALID = json.dumps({"classification": "SUSPICIOUS", "confidence": 0.6})
SCHEMA = {"type": "object", "required": ["classification", "confidence"],
          "properties": {"classification": {"type": "string"}, "confidence": {"type": "number"}}}


class ScriptedGemini(GeminiProvider):
    def __init__(self, script):
        super().__init__(api_key="test-key-not-real-0000000000")
        self.script, self.calls = script, []  # type: ignore[assignment]

    def generate(self, prompt, system_instruction=None, model=None, temperature=0.1, max_tokens=None, **kw):
        canon = self._canonical_model(model)
        self.calls.append(canon)
        step = self.script[canon].pop(0)
        if isinstance(step, BaseException):
            raise step
        return LLMResponse(content=step, provider="gemini", model=canon, usage=TokenUsage(10, 5, 15))


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for v in ("GEMINI_MODEL", "GEMINI_MODEL_INVESTIGATION", "GEMINI_FALLBACK_ENABLED", "GEMINI_MODEL_HIGH"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("SOAR_GEMINI_ROUTER_RETRIES", "0")
    monkeypatch.setenv("SOAR_GEMINI_RETRY_BASE_SECONDS", "0")
    monkeypatch.setenv("SOAR_GEMINI_UNAVAILABLE_COOLDOWN_SECONDS", "30")


def _router(provider) -> ModelRouter:
    r = ModelRouter()
    r.providers[ProviderType.GEMINI] = provider
    return r


def _run(r):
    return r.execute_task(TaskType.COMPLEX_INVESTIGATION, "alert", schema=SCHEMA)


def test_failed_primary_is_skipped_for_the_next_alert_during_cooldown():
    # the 18:33 pair: alert 1 = primary 503 -> fallback 503; alert 2 = primary 503 -> fallback 200
    p = ScriptedGemini({PRIMARY: [RuntimeError("503 UNAVAILABLE"), RuntimeError("503 UNAVAILABLE")],
                        FALLBACK: [RuntimeError("503 UNAVAILABLE"), VALID]})
    r = _router(p)
    assert _run(r).status == "AI_DEGRADED"
    assert p.calls == [PRIMARY, FALLBACK]
    # both models are cooling down -> the next alert degrades at once, without any call
    res = _run(r)
    assert res.status == "AI_DEGRADED" and p.calls == [PRIMARY, FALLBACK]
    assert all(a.get("skipped") == "cooldown" for a in r.routing_history[-1].attempts)


def test_fallback_is_used_directly_while_only_the_primary_cools_down():
    p = ScriptedGemini({PRIMARY: [RuntimeError("503 UNAVAILABLE high demand")], FALLBACK: [VALID, VALID]})
    r = _router(p)
    assert _run(r).model == FALLBACK
    res = _run(r)
    assert res.status == "SUCCESS" and res.model == FALLBACK and res.fallback_used
    assert p.calls == [PRIMARY, FALLBACK, FALLBACK]  # the primary was not called a second time


def test_cooldown_expires_and_success_clears_it(monkeypatch):
    p = ScriptedGemini({PRIMARY: [RuntimeError("503 UNAVAILABLE"), VALID], FALLBACK: [VALID]})
    r = _router(p)
    _run(r)
    assert r.cooling_down(PRIMARY)
    monkeypatch.setattr(r, "_cooldown_until", {PRIMARY: 0.0})  # expired
    res = _run(r)
    assert res.model == PRIMARY and not r.cooling_down(PRIMARY)


def test_quota_429_does_not_start_a_cooldown_and_zero_disables_it(monkeypatch):
    p = ScriptedGemini({PRIMARY: [RuntimeError("429 RESOURCE_EXHAUSTED quota")], FALLBACK: []})
    r = _router(p)
    _run(r)
    assert not r.cooling_down(PRIMARY)
    monkeypatch.setenv("SOAR_GEMINI_UNAVAILABLE_COOLDOWN_SECONDS", "0")
    p2 = ScriptedGemini({PRIMARY: [RuntimeError("503 UNAVAILABLE"), RuntimeError("503 UNAVAILABLE")],
                         FALLBACK: [VALID, VALID]})
    r2 = _router(p2)
    _run(r2)
    _run(r2)
    assert p2.calls == [PRIMARY, FALLBACK, PRIMARY, FALLBACK]


# ---------------------------------------------------------------- WARM-01

class _Orch:
    def __init__(self, report=None, exc=None):
        self.report, self.exc, self.calls = report or {}, exc, 0

    def warm_up(self):
        self.calls += 1
        if self.exc:
            raise self.exc
        return self.report


def test_worker_warms_up_once_before_claiming(monkeypatch):
    orch = _Orch({"knowledge_index": {"ok": True, "ms": 5.0}})
    w = SoarEventWorker(orchestrator=orch)  # type: ignore[arg-type]
    claimed: List[int] = []
    monkeypatch.setattr(w, "validate_connection", lambda: True)
    monkeypatch.setattr(w, "run_once", lambda: claimed.append(orch.calls) or False)
    monkeypatch.setattr("soar.worker.time.sleep", lambda _s: setattr(w, "is_running", False))
    w.run()
    assert orch.calls == 1 and claimed == [1]  # warm-up happened before the first claim
    assert "warmup_ms" in w.stats


def test_warm_up_failure_or_opt_out_never_stops_the_worker(monkeypatch):
    w = SoarEventWorker(orchestrator=_Orch(exc=RuntimeError("neo4j down")))  # type: ignore[arg-type]
    assert w.warm_up() == {}
    monkeypatch.setenv("SOAR_WORKER_WARMUP", "0")
    orch = _Orch()
    assert SoarEventWorker(orchestrator=orch).warm_up() == {} and orch.calls == 0  # type: ignore[arg-type]


def test_orchestrator_warm_up_builds_the_index_and_reports_each_step(monkeypatch):
    import soar.hybrid_rag as hr
    built = []
    monkeypatch.setattr(hr, "get_default_index", lambda refresh=False: built.append(1) or object())

    class _Retriever:
        index = None
        graph_retriever = None

    o = SOAROrchestrator.__new__(SOAROrchestrator)
    o.hybrid_retriever, o.live_enrichment_enabled = _Retriever(), False
    report = o.warm_up()
    assert built == [1]
    assert report["knowledge_index"]["ok"] and report["entity_extractor"]["ok"]
    assert "neo4j_osg" not in report  # live enrichment off: no network warm-up

    o.live_enrichment_enabled = True
    import soar.entity_extractor as ee

    def _boom():
        raise RuntimeError("neo4j unreachable")

    monkeypatch.setattr(ee.operational_security_graph, "_get_driver", _boom)
    report = o.warm_up()  # a failing network step is reported, never raised
    assert set(report) >= {"neo4j_osg", "neo4j_knowledge", "llm_client"}
    assert report["neo4j_osg"] == {"ok": False, "ms": report["neo4j_osg"]["ms"], "error": "RuntimeError"}
