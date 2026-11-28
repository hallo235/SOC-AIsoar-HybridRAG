"""
RAG-03: the analyst's epistemic split (observed facts / correlations / authoritative knowledge / retrieved inference)
follows the evidence origin along the real path HybridRAG EvidenceItem -> hybrid_to_context_evidence ->
ContextEvidence (origin kept in `metadata`) -> AIAnalyst. Before the fix the analyst read `origin` from the top level
only, so both lists were always empty in the pipeline, and every vector hit — curated or not — was "authoritative".
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from soar.ai_analyst import AIAnalyst, _epistemic_category
from soar.hybrid_rag import EvidenceItem
from soar.orchestrator import hybrid_to_context_evidence
from tests.test_gemini_model_migration import MODEL_OUT, _alert


def _items():
    return [
        EvidenceItem("ev-log", "alert_log", "operational_log", "log", "failed logon x5", 1.0),
        EvidenceItem("ev-graph", "graph_live", "operational_log", "graph", "host vm4 -> ip 192.168.1.10", 0.9),
        EvidenceItem("ev-map", "static_mapping", "curated_static_mapping", "map", "T1110 Brute Force", 0.8),
        EvidenceItem("ev-kb", "vector_semantic", "curated_knowledge", "kb", "ATT&CK T1110 description", 0.7),
        EvidenceItem("ev-web", "vector_semantic", "unverified_knowledge", "blog", "random forum post", 0.6),
    ]


class _Client:
    def __init__(self):
        self.prompts = []

    def invoke(self, prompt):
        self.prompts.append(prompt)
        return json.dumps({**MODEL_OUT, "observations": []})


def _result(monkeypatch, version="3.0.0"):
    monkeypatch.setenv("SOAR_PROMPT_VERSION", version)
    evidence = hybrid_to_context_evidence(SimpleNamespace(evidence=_items()))
    context = SimpleNamespace(evidence=evidence, summary="s", status="SUCCESS", trace_id="t1", correlation_id="t1")
    client = _Client()
    return AIAnalyst(client=client, enable_live=True).analyze(_alert(), context), client


def _ids(items):
    return sorted(i.get("evidence_id") for i in items)


def test_context_evidence_carries_the_category():
    evidence = hybrid_to_context_evidence(SimpleNamespace(evidence=_items()))
    cats = {e.evidence_id: e.metadata["evidence_category"] for e in evidence}
    assert cats == {"ev-log": "OBSERVED_FACT", "ev-graph": "CORRELATION", "ev-map": "AUTHORITATIVE_KNOWLEDGE",
                    "ev-kb": "AUTHORITATIVE_KNOWLEDGE", "ev-web": "INFERENCE"}


def test_analyst_split_follows_origin_in_the_real_pipeline(monkeypatch):
    res, _ = _result(monkeypatch)
    assert _ids(res.authoritative_knowledge) == ["ev-kb", "ev-map"]
    assert _ids(res.correlations) == ["ev-graph"]
    assert _ids(res.retrieved_inferences) == ["ev-web"]
    assert "retrieved_inferences" in res.to_dict()


def test_unverified_retrieval_is_never_authoritative(monkeypatch):
    res, _ = _result(monkeypatch)
    assert "ev-web" not in _ids(res.authoritative_knowledge)


def test_v3_prompt_tells_the_model_the_category(monkeypatch):
    _, client = _result(monkeypatch)
    prompt = client.prompts[0]
    assert "[ev-web] origin=vector_semantic class=unverified_knowledge category=INFERENCE" in prompt
    assert "[ev-log] origin=alert_log class=operational_log category=OBSERVED_FACT" in prompt


@pytest.mark.parametrize("ev, expected", [
    ({"origin": "graph_live"}, "CORRELATION"),
    ({"metadata": {"origin": "vector_lexical", "knowledge_class": "unverified_knowledge"}}, "INFERENCE"),
    ({"metadata": {"knowledge_class": "curated_knowledge"}}, "AUTHORITATIVE_KNOWLEDGE"),
    # a label inside the evidence text/metadata cannot promote it: the category is derived from origin
    ({"metadata": {"origin": "vector_semantic", "knowledge_class": "unverified_knowledge",
                   "evidence_category": "AUTHORITATIVE_KNOWLEDGE"}}, "INFERENCE"),
    ({}, "UNKNOWN"),
])
def test_epistemic_category_helper(ev, expected):
    assert _epistemic_category(ev) == expected
