"""
RAG-01: evidence_category is derived from the evidence origin, so retrieved knowledge is never labelled as an observed
fact about the alert. Only alert-log items are OBSERVED_FACT; Neo4j graph ⇒ CORRELATION; curated knowledge ⇒
AUTHORITATIVE_KNOWLEDGE; unverified vector retrieval ⇒ INFERENCE. Explicit categories are kept.
"""

from __future__ import annotations

import pytest

from soar.hybrid_rag import EvidenceItem, evidence_category_for


def _item(origin, knowledge_class, **kw):
    return EvidenceItem(evidence_id="e", origin=origin, knowledge_class=knowledge_class, title="t", content="c",
                        relevance=0.5, **kw)


@pytest.mark.parametrize("origin,kclass,expected", [
    ("alert_log", "operational_log", "OBSERVED_FACT"),
    ("graph_live", "curated_knowledge", "CORRELATION"),
    ("static_mapping", "curated_static_mapping", "AUTHORITATIVE_KNOWLEDGE"),
    ("vector_semantic", "unverified_knowledge", "INFERENCE"),
    ("vector_lexical", "unverified_knowledge", "INFERENCE"),
    ("vector_lexical", "curated_knowledge", "AUTHORITATIVE_KNOWLEDGE"),
    ("something_new", "", "UNKNOWN"),
])
def test_category_by_origin(origin, kclass, expected):
    assert evidence_category_for(origin, kclass) == expected
    item = _item(origin, kclass)
    assert item.evidence_category == expected
    assert item.to_dict()["evidence_category"] == expected


def test_no_knowledge_item_is_observed_fact():
    for origin in ("graph_live", "static_mapping", "vector_semantic", "vector_lexical"):
        for kclass in ("curated_knowledge", "curated_static_mapping", "unverified_knowledge"):
            assert _item(origin, kclass).evidence_category != "OBSERVED_FACT"


def test_explicit_category_and_authority_kept():
    item = _item("alert_log", "operational_log", evidence_category="OBSERVED_FACT", source_authority="raw_telemetry")
    assert item.evidence_category == "OBSERVED_FACT" and item.source_authority == "raw_telemetry"


def test_source_authority_not_operational_for_knowledge():
    assert _item("vector_semantic", "unverified_knowledge").source_authority == "unverified_retrieval"
    assert _item("graph_live", "curated_knowledge").source_authority == "curated_graph"
    assert _item("alert_log", "operational_log").source_authority == "operational_telemetry"
