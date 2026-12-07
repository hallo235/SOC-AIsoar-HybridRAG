"""
scripts/evaluate_rag_strategies.py
Mission 4N.26: Independent RAG Strategy Evaluation & Critical Ranking Tests.

Evaluates and compares:
1. Multi-key Corroboration Ranking (Mission 4N.25 Candidate Baseline)
2. Vanilla RRF (Sorted strictly by final_score)
3. BM25-Only Retrieval
4. ChromaDB-Only Retrieval
5. Neo4j-Only Retrieval

Evaluates against:
- Frozen 43-alert Benchmark (data/replay/wazuh_demo_20261111/alerts.jsonl)
- Independent 80-sample Dataset (data/evaluation/independent_dataset_v1.jsonl)
across Recall@K, Precision@K, MRR, NDCG@K, coverage, and latency.
"""

from __future__ import annotations

import copy
import json
import math
import statistics
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soar.hybrid_rag import (
    HybridRAGRetriever,
    hybrid_rag_retriever,
    retrieve_log_evidence,
    retrieve_vector_evidence,
    retrieve_graph_evidence,
    fuse_evidence,
    classify_alert,
    build_retrieval_query,
    EvidenceItem,
    HybridRAGResult,
)


def compute_dcg(relevances: List[float], k: int) -> float:
    dcg = 0.0
    for i in range(min(k, len(relevances))):
        rel = relevances[i]
        dcg += rel / math.log2(i + 2)  # i+2 because 1-based index: log2(1+1)=1
    return dcg


def compute_ndcg(relevances: List[float], total_relevant: int, k: int) -> float:
    if total_relevant == 0:
        return 1.0 if not any(relevances[:k]) else 0.0
    dcg = compute_dcg(relevances, k)
    ideal_relevances = [1.0] * min(k, total_relevant)
    idcg = compute_dcg(ideal_relevances, k)
    return (dcg / idcg) if idcg > 0 else 0.0


def evaluate_dataset_on_strategy(
    dataset_records: List[Dict[str, Any]],
    strategy_name: str,
    retrieval_fn: Callable[[Any], HybridRAGResult],
) -> Dict[str, Any]:
    recalls_1 = []
    recalls_3 = []
    recalls_5 = []
    precisions_1 = []
    precisions_3 = []
    precisions_5 = []
    mrr_list = []
    ndcg_3_list = []
    ndcg_5_list = []
    latencies = []
    duplicate_counts = []
    sources_seen = Counter()
    unsupported_benign_count = 0
    total_benign_count = 0
    attack_samples_evaluated = 0

    for rec in dataset_records:
        # Check if record is from 43-alert replay format or 80-sample evaluation format
        if "ground_truth" in rec:
            gt = rec["ground_truth"]
            label = gt.get("label", "unknown")
            scenario = gt.get("scenario", "")
            expected_techniques = set()
            if scenario == "smb_bruteforce":
                expected_techniques = {"T1110", "T1110.001", "T1110.003", "WAF-009"}
            elif scenario == "post_exploitation_simulation":
                expected_techniques = {"T1059", "T1059.001", "WAF-003"}
            alert_payload = rec
        else:
            label = "true_positive" if rec.get("ground_truth_classification") == "MALICIOUS" else (
                "benign" if rec.get("ground_truth_classification") == "BENIGN" else "ambiguous"
            )
            expected_techniques = set(rec.get("expected_mitre_techniques") or [])
            alert_payload = rec.get("alert") or rec

        t0 = time.perf_counter()
        res = retrieval_fn(alert_payload)
        lat_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(lat_ms)
        duplicate_counts.append(getattr(res, "dropped_duplicates", 0))

        for e in res.evidence:
            sources_seen[e.origin] += 1

        if label in ("true_positive", "malicious") and expected_techniques:
            attack_samples_evaluated += 1

            retrieved_techniques: List[str] = []
            seen_techniques: Set[str] = set()

            for e in res.evidence:
                entities = list(dict.fromkeys(e.entities.get("mitre", []) + e.entities.get("waf_playbook", [])))
                if e.origin == "static_mapping" and "Technique" in e.title:
                    parts = e.title.split()
                    if len(parts) > 1:
                        entities.append(parts[1])
                for technique in entities:
                    if technique not in seen_techniques:
                        seen_techniques.add(technique)
                        retrieved_techniques.append(technique)

            # Ranking metrics use unique technique IDs; evidence chunks can contain multiple IDs.
            def score_k(k: int) -> Tuple[float, float]:
                top_k = retrieved_techniques[:k]
                matched = set(top_k).intersection(expected_techniques)
                r = len(matched) / len(expected_techniques)
                p = len(matched) / k
                return p, r

            p1, r1 = score_k(1)
            p3, r3 = score_k(3)
            p5, r5 = score_k(5)

            precisions_1.append(p1)
            precisions_3.append(p3)
            precisions_5.append(p5)
            recalls_1.append(r1)
            recalls_3.append(r3)
            recalls_5.append(r5)

            # MRR
            rr = 0.0
            for rank, technique in enumerate(retrieved_techniques, start=1):
                if technique in expected_techniques:
                    rr = 1.0 / rank
                    break
            mrr_list.append(rr)

            # NDCG@3 and NDCG@5
            relevances = [1.0 if technique in expected_techniques else 0.0 for technique in retrieved_techniques]
            ndcg_3_list.append(compute_ndcg(relevances, len(expected_techniques), 3))
            ndcg_5_list.append(compute_ndcg(relevances, len(expected_techniques), 5))

        elif label == "benign":
            total_benign_count += 1
            # Check unsupported attribution: high score (>0.80) or attack technique assigned
            has_unsupported = False
            for e in res.evidence:
                if e.origin in ("static_mapping", "graph_live") and e.relevance > 0.8:
                    has_unsupported = True
                    break
            if has_unsupported:
                unsupported_benign_count += 1

    return {
        "strategy": strategy_name,
        "ranking_unit": "unique relevant technique/playbook IDs in evidence-rank order",
        "total_evaluated": len(latencies),
        "attack_samples": attack_samples_evaluated,
        "benign_samples": total_benign_count,
        "recall_at_1": round(statistics.mean(recalls_1), 4) if recalls_1 else 0.0,
        "recall_at_3": round(statistics.mean(recalls_3), 4) if recalls_3 else 0.0,
        "recall_at_5": round(statistics.mean(recalls_5), 4) if recalls_5 else 0.0,
        "precision_at_1": round(statistics.mean(precisions_1), 4) if precisions_1 else 0.0,
        "precision_at_3": round(statistics.mean(precisions_3), 4) if precisions_3 else 0.0,
        "precision_at_5": round(statistics.mean(precisions_5), 4) if precisions_5 else 0.0,
        "mrr": round(statistics.mean(mrr_list), 4) if mrr_list else 0.0,
        "ndcg_at_3": round(statistics.mean(ndcg_3_list), 4) if ndcg_3_list else 0.0,
        "ndcg_at_5": round(statistics.mean(ndcg_5_list), 4) if ndcg_5_list else 0.0,
        "unsupported_benign_count": unsupported_benign_count,
        "unsupported_benign_rate": round(unsupported_benign_count / total_benign_count, 4) if total_benign_count else 0.0,
        "duplicate_count": sum(duplicate_counts),
        "latency_p50_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "latency_p95_ms": round(sorted(latencies)[int(len(latencies) * 0.95)], 2) if latencies else 0.0,
        "sources_seen": dict(sources_seen),
    }


# =============================================================================
# STRATEGY RETRIEVAL WRAPPERS
# =============================================================================

def retrieve_multi_key_corroboration(alert: Any) -> HybridRAGResult:
    """Strategy 1: Current Mission 4N.25 candidate baseline."""
    return hybrid_rag_retriever.retrieve(alert)


def retrieve_vanilla_rrf(alert: Any) -> HybridRAGResult:
    """Strategy 2: Vanilla RRF (sorted strictly by final_score, no entity tie-break)."""
    cls = classify_alert(alert)
    query = build_retrieval_query(alert, cls)
    groups = [
        retrieve_log_evidence(alert, cls),
        retrieve_vector_evidence(query if cls.is_known else ""),
        retrieve_graph_evidence(alert),
    ]
    res = fuse_evidence(cls, groups)
    # Re-sort strictly by final_score
    res.evidence.sort(key=lambda e: e.final_score, reverse=True)
    return res


def retrieve_bm25_only(alert: Any) -> HybridRAGResult:
    """Strategy 3: BM25 lexical retrieval only."""
    cls = classify_alert(alert)
    query = build_retrieval_query(alert, cls)
    rep, items = retrieve_vector_evidence(query if cls.is_known else "")
    # Keep only BM25 lexical items
    bm25_items = [e for e in items if e.origin == "vector_lexical"]
    res = fuse_evidence(cls, [(rep, bm25_items)])
    return res


def retrieve_chromadb_only(alert: Any) -> HybridRAGResult:
    """Strategy 4: ChromaDB semantic vector retrieval only."""
    cls = classify_alert(alert)
    query = build_retrieval_query(alert, cls)
    rep, items = retrieve_vector_evidence(query if cls.is_known else "")
    # Keep only vector semantic items
    chroma_items = [e for e in items if e.origin == "vector_semantic"]
    res = fuse_evidence(cls, [(rep, chroma_items)])
    return res


def retrieve_neo4j_only(alert: Any) -> HybridRAGResult:
    """Strategy 5: Neo4j SKG/OSG graph retrieval only."""
    cls = classify_alert(alert)
    rep, items = retrieve_graph_evidence(alert)
    res = fuse_evidence(cls, [(rep, items)])
    return res


def run_comparative_evaluations() -> Dict[str, Any]:
    frozen_path = Path("data/replay/wazuh_demo_20261111/alerts.jsonl")
    independent_path = Path("data/evaluation/independent_dataset_v1.jsonl")

    frozen_records = [json.loads(line) for line in open(frozen_path, "r", encoding="utf-8")]
    independent_records = [json.loads(line) for line in open(independent_path, "r", encoding="utf-8")]

    # Holdout partition only
    holdout_records = [r for r in independent_records if r.get("partition") == "holdout"]

    strategies = [
        ("Multi-Key Corroboration (Current 4N.25)", retrieve_multi_key_corroboration),
        ("Vanilla RRF (Score Only)", retrieve_vanilla_rrf),
        ("BM25-Only", retrieve_bm25_only),
        ("ChromaDB-Only", retrieve_chromadb_only),
        ("Neo4j-Only", retrieve_neo4j_only),
    ]

    all_results = {
        "frozen_benchmark_43": {},
        "independent_dataset_80": {},
        "blind_holdout_30": {},
    }

    print("=== EXECUTING MULTI-STRATEGY RAG EVALUATIONS ===")

    for name, fn in strategies:
        print(f"\n[EVALUATING STRATEGY] {name}")
        res_frozen = evaluate_dataset_on_strategy(frozen_records, name, fn)
        res_indep = evaluate_dataset_on_strategy(independent_records, name, fn)
        res_holdout = evaluate_dataset_on_strategy(holdout_records, name, fn)

        all_results["frozen_benchmark_43"][name] = res_frozen
        all_results["independent_dataset_80"][name] = res_indep
        all_results["blind_holdout_30"][name] = res_holdout

        print(f"  Frozen 43 -> Recall@1: {res_frozen['recall_at_1']}, MRR: {res_frozen['mrr']}, Benign Unsup: {res_frozen['unsupported_benign_count']}/{res_frozen['benign_samples']}")
        print(f"  Indep 80  -> Recall@1: {res_indep['recall_at_1']}, MRR: {res_indep['mrr']}, Benign Unsup: {res_indep['unsupported_benign_count']}/{res_indep['benign_samples']}")
        print(f"  Holdout 30-> Recall@1: {res_holdout['recall_at_1']}, MRR: {res_holdout['mrr']}, Benign Unsup: {res_holdout['unsupported_benign_count']}/{res_holdout['benign_samples']}")

    output_path = Path("data/evaluation/rag_strategy_comparison.json")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(all_results, f, indent=2)
    print(f"\nSaved detailed evaluation JSON to: {output_path}")

    return all_results


if __name__ == "__main__":
    run_comparative_evaluations()
