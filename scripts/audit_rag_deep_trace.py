"""
scripts/audit_rag_deep_trace.py
Mission 4N.24A.1 Task 3: Comprehensive Hybrid RAG Quality Evaluation & Query Trace.
Reports: Recall@3, Recall@5, Precision@3, Precision@5, MRR, NDCG@3, NDCG@5,
Source coverage, Duplicate evidence rate, Unsupported attribution rate.
Traces representative queries through BM25, ChromaDB, Neo4j, and RRF.
"""

import sys
import json
import math
import statistics
from pathlib import Path
from collections import Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from soar.hybrid_rag import hybrid_rag_retriever

def main():
    print("=" * 80)
    print("HYBRID RAG RETRIEVAL QUALITY & QUERY TRACE (TASK 3)")
    print("=" * 80)

    jsonl_path = REPO_ROOT / "data" / "replay" / "wazuh_demo_20261111" / "alerts.jsonl"
    if not jsonl_path.exists():
        print(f"Error: {jsonl_path} does not exist.")
        return

    EXPECTED_TECHNIQUES = {
        "smb_bruteforce": {"T1110", "T1110.001", "T1110.003", "WAF-009"},
        "post_exploitation_simulation": {"T1059", "T1059.001", "WAF-003"},
        "background": set(),
    }

    recalls_at_1 = []
    recalls_at_3 = []
    recalls_at_5 = []
    precisions_at_1 = []
    precisions_at_3 = []
    precisions_at_5 = []
    reciprocal_ranks = []
    ndcg_at_3 = []
    ndcg_at_5 = []
    latencies = []
    duplicate_counts = []
    sources_seen = Counter()
    unsupported_retrievals = 0
    total_evidence_count = 0

    trace_samples = []

    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line_idx, line in enumerate(f, 1):
            rec = json.loads(line)
            gt = rec.get("ground_truth", {})
            scenario = gt.get("scenario", "unknown")
            label = gt.get("label", "unknown")
            expected = EXPECTED_TECHNIQUES.get(scenario, set())

            import time
            t0 = time.perf_counter()
            res = hybrid_rag_retriever.retrieve(rec)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            latencies.append(lat_ms)
            duplicate_counts.append(res.dropped_duplicates)
            total_evidence_count += len(res.evidence)

            for e in res.evidence:
                sources_seen[e.origin] += 1

            if label == "true_positive" and expected:
                retrieved_entities = []
                for e in res.evidence:
                    ents = set(e.entities.get("mitre", []) + e.entities.get("waf_playbook", []))
                    if e.origin == "static_mapping" and "Technique" in e.title:
                        parts = e.title.split()
                        if len(parts) > 1:
                            ents.add(parts[1])
                    retrieved_entities.append(ents)

                # Capture trace samples for representative queries
                if len(trace_samples) < 3:
                    trace_samples.append({
                        "alert_id": rec.get("alert_id") or rec.get("id"),
                        "scenario": scenario,
                        "rule_id": rec.get("rule", {}).get("id"),
                        "description": rec.get("rule", {}).get("description"),
                        "expected": sorted(list(expected)),
                        "evidence": [
                            {
                                "id": e.evidence_id,
                                "origin": e.origin,
                                "title": e.title,
                                "relevance": round(e.relevance, 4),
                                "entities": e.entities,
                            }
                            for e in res.evidence
                        ]
                    })

                def score_at_k(k):
                    top_k_ents = set().union(*retrieved_entities[:k]) if retrieved_entities else set()
                    matched = top_k_ents.intersection(expected)
                    rec_k = 1.0 if matched else 0.0
                    prec_k = (len(matched) / min(k, len(retrieved_entities))) if retrieved_entities else 0.0
                    return prec_k, rec_k

                p1, r1 = score_at_k(1)
                p3, r3 = score_at_k(3)
                p5, r5 = score_at_k(5)
                precisions_at_1.append(p1)
                precisions_at_3.append(p3)
                precisions_at_5.append(p5)
                recalls_at_1.append(r1)
                recalls_at_3.append(r3)
                recalls_at_5.append(r5)

                # Reciprocal Rank (RR)
                rr = 0.0
                for rank, ents in enumerate(retrieved_entities, start=1):
                    if ents.intersection(expected):
                        rr = 1.0 / rank
                        break
                reciprocal_ranks.append(rr)

                # NDCG@3 and NDCG@5
                # Binary relevance: 1 if hit expected, else 0
                rel_vector = [1 if ents.intersection(expected) else 0 for ents in retrieved_entities]
                
                # DCG@K
                def compute_dcg(rels, k):
                    return sum(rel / math.log2(idx + 1) for idx, rel in enumerate(rels[:k], start=1))

                # IDCG@K: sorted ideal vector [1, 1, ... 0]
                ideal_vector = sorted(rel_vector, reverse=True)
                idcg3 = compute_dcg(ideal_vector, 3)
                idcg5 = compute_dcg(ideal_vector, 5)

                dcg3 = compute_dcg(rel_vector, 3)
                dcg5 = compute_dcg(rel_vector, 5)

                ndcg_at_3.append((dcg3 / idcg3) if idcg3 > 0 else 0.0)
                ndcg_at_5.append((dcg5 / idcg5) if idcg5 > 0 else 0.0)

            elif label == "benign":
                for e in res.evidence:
                    if e.origin in ("static_mapping", "graph_live") and e.relevance > 0.8:
                        unsupported_retrievals += 1

    dup_rate = (sum(duplicate_counts) / (total_evidence_count + sum(duplicate_counts))) if (total_evidence_count + sum(duplicate_counts)) > 0 else 0.0
    benign_count = len(latencies) - len(reciprocal_ranks)
    unsupported_rate = (unsupported_retrievals / benign_count) if benign_count > 0 else 0.0

    print(f"\n[EVALUATION METRICS]:")
    print(f"  Total Alerts Evaluated:         {len(latencies)}")
    print(f"  Attack Alerts Evaluated:        {len(reciprocal_ranks)}")
    print(f"  Benign Alerts Evaluated:        {benign_count}")
    print(f"  Recall@3:                       {statistics.mean(recalls_at_3):.4f} ({statistics.mean(recalls_at_3)*100:.1f}%)")
    print(f"  Recall@5:                       {statistics.mean(recalls_at_5):.4f} ({statistics.mean(recalls_at_5)*100:.1f}%)")
    print(f"  Precision@3:                    {statistics.mean(precisions_at_3):.4f} ({statistics.mean(precisions_at_3)*100:.1f}%)")
    print(f"  Precision@5:                    {statistics.mean(precisions_at_5):.4f} ({statistics.mean(precisions_at_5)*100:.1f}%)")
    print(f"  MRR (Mean Reciprocal Rank):     {statistics.mean(reciprocal_ranks):.4f}")
    print(f"  NDCG@3:                         {statistics.mean(ndcg_at_3):.4f}")
    print(f"  NDCG@5:                         {statistics.mean(ndcg_at_5):.4f}")
    print(f"  Duplicate Evidence Rate:        {dup_rate:.4f} ({dup_rate*100:.2f}%)")
    print(f"  Unsupported Attribution Rate:   {unsupported_rate:.4f} ({unsupported_rate*100:.2f}%) [Count: {unsupported_retrievals}/{benign_count}]")
    print(f"  Source Coverage:                {dict(sources_seen)}")
    print(f"  Latency Profile (ms):           p50={statistics.median(latencies):.2f}ms, p95={sorted(latencies)[int(len(latencies)*0.95)]:.2f}ms, avg={statistics.mean(latencies):.2f}ms")

    print("\n" + "=" * 80)
    print("REPRESENTATIVE QUERY TRACES THROUGH RAG PIPELINE")
    print("=" * 80)
    for idx, trace in enumerate(trace_samples, 1):
        print(f"\n[Trace {idx}]: Scenario='{trace['scenario']}' | Rule={trace['rule_id']}")
        print(f"  Description: {trace['description']}")
        print(f"  Expected Techniques: {trace['expected']}")
        print("  Retrieved Top Evidence passed into AI Analyst:")
        for ev in trace['evidence']:
            print(f"    - ID: {ev['id']} | Origin: {ev['origin']} | Score: {ev['relevance']} | Title: {ev['title']}")

if __name__ == "__main__":
    main()
