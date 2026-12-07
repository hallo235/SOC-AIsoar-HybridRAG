import sys
import json
import statistics
from pathlib import Path
from collections import Counter

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from soar.hybrid_rag import hybrid_rag_retriever

def evaluate_grounded_metrics():
    jsonl_path = Path("data/replay/wazuh_demo_20261111/alerts.jsonl")
    
    # Ground truth mapping for evaluation
    # smb_bruteforce -> expected Technique T1110 / WAF-009 / brute_force
    # post_exploitation_simulation -> expected Technique T1059 / command_injection
    # background -> benign (should have no attack technique retrieved, or low relevance)
    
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
    latencies = []
    duplicate_counts = []
    sources_seen = Counter()
    unsupported_retrievals = 0

    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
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

            for e in res.evidence:
                sources_seen[e.origin] += 1

            if label == "true_positive" and expected:
                # Check top-K evidence items
                retrieved_entities = []
                for e in res.evidence:
                    ents = set(e.entities.get("mitre", []) + e.entities.get("waf_playbook", []))
                    if e.origin == "static_mapping" and "Technique" in e.title:
                        # Extract technique from title (e.g. Technique T1110.003)
                        parts = e.title.split()
                        if len(parts) > 1:
                            ents.add(parts[1])
                    retrieved_entities.append(ents)

                # Compute Precision@K and Recall@K
                def score_at_k(k):
                    top_k_ents = set().union(*retrieved_entities[:k]) if retrieved_entities else set()
                    matched = top_k_ents.intersection(expected)
                    # Recall = 1 if at least one expected entity found in top-k
                    rec = 1.0 if matched else 0.0
                    prec = (len(matched) / min(k, len(retrieved_entities))) if retrieved_entities else 0.0
                    return prec, rec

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
            elif label == "benign":
                # For benign alerts, if it retrieves an attack technique with high score, it's unsupported
                for e in res.evidence:
                    if e.origin in ("static_mapping", "graph_live") and e.relevance > 0.8:
                        unsupported_retrievals += 1

    print("=== GROUNDED HYBRID RAG METRICS ===")
    print(f"Total Evaluated Alerts: {len(latencies)}")
    print(f"Attack Scenarios Evaluated: {len(reciprocal_ranks)}")
    print(f"Recall@1: {statistics.mean(recalls_at_1):.4f}")
    print(f"Recall@3: {statistics.mean(recalls_at_3):.4f}")
    print(f"Recall@5: {statistics.mean(recalls_at_5):.4f}")
    print(f"Precision@1: {statistics.mean(precisions_at_1):.4f}")
    print(f"Precision@3: {statistics.mean(precisions_at_3):.4f}")
    print(f"Precision@5: {statistics.mean(precisions_at_5):.4f}")
    print(f"MRR (Mean Reciprocal Rank): {statistics.mean(reciprocal_ranks):.4f}")
    print(f"Duplicate Retrieval Count (Dropped): {sum(duplicate_counts)}")
    print(f"Unsupported Retrievals on Benign: {unsupported_retrievals}")
    print(f"Source Coverage: {dict(sources_seen)}")
    print(f"Latency Profile: p50={statistics.median(latencies):.2f}ms, p95={sorted(latencies)[int(len(latencies)*0.95)]:.2f}ms, avg={statistics.mean(latencies):.2f}ms")

if __name__ == "__main__":
    evaluate_grounded_metrics()
