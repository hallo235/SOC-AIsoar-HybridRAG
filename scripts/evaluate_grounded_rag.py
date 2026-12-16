import sys
import json
from pathlib import Path
from collections import Counter

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from soar.hybrid_rag import hybrid_rag_retriever

def evaluate_demo_dataset():
    print("=== HYBRID RAG EVALUATION ON REAL WAZUH DEMO DATASET (43 ALERTS) ===")
    jsonl_path = Path("data/replay/wazuh_demo_20261111/alerts.jsonl")
    
    statuses = Counter()
    tp_statuses = Counter()
    benign_statuses = Counter()
    latencies = []
    
    import time
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            gt = rec.get("ground_truth", {})
            label = gt.get("label", "unknown")
            
            t0 = time.perf_counter()
            res = hybrid_rag_retriever.retrieve(rec)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            latencies.append(lat_ms)
            
            statuses[res.status] += 1
            if label == "true_positive":
                tp_statuses[res.status] += 1
            else:
                benign_statuses[res.status] += 1

    print(f"Total Evaluated: {len(latencies)} alerts")
    print(f"Overall Statuses: {dict(statuses)}")
    print(f"True Positive Statuses (28 attacks): {dict(tp_statuses)}")
    print(f"Benign Statuses (15 background): {dict(benign_statuses)}")
    import statistics
    print(f"Retrieval Latency (ms): p50={statistics.median(latencies):.2f}ms, avg={statistics.mean(latencies):.2f}ms, max={max(latencies):.2f}ms")

if __name__ == "__main__":
    evaluate_demo_dataset()
