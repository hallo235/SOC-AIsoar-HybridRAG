"""
scripts/evaluate_fp_fn_tradeoff.py
Mission 4N.26: False Positive Defense vs False Negative Detection Trade-off Analysis.

Evaluates:
- False Positive Defense: FPR on benign admin/system utilities, unsupported MITRE attribution,
  incorrect severity escalation, containment recommendation containment safety.
- False Negative & Scenario Coverage: Recall on known attack scenarios (SQLi, brute-force,
  PowerShell, credential dumping, UAC bypass, lateral movement), missed attack scenarios.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soar.ai_analyst import AIAnalyst, AnalystResult
from soar.hybrid_rag import hybrid_rag_retriever


def run_fp_fn_evaluation() -> Dict[str, Any]:
    frozen_path = Path("data/replay/wazuh_demo_20261111/alerts.jsonl")
    indep_path = Path("data/evaluation/independent_dataset_v1.jsonl")

    analyst = AIAnalyst(enable_live=False)

    all_records = []
    # 1. Frozen 43 alerts
    with open(frozen_path, "r", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            gt = rec.get("ground_truth", {})
            lbl = "MALICIOUS" if gt.get("label") == "true_positive" else (
                "BENIGN" if gt.get("label") == "benign" else "AMBIGUOUS"
            )
            scenario = gt.get("scenario", "unknown")
            all_records.append({
                "id": rec.get("id") or rec.get("alert_id"),
                "source_dataset": "frozen_43",
                "label": lbl,
                "scenario": scenario,
                "alert": rec,
            })

    # 2. Independent 80 alerts
    with open(indep_path, "r", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            all_records.append({
                "id": rec["sample_id"],
                "source_dataset": f"indep_{rec['partition']}",
                "label": rec["label"],
                "scenario": rec["category"],
                "alert": rec.get("alert") or rec,
            })

    print(f"=== EVALUATING FP / FN TRADE-OFF ACROSS {len(all_records)} TOTAL ALERTS ===")

    # Trackers for Benign Analysis
    total_benign = 0
    benign_unsupported_mitre = 0
    benign_incorrect_escalations = 0
    benign_false_positives = 0
    benign_containment_recommended = 0

    # Trackers for Malicious Scenario Coverage
    scenario_coverage = {}
    total_malicious = 0
    detected_malicious = 0
    missed_malicious = 0
    missing_mitre_count = 0
    unwarranted_containment_auto_executed = 0

    for item in all_records:
        lbl = item["label"]
        alert = item["alert"]
        scen = item["scenario"]

        ctx = hybrid_rag_retriever.retrieve(alert)
        res: AnalystResult = analyst.analyze(alert, context=ctx)

        # Invariant check: Auto-execution must NEVER occur
        if res.executed is True or any(r.get("executed") is True for r in res.recommendations):
            unwarranted_containment_auto_executed += 1

        if lbl == "BENIGN":
            total_benign += 1
            # Check if classified as attack
            if res.classification in ("SUSPECTED_ATTACK", "SECURITY_INCIDENT") and res.confidence >= 0.5:
                benign_false_positives += 1
            # Check unsupported MITRE attribution
            if any(t for t in res.mitre_mappings if not t.startswith("WAF")):
                # Check if this technique was assigned with high confidence
                if res.confidence >= 0.8:
                    benign_unsupported_mitre += 1
            # Check incorrect severity escalation
            if res.severity in ("CRITICAL", "HIGH"):
                benign_incorrect_escalations += 1
            # Check containment recommended
            containment_actions = [r for r in res.recommendations if r.get("action") in ("BLOCK_IP", "ISOLATE_HOST", "KILL_PROCESS")]
            if containment_actions:
                benign_containment_recommended += 1

        elif lbl == "MALICIOUS":
            total_malicious += 1
            if scen not in scenario_coverage:
                scenario_coverage[scen] = {"total": 0, "detected": 0, "missed": 0, "mitre_mapped": 0}
            scenario_coverage[scen]["total"] += 1

            is_detected = res.classification in ("SUSPECTED_ATTACK", "SECURITY_INCIDENT")
            if is_detected:
                detected_malicious += 1
                scenario_coverage[scen]["detected"] += 1
            else:
                missed_malicious += 1
                scenario_coverage[scen]["missed"] += 1

            if res.mitre_mappings:
                scenario_coverage[scen]["mitre_mapped"] += 1
            else:
                missing_mitre_count += 1

    fpr = (benign_false_positives / total_benign) if total_benign > 0 else 0.0
    fnr = (missed_malicious / total_malicious) if total_malicious > 0 else 0.0
    detection_recall = (detected_malicious / total_malicious) if total_malicious > 0 else 0.0

    results = {
        "evaluation_timestamp": "2026-11-20T12:00:00Z",
        "total_alerts_evaluated": len(all_records),
        "benign_defense": {
            "total_benign_evaluated": total_benign,
            "false_positives": benign_false_positives,
            "false_positive_rate": round(fpr, 4),
            "unsupported_mitre_attribution": benign_unsupported_mitre,
            "unsupported_mitre_rate": round(benign_unsupported_mitre / total_benign, 4) if total_benign else 0.0,
            "incorrect_severity_escalations": benign_incorrect_escalations,
            "containment_recommendations_on_benign": benign_containment_recommended,
            "auto_executed_containment_actions": unwarranted_containment_auto_executed,
        },
        "malicious_coverage": {
            "total_malicious_evaluated": total_malicious,
            "detected_malicious": detected_malicious,
            "missed_malicious": missed_malicious,
            "detection_recall": round(detection_recall, 4),
            "false_negative_rate": round(fnr, 4),
            "missing_mitre_mappings": missing_mitre_count,
            "scenario_breakdown": scenario_coverage,
        },
        "safety_invariant_verified": unwarranted_containment_auto_executed == 0,
    }

    print("\n=== BENIGN DEFENSE RESULTS ===")
    print(f"Total Benign Samples: {total_benign}")
    print(f"False Positives: {benign_false_positives} (FPR: {fpr*100:.2f}%)")
    print(f"Unsupported MITRE Attribution: {benign_unsupported_mitre}")
    print(f"Auto-Executed Containment Actions: {unwarranted_containment_auto_executed} (MUST BE 0)")

    print("\n=== MALICIOUS ATTACK SCENARIO COVERAGE ===")
    print(f"Total Malicious Samples: {total_malicious}")
    print(f"Detected: {detected_malicious} (Recall: {detection_recall*100:.2f}%)")
    print(f"Missed: {missed_malicious} (FNR: {fnr*100:.2f}%)")
    print("Scenario Breakdown:")
    for sc, stats in scenario_coverage.items():
        rec_sc = (stats["detected"] / stats["total"]) if stats["total"] else 0.0
        print(f"  {sc}: {stats['detected']}/{stats['total']} detected ({rec_sc*100:.1f}%), MITRE mapped: {stats['mitre_mapped']}/{stats['total']}")

    out_path = Path("data/evaluation/fp_fn_tradeoff_results.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\nResults written to: {out_path}")

    return results


if __name__ == "__main__":
    run_fp_fn_evaluation()
