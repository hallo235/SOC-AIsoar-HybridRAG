"""
soar/evaluation/evaluator.py
Detection Evaluation & Performance Metrics Calculator for SOC-AIsoar-HybridRAG.
Computes mathematically rigorous, reproducible metrics:
- Event-Level: TP, FP, TN, FN, Precision, Recall, F1, Accuracy, FPR, FNR.
- Incident-Level: Correlated attack campaigns (SMB Brute-force, Post-Exploitation).
- Pipeline Metrics: Ingestion, Persistence, Worker Completion, AI & RAG Fallback Rates.
- Detailed False Positive and False Negative inspection samples.
"""

from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .ground_truth import GroundTruthRegistry, GroundTruthSidecar, evaluation_ground_truth_registry  # noqa: F401  (re-exported)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class EvaluationSample:
    event_id: str
    rule_id: str
    wazuh_level: int
    ground_truth_label: str
    ground_truth_scenario: str
    predicted_label: str
    risk_score: int
    severity: str
    proposed_actions: List[str]
    classification_category: str  # "TP" | "FP" | "TN" | "FN"
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DetectionMetrics:
    run_id: str
    evaluated_at: str
    total_events: int
    # Confusion Matrix Counts
    true_positives: int  # Malicious attack correctly flagged
    false_positives: int  # Benign background incorrectly flagged as attack
    true_negatives: int  # Benign background correctly recognized as low risk
    false_negatives: int  # Malicious attack missed / flagged as benign
    # Detection Ratios
    precision: float
    recall: float
    f1_score: float
    accuracy: float
    false_positive_rate: float
    false_negative_rate: float
    # Pipeline Operational Metrics
    submitted_count: int
    ingested_count: int
    persisted_count: int
    worker_completed_count: int
    investigation_completed_count: int
    duplicate_count: int
    retry_count: int
    ingestion_success_rate: float
    persistence_success_rate: float
    worker_completion_rate: float
    # AI & Knowledge Retrieval Modes
    ai_success_count: int
    ai_fallback_count: int
    rag_real_count: int
    rag_fallback_count: int
    # Latencies (ms)
    latency_p50_ms: float
    latency_p95_ms: float
    latency_avg_ms: float
    # Incident-level summary
    incident_level_summary: Dict[str, Any]
    # Inspection Samples
    false_positive_samples: List[Dict[str, Any]] = field(default_factory=list)
    false_negative_samples: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def is_operational_positive(rec: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Determines if the SOC operational investigation produced a Positive (Malicious/Intervention) verdict.
    Criteria for Positive:
    - severity in ("CRITICAL", "HIGH") or risk_score >= 60
    - Or proposed actions include "BLOCK", "KILL", "ISOLATE"
    """
    severity = str(rec.get("severity") or "UNKNOWN").upper()
    risk_score = int(rec.get("risk_score") or 0)
    actions = [str(a.get("action") or "").upper() for a in rec.get("proposed_actions", [])]

    if "BLOCK" in actions or "KILL" in actions or "ISOLATE" in actions:
        return True, f"Action containment proposed: {actions}"
    if severity in ("CRITICAL", "HIGH"):
        return True, f"High severity assessment ({severity}, risk={risk_score})"
    if risk_score >= 60:
        return True, f"Risk score above threshold ({risk_score})"
    return False, f"Low severity / monitor only ({severity}, risk={risk_score})"


class DetectionEvaluator:
    """Evaluates operational investigation results against isolated ground truth sidecars."""

    def __init__(self, registry: Optional[GroundTruthRegistry] = None):
        self.registry = registry or evaluation_ground_truth_registry

    def evaluate(
        self,
        run_id: str,
        processed_records: List[Dict[str, Any]],
        submitted_count: int,
    ) -> DetectionMetrics:
        """
        Calculates all detection and operational metrics for a given replay run.
        processed_records is a list of dicts containing:
          - alert_id: original alert id
          - ingress_id: queue item id
          - status: processing status
          - recommendation: operational recommendation dict
          - latency_ms: processing duration in milliseconds
          - rag_mode: RAG provenance tag
          - ai_mode: AI provenance tag
        """
        sidecars = self.registry.get_run(run_id)
        if not sidecars and self.registry.count() > 0:
            # Fallback to all registered sidecars if run_id indexing wasn't populated
            sidecars = {s.alert_id: s for s in self.registry._sidecars.values()}

        tp = 0
        fp = 0
        tn = 0
        fn = 0
        fp_samples: List[Dict[str, Any]] = []
        fn_samples: List[Dict[str, Any]] = []

        ai_success = 0
        ai_fallback = 0
        rag_real = 0
        rag_fallback = 0
        latencies_ms: List[float] = []

        scenario_events: Dict[str, List[Dict[str, Any]]] = {}

        for item in processed_records:
            aid = str(item.get("alert_id") or "")
            sidecar = sidecars.get(aid)
            rec = item.get("recommendation") or {}

            dur = float(item.get("latency_ms") or 0.0)
            if dur > 0:
                latencies_ms.append(dur)

            # AI & RAG Provenance
            ai_m = str(item.get("ai_mode") or rec.get("ai_mode") or "UNKNOWN")
            if "REAL" in ai_m:
                ai_success += 1
            else:
                ai_fallback += 1

            rag_m = str(item.get("rag_mode") or rec.get("rag_mode") or "UNKNOWN")
            if "REAL" in rag_m:
                rag_real += 1
            else:
                rag_fallback += 1

            if not sidecar:
                # No ground truth sidecar for this item, skip confusion matrix
                continue

            gt_is_malicious = sidecar.label == "true_positive"
            pred_is_malicious, pred_reason = is_operational_positive(rec)

            scen = sidecar.scenario
            if scen not in scenario_events:
                scenario_events[scen] = []
            scenario_events[scen].append({
                "alert_id": aid,
                "gt_label": sidecar.label,
                "pred_is_malicious": pred_is_malicious,
                "severity": rec.get("severity"),
                "risk_score": rec.get("risk_score"),
            })

            wazuh_lvl = int(item.get("rule_level") or rec.get("source_alert", {}).get("rule", {}).get("level") or 0)
            actions = [str(a.get("action") or "").upper() for a in rec.get("proposed_actions", [])]

            if gt_is_malicious and pred_is_malicious:
                tp += 1
            elif not gt_is_malicious and pred_is_malicious:
                fp += 1
                sample = EvaluationSample(
                    event_id=aid,
                    rule_id=str(item.get("rule_id") or rec.get("rule_id") or ""),
                    wazuh_level=wazuh_lvl,
                    ground_truth_label=sidecar.label,
                    ground_truth_scenario=sidecar.scenario,
                    predicted_label="MALICIOUS",
                    risk_score=int(rec.get("risk_score") or 0),
                    severity=str(rec.get("severity") or ""),
                    proposed_actions=actions,
                    classification_category="FP",
                    reason=f"Benign background event flagged as malicious: {pred_reason} (Wazuh Rule Level={wazuh_lvl})",
                )
                fp_samples.append(sample.to_dict())
            elif not gt_is_malicious and not pred_is_malicious:
                tn += 1
            elif gt_is_malicious and not pred_is_malicious:
                fn += 1
                sample = EvaluationSample(
                    event_id=aid,
                    rule_id=str(item.get("rule_id") or rec.get("rule_id") or ""),
                    wazuh_level=wazuh_lvl,
                    ground_truth_label=sidecar.label,
                    ground_truth_scenario=sidecar.scenario,
                    predicted_label="BENIGN",
                    risk_score=int(rec.get("risk_score") or 0),
                    severity=str(rec.get("severity") or ""),
                    proposed_actions=actions,
                    classification_category="FN",
                    reason=f"Malicious attack missed or assessed as low risk: {pred_reason}",
                )
                fn_samples.append(sample.to_dict())

        # Statistical calculations with zero-division handling
        total_eval = tp + fp + tn + fn
        precision = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) > 0 else 0.0
        recall = round((tp / (tp + fn)) * 100.0, 2) if (tp + fn) > 0 else 0.0
        f1 = round((2 * precision * recall / (precision + recall)), 2) if (precision + recall) > 0 else 0.0
        accuracy = round(((tp + tn) / total_eval) * 100.0, 2) if total_eval > 0 else 0.0
        fpr = round((fp / (fp + tn)) * 100.0, 2) if (fp + tn) > 0 else 0.0
        fnr = round((fn / (tp + fn)) * 100.0, 2) if (tp + fn) > 0 else 0.0

        p50 = round(statistics.median(latencies_ms), 2) if latencies_ms else 0.0
        p95 = round(statistics.quantiles(latencies_ms, n=20)[18], 2) if len(latencies_ms) >= 20 else (max(latencies_ms) if latencies_ms else 0.0)
        avg = round(statistics.mean(latencies_ms), 2) if latencies_ms else 0.0

        persisted = len([r for r in processed_records if r.get("ingress_id")])
        completed = len([
            r for r in processed_records
            if r.get("status") in ("PROCESSED", "PENDING_APPROVAL", "RECOMMENDED", "DUPLICATE")
            or "PROCESSED" in str(r.get("status"))
            or bool(r.get("recommendation"))
        ])

        # Incident-level analysis
        incident_summary = {}
        for scen, events in scenario_events.items():
            pos_count = sum(1 for e in events if e["pred_is_malicious"])
            incident_summary[scen] = {
                "total_events": len(events),
                "flagged_malicious_count": pos_count,
                "incident_detection": "DETECTED" if pos_count > 0 else "MISSED",
            }

        return DetectionMetrics(
            run_id=run_id,
            evaluated_at=utc_now_iso(),
            total_events=total_eval,
            true_positives=tp,
            false_positives=fp,
            true_negatives=tn,
            false_negatives=fn,
            precision=precision,
            recall=recall,
            f1_score=f1,
            accuracy=accuracy,
            false_positive_rate=fpr,
            false_negative_rate=fnr,
            submitted_count=submitted_count,
            ingested_count=len(processed_records),
            persisted_count=persisted,
            worker_completed_count=completed,
            investigation_completed_count=completed,
            duplicate_count=0,
            retry_count=0,
            ingestion_success_rate=round((len(processed_records) / submitted_count) * 100.0, 2) if submitted_count > 0 else 100.0,
            persistence_success_rate=round((persisted / len(processed_records)) * 100.0, 2) if processed_records else 100.0,
            worker_completion_rate=round((completed / len(processed_records)) * 100.0, 2) if processed_records else 100.0,
            ai_success_count=ai_success,
            ai_fallback_count=ai_fallback,
            rag_real_count=rag_real,
            rag_fallback_count=rag_fallback,
            latency_p50_ms=p50,
            latency_p95_ms=p95,
            latency_avg_ms=avg,
            incident_level_summary=incident_summary,
            false_positive_samples=fp_samples,
            false_negative_samples=fn_samples,
        )
