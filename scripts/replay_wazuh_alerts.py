"""
scripts/replay_wazuh_alerts.py
Integrated Replay Engine & Evaluation Utility for Wazuh Alert Datasets.
Supports:
- Safe dry-run mode (default).
- Explicit staging configuration guard (--staging).
- Strict ground-truth isolation.
- Rate-controlled ingestion (configurable EPS).
- Full 5-stage lifecycle tracking (Submitted -> API -> Queue -> Worker -> Complete).
- Automated Detection & Evaluation metrics generation.
Usage:
  python scripts/replay_wazuh_alerts.py --help
  python scripts/replay_wazuh_alerts.py --dry-run
  python scripts/replay_wazuh_alerts.py --staging --no-dry-run --evaluate
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tarfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from dotenv import load_dotenv
load_dotenv(ROOT / ".env", override=False)

from starlette.testclient import TestClient

from soar.durable_queue import durable_queue
from soar.evaluation.evaluator import DetectionEvaluator, DetectionMetrics
from soar.evaluation.ground_truth import (
    GroundTruthRegistry,
    GroundTruthSidecar,
    assert_ground_truth_isolation,
    evaluation_ground_truth_registry,
    split_ground_truth,
)
from soar.iam.bootstrap import bootstrap_iam
from soar.iam.db import SessionFactory, get_iam_db
from soar.iam.rbac_service import RBACService
from soar.persistence.models import SoarIngestQueue, SoarRecommendation
from soar.worker import SoarEventWorker
from soc_dashboard.server import app
from _test_env_guard import ephemeral_credentials, require_isolated_database  # noqa: E402  (4N.38 CRED-01)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [replay] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("wazuh.replay")

DEFAULT_ARCHIVE = ROOT / "data" / "demo-alerts-20261111-001426.tar.gz"
DEFAULT_JSONL = ROOT / "data" / "replay" / "wazuh_demo_20261111" / "alerts.jsonl"


def ensure_dataset_extracted(jsonl_path: Path, archive_path: Path) -> Path:
    """Ensures the JSONL dataset is available, extracting from tar.gz if necessary."""
    if jsonl_path.exists():
        return jsonl_path
    if not archive_path.exists():
        raise FileNotFoundError(f"Neither JSONL file ({jsonl_path}) nor archive ({archive_path}) found.")
    logger.info("Extracting archive %s to %s...", archive_path, jsonl_path.parent)
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as tar:
        for m in tar.getmembers():
            parts = Path(m.name).parts
            if len(parts) > 1 and parts[-1] == "alerts.jsonl":
                with tar.extractfile(m) as src, open(jsonl_path, "wb") as dst:
                    dst.write(src.read())
                break
    if not jsonl_path.exists():
        raise RuntimeError("Failed to extract alerts.jsonl from archive")
    return jsonl_path


def load_raw_dataset(path: Path, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    records = []
    with open(path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                records.append(rec)
                if limit and len(records) >= limit:
                    break
            except Exception as exc:
                logger.error("Line %d JSON decode error: %s", line_num, exc)
    return records


def execute_dry_run(records: List[Dict[str, Any]], run_id: str) -> None:
    """Executes a non-destructive dry-run validation without sending network or DB requests."""
    print("=" * 80)
    print("WAZUH ALERT REPLAY: DRY-RUN VALIDATION MODE")
    print(f"Replay Run ID: {run_id} | Total Records Loaded: {len(records)}")
    print("=" * 80)

    gt_counts = {"true_positive": 0, "benign": 0, "unknown": 0}
    scenarios = {}
    rules = {}
    isolation_passed = True

    for i, raw in enumerate(records, 1):
        operational, sidecar = split_ground_truth(raw)
        try:
            assert_ground_truth_isolation(operational, f"Record #{i}")
        except AssertionError as exc:
            logger.error("Isolation assertion failed on record %d: %s", i, exc)
            isolation_passed = False

        if sidecar:
            gt_counts[sidecar.label] = gt_counts.get(sidecar.label, 0) + 1
            scenarios[sidecar.scenario] = scenarios.get(sidecar.scenario, 0) + 1

        rid = str(operational.get("rule", {}).get("id") or "unknown")
        rules[rid] = rules.get(rid, 0) + 1

    print(f"\n[Validation 1] Ground-Truth Isolation Check: {'PASSED (Zero Leaks)' if isolation_passed else 'FAILED'}")
    print(f"[Validation 2] Label Distribution: {gt_counts}")
    print(f"[Validation 3] Scenarios: {scenarios}")
    print(f"[Validation 4] Distinct Rule IDs: {len(rules)}")
    print(f"[Validation 5] Database State: UNTOUCHED (Dry-Run Mode)")
    print("\nDry-run complete. To execute actual staging replay, use:")
    print("  python scripts/replay_wazuh_alerts.py --staging --no-dry-run --evaluate\n")


def execute_staging_replay(
    records: List[Dict[str, Any]],
    run_id: str,
    eps: float = 10.0,
    delay_s: Optional[float] = None,
    evaluate: bool = True,
    output_path: Optional[Path] = None,
    force_eval: bool = True,
) -> DetectionMetrics:
    """
    Executes actual end-to-end replay into PostgreSQL durable queue and dedicated worker.
    """
    print("=" * 80)
    print("WAZUH ALERT REPLAY: STAGING REPLAY EXECUTION")
    print(f"Replay Run ID: {run_id} | Total Events to Replay: {len(records)} | Target EPS: {eps}")
    print("=" * 80)

    # Reset stateful correlation tracking for fresh replay evaluation
    from soar.correlation import brute_force_correlator
    brute_force_correlator.reset()

    # 1. Setup Staging Auth & Users
    # 4N.38 CRED-01: only on an isolated database, with a per-run random identity (no published password).
    require_isolated_database("replay_wazuh_alerts --execute")
    senior_user, senior_password = ephemeral_credentials("replay_senior")
    bootstrap_iam()
    with get_iam_db() as db:
        try:
            RBACService.create_user(
                db,
                username=senior_user,
                email=f"{senior_user}@example.invalid",
                password=senior_password,
                display_name="Senior Analyst",
                role_names=["TIER2_SENIOR_ANALYST", "SUPER_ADMIN"],
                must_change_password=False,
            )
        except Exception:
            pass

    client = TestClient(app)
    r_auth = client.post("/api/v1/auth/login", json={"username": senior_user, "password": senior_password})
    assert r_auth.status_code == 200, f"Login failed: {r_auth.text}"
    token = r_auth.json()["token"]
    headers = {"Authorization": f"Bearer {token}", "X-SOC-Delivery": "async"}

    worker = SoarEventWorker(worker_id=f"worker-{run_id}", lease_seconds=60, force_process=force_eval)
    delay_between_events = delay_s if delay_s is not None else (1.0 / max(0.1, eps))

    processed_items = []
    submitted_count = len(records)
    registry = evaluation_ground_truth_registry

    print(f"\n{'#':<3} | {'Alert ID':<18} | {'Rule ID':<8} | {'GT Label':<14} | {'Ingress ID':<20} | {'Status':<16} | {'Proc ms':<8}")
    print("-" * 95)

    for idx, raw in enumerate(records, 1):
        operational, sidecar = split_ground_truth(raw, dataset_id="wazuh_demo_20261111")
        assert_ground_truth_isolation(operational)

        if sidecar:
            registry.register(sidecar, run_id=run_id)

        aid = str(operational.get("id") or operational.get("alert_id") or operational.get("event_id") or f"evt-{idx}")
        rid = str(operational.get("rule", {}).get("id") or "unknown")
        gt_lbl = sidecar.label if sidecar else "n/a"

        # Step 1: Submit to Ingestion API (Async Webhook)
        t_sub_start = time.perf_counter()
        r_ingest = client.post("/api/webhook/wazuh", json=operational, headers=headers)
        if r_ingest.status_code not in (200, 202):
            logger.error("Ingestion rejected event %s: %s", aid, r_ingest.text)
            continue
        ingest_data = r_ingest.json()
        ingress_id = ingest_data.get("ingress_id", "")

        proc_status = "CLAIM_FAILED"
        proc_ms = 0.0
        rec_data = {}
        rag_mode = "UNKNOWN"
        ai_mode = "UNKNOWN"

        if r_ingest.status_code == 200:
            if force_eval:
                t_work_start = time.perf_counter()
                orch_res = worker.orchestrator.process_raw_alert(operational, "wazuh", False, force=True)
                proc_ms = round((time.perf_counter() - t_work_start) * 1000.0, 2)
                proc_status = "PROCESSED"
                rec_data = orch_res.recommendation or {}
                pb = rec_data.get("recommended_playbook") or {}
                rag_mode = rec_data.get("rag_mode") or pb.get("rag_mode", "UNKNOWN")
                ai_mode = rec_data.get("ai_mode") or pb.get("ai_mode", "UNKNOWN")
            else:
                proc_status = "DUPLICATE"
                from soar.recommendation.store import recommendation_store as store
                existing = store.get_by_alert_id(aid)
                if existing:
                    rec_data = existing
                    pb = rec_data.get("recommended_playbook") or {}
                    rag_mode = rec_data.get("rag_mode") or pb.get("rag_mode", "UNKNOWN")
                    ai_mode = rec_data.get("ai_mode") or pb.get("ai_mode", "UNKNOWN")
        else:
            # Step 2: Dedicated Worker Claims and Investigates
            claimed = durable_queue.claim_next(worker_id=worker.worker_id, lease_seconds=30)
            if claimed and claimed.ingress_id == ingress_id:
                t_work_start = time.perf_counter()
                ok, res, err = worker.process_claimed_item(claimed)
                proc_ms = round((time.perf_counter() - t_work_start) * 1000.0, 2)
                if ok and res:
                    proc_status = res.status
                    rec_data = res.recommendation or {}
                    pb = rec_data.get("recommended_playbook") or {}
                    rag_mode = rec_data.get("rag_mode") or pb.get("rag_mode", "UNKNOWN")
                    ai_mode = rec_data.get("ai_mode") or pb.get("ai_mode", "UNKNOWN")
                else:
                    proc_status = f"FAILED: {err}"

        processed_items.append({
            "alert_id": aid,
            "ingress_id": ingress_id,
            "rule_id": rid,
            "rule_level": operational.get("rule", {}).get("level", 0),
            "status": proc_status,
            "recommendation": rec_data,
            "latency_ms": proc_ms,
            "rag_mode": rag_mode,
            "ai_mode": ai_mode,
        })

        print(f"{idx:<3} | {aid:<18} | {rid:<8} | {gt_lbl:<14} | {ingress_id:<20} | {proc_status:<16} | {proc_ms:<8.1f}")
        time.sleep(delay_between_events)

    print("-" * 95)
    print(f"Replay Execution Completed: {len(processed_items)}/{submitted_count} events processed.\n")

    # Step 3: Compute Detection & Evaluation Metrics
    evaluator = DetectionEvaluator(registry)
    metrics = evaluator.evaluate(run_id, processed_items, submitted_count)

    print("=" * 80)
    print(f"DETECTION & ACCURACY EVALUATION RESULTS (RUN ID: {run_id})")
    print("=" * 80)
    print(f"{'Metric':<30} | {'Value':<20} | {'Interpretation':<25}")
    print("-" * 80)
    print(f"{'Total Evaluated Events':<30} | {metrics.total_events:<20} | Full Wazuh test dataset")
    print(f"{'True Positives (TP)':<30} | {metrics.true_positives:<20} | Correctly flagged attacks")
    print(f"{'False Positives (FP)':<30} | {metrics.false_positives:<20} | Benign events marked as attack")
    print(f"{'True Negatives (TN)':<30} | {metrics.true_negatives:<20} | Correctly identified benign")
    print(f"{'False Negatives (FN)':<30} | {metrics.false_negatives:<20} | Missed malicious events")
    print("-" * 80)
    print(f"{'Precision':<30} | {metrics.precision}%{'':<14} | TP / (TP + FP)")
    print(f"{'Recall (Sensitivity)':<30} | {metrics.recall}%{'':<14} | TP / (TP + FN)")
    print(f"{'F1-Score':<30} | {metrics.f1_score}%{'':<14} | Harmonic mean of P & R")
    print(f"{'Accuracy':<30} | {metrics.accuracy}%{'':<14} | (TP + TN) / Total")
    print(f"{'False Positive Rate (FPR)':<30} | {metrics.false_positive_rate}%{'':<14} | FP / (FP + TN)")
    print(f"{'False Negative Rate (FNR)':<30} | {metrics.false_negative_rate}%{'':<14} | FN / (TP + FN)")
    print("-" * 80)
    print(f"{'Ingestion Success Rate':<30} | {metrics.ingestion_success_rate}%{'':<14} | API acceptance rate")
    print(f"{'Worker Completion Rate':<30} | {metrics.worker_completion_rate}%{'':<14} | Background worker execution")
    print(f"{'Processing Latency (p50)':<30} | {metrics.latency_p50_ms} ms{'':<13} | Median event investigation")
    print(f"{'Processing Latency (p95)':<30} | {metrics.latency_p95_ms} ms{'':<13} | 95th percentile latency")
    print("=" * 80)

    # Print Incident-level correlation
    print("\nINCIDENT-LEVEL CORRELATION & CAMPAIGN RECOGNITION:")
    for scen, info in metrics.incident_level_summary.items():
        print(f"  * Campaign [{scen}]: {info['flagged_malicious_count']}/{info['total_events']} events flagged -> Status: {info['incident_detection']}")

    if metrics.false_positive_samples:
        print(f"\nFALSE POSITIVE SAMPLES ({len(metrics.false_positive_samples)} items):")
        for fp in metrics.false_positive_samples[:3]:
            print(f"  - Event {fp['event_id']} (Rule {fp['rule_id']}, Level {fp['wazuh_level']}): {fp['reason']}")

    if output_path is None:
        out_dir = ROOT / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        output_path = out_dir / f"wazuh_replay_evaluation_{run_id}.json"

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(metrics.to_dict(), f, indent=2)
    print(f"\nEvaluation metrics successfully saved to {output_path}")

    return metrics


def main():
    parser = argparse.ArgumentParser(description="Wazuh Realistic Alert Replay & Detection Evaluation Engine")
    parser.add_argument("--dataset", type=str, default=str(DEFAULT_JSONL), help="Path to alerts.jsonl or tar.gz archive")
    parser.add_argument("--dry-run", dest="dry_run", action="store_true", default=True, help="Execute dry-run without modifying state (DEFAULT)")
    parser.add_argument("--no-dry-run", dest="dry_run", action="store_false", help="Disable dry-run mode and execute actual replay")
    parser.add_argument("--staging", action="store_true", help="Explicit confirmation to execute against staging environment")
    parser.add_argument("--run-id", type=str, default=None, help="Custom replay run identifier")
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of events to replay")
    parser.add_argument("--eps", type=float, default=10.0, help="Target ingestion rate (Events Per Second)")
    parser.add_argument("--delay", type=float, default=None, help="Custom delay in seconds between events")
    parser.add_argument("--evaluate", action="store_true", default=True, help="Compute detection accuracy metrics after replay")
    parser.add_argument("--force-eval", dest="force_eval", action="store_true", default=True, help="Force re-evaluation of detection logic even for duplicate alert IDs (DEFAULT)")
    parser.add_argument("--no-force-eval", dest="force_eval", action="store_false", help="Disable force re-evaluation and use existing database records")
    parser.add_argument("--output", type=str, default=None, help="Path to export evaluation metrics JSON")

    args = parser.parse_args()

    run_id = args.run_id or f"replay-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    dataset_path = Path(args.dataset)
    if dataset_path.name.endswith(".tar.gz"):
        dataset_path = ensure_dataset_extracted(DEFAULT_JSONL, dataset_path)
    elif not dataset_path.exists():
        dataset_path = ensure_dataset_extracted(DEFAULT_JSONL, DEFAULT_ARCHIVE)

    records = load_raw_dataset(dataset_path, limit=args.limit)
    if not records:
        logger.error("No valid alert records loaded from %s", dataset_path)
        sys.exit(1)

    if args.dry_run:
        execute_dry_run(records, run_id)
        return

    # Guard: Require explicit staging flag
    staging_enabled = args.staging or os.getenv("SOAR_REPLAY_STAGING", "").lower() in ("1", "true", "yes")
    if not staging_enabled:
        print("\n[SECURITY BLOCKER] Staging environment confirmation required!")
        print("To prevent accidental writes to production or development databases,")
        print("actual replay requires explicit confirmation via:")
        print("  python scripts/replay_wazuh_alerts.py --staging --no-dry-run\n")
        sys.exit(1)

    out_file = Path(args.output) if args.output else None
    execute_staging_replay(
        records=records,
        run_id=run_id,
        eps=args.eps,
        delay_s=args.delay,
        evaluate=args.evaluate,
        output_path=out_file,
        force_eval=args.force_eval,
    )


if __name__ == "__main__":
    main()
