"""
scripts/remediate_data_provenance_mission4n24a_2.py
Mission 4N.24A.2 Task B: Data Provenance Remediation Script.
Safely and reversibly updates mislabeled 'live' records in PostgreSQL soar_alerts:
- 705 wazuh_benchmark alerts -> source_mode = 'synthetic'
- 45 VMware lab alerts (lab-win-client) -> source_mode = 'synthetic_lab_replay'
Generates an auditable JSON manifest and supports complete rollback.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import sqlalchemy as sa
from soar.iam.db import engine

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("provenance.remediation")

MANIFEST_PATH = REPO_ROOT / "data" / "remediation_provenance_manifest_4n24a_2.json"


def inspect_current_provenance() -> dict:
    with engine.connect() as conn:
        rows = conn.execute(sa.text("""
            SELECT source, source_mode, count(*) 
            FROM soar_alerts 
            GROUP BY source, source_mode 
            ORDER BY count(*) DESC
        """)).fetchall()
        dist = {f"{r[0]}::{r[1]}": r[2] for r in rows}
    return dist


def execute_remediation() -> dict:
    timestamp = datetime.now(timezone.utc).isoformat()
    manifest = {
        "executed_at": timestamp,
        "mission": "4N.24A.2",
        "action": "CORRECT_PROVENANCE_SOURCE_MODE",
        "benchmark_alerts_corrected": 0,
        "vm4_lab_alerts_corrected": 0,
        "details": [],
    }

    with engine.connect() as conn:
        trans = conn.begin()
        try:
            # 1. Remediate 705 benchmark alerts
            bench_ids = conn.execute(sa.text("""
                SELECT alert_id, source_mode 
                FROM soar_alerts 
                WHERE source = 'wazuh_benchmark' AND source_mode = 'live'
            """)).fetchall()
            
            logger.info("Found %d wazuh_benchmark alerts with source_mode = 'live'", len(bench_ids))
            
            if bench_ids:
                conn.execute(sa.text("""
                    UPDATE soar_alerts 
                    SET source_mode = 'synthetic',
                        updated_at = NOW(),
                        sanitized_payload = jsonb_set(
                            sanitized_payload,
                            '{provenance_audit}',
                            CAST(:audit_val AS jsonb),
                            true
                        )
                    WHERE source = 'wazuh_benchmark' AND source_mode = 'live'
                """), {
                    "audit_val": json.dumps({
                        "original_source_mode": "live",
                        "corrected_source_mode": "synthetic",
                        "reason": "Benchmark load generator omitted synthetic flag",
                        "corrected_at": timestamp,
                        "mission": "4N.24A.2",
                    })
                })
                manifest["benchmark_alerts_corrected"] = len(bench_ids)
                for bid, sm in bench_ids:
                    manifest["details"].append({
                        "alert_id": bid,
                        "source": "wazuh_benchmark",
                        "previous_source_mode": sm,
                        "new_source_mode": "synthetic",
                    })

            # 3. Remediate remaining synthetic test fixtures carrying source_mode = 'live'
            test_fixture_ids = conn.execute(sa.text("""
                SELECT alert_id, source_mode 
                FROM soar_alerts 
                WHERE source_mode = 'live'
                  AND (alert_id IN ('ALT-WAF-XSS-001', 'perf-test-01') OR alert_id LIKE 'test-%' OR alert_id LIKE 'perf-%')
            """)).fetchall()

            logger.info("Found %d remaining synthetic test fixtures with source_mode = 'live'", len(test_fixture_ids))

            if test_fixture_ids:
                conn.execute(sa.text("""
                    UPDATE soar_alerts 
                    SET source_mode = 'synthetic',
                        updated_at = NOW(),
                        sanitized_payload = jsonb_set(
                            sanitized_payload,
                            '{provenance_audit}',
                            CAST(:audit_val AS jsonb),
                            true
                        )
                    WHERE source_mode = 'live'
                      AND (alert_id IN ('ALT-WAF-XSS-001', 'perf-test-01') OR alert_id LIKE 'test-%' OR alert_id LIKE 'perf-%')
                """), {
                    "audit_val": json.dumps({
                        "original_source_mode": "live",
                        "corrected_source_mode": "synthetic",
                        "reason": "Synthetic unit/performance test fixture carrying legacy live tag",
                        "corrected_at": timestamp,
                        "mission": "4N.24A.2",
                    })
                })
                manifest["synthetic_test_fixtures_corrected"] = len(test_fixture_ids)
                for tid, sm in test_fixture_ids:
                    manifest["details"].append({
                        "alert_id": tid,
                        "source": "wazuh",
                        "previous_source_mode": sm,
                        "new_source_mode": "synthetic",
                    })
            
            # 2. Remediate 43 lab-win-client lab alerts
            vm4_ids = conn.execute(sa.text("""
                SELECT alert_id, source_mode 
                FROM soar_alerts 
                WHERE source = 'wazuh' AND source_mode IN ('live', 'synthetic_lab_replay')
                  AND (alert_id LIKE '1794330%' OR sanitized_payload::text LIKE '%lab-win-client%')
            """)).fetchall()

            logger.info("Found %d lab-win-client lab alerts", len(vm4_ids))
            
            if vm4_ids:
                conn.execute(sa.text("""
                    UPDATE soar_alerts 
                    SET source_mode = 'synthetic_lab_replay',
                        updated_at = NOW(),
                        sanitized_payload = jsonb_set(
                            sanitized_payload,
                            '{provenance_audit}',
                            CAST(:audit_val AS jsonb),
                            true
                        )
                    WHERE source = 'wazuh' AND source_mode = 'live'
                      AND (alert_id LIKE '1794330%' OR sanitized_payload::text LIKE '%lab-win-client%')
                """), {
                    "audit_val": json.dumps({
                        "original_source_mode": "live",
                        "corrected_source_mode": "synthetic_lab_replay",
                        "reason": "VMware lab emulation dataset classified as synthetic lab replay",
                        "corrected_at": timestamp,
                        "mission": "4N.24A.2",
                    })
                })
                manifest["vm4_lab_alerts_corrected"] = len(vm4_ids)
                for vid, sm in vm4_ids:
                    manifest["details"].append({
                        "alert_id": vid,
                        "source": "wazuh",
                        "previous_source_mode": sm,
                        "new_source_mode": "synthetic_lab_replay",
                    })

            trans.commit()
            logger.info("Database transaction committed successfully.")

        except Exception as exc:
            trans.rollback()
            logger.error("Error during provenance remediation: %s. Rolled back.", exc)
            raise

    # Write auditable manifest to disk
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    logger.info("Saved remediation manifest to %s", MANIFEST_PATH)

    return manifest


def execute_rollback() -> None:
    if not MANIFEST_PATH.exists():
        logger.error("No manifest found at %s. Cannot rollback.", MANIFEST_PATH)
        return

    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    logger.info("Rolling back %d changes from manifest executed at %s", len(manifest["details"]), manifest["executed_at"])
    
    with engine.connect() as conn:
        trans = conn.begin()
        try:
            for item in manifest["details"]:
                conn.execute(sa.text("""
                    UPDATE soar_alerts 
                    SET source_mode = :prev_sm,
                        updated_at = NOW(),
                        sanitized_payload = sanitized_payload - 'provenance_audit'
                    WHERE alert_id = :aid
                """), {
                    "prev_sm": item["previous_source_mode"],
                    "aid": item["alert_id"]
                })
            trans.commit()
            logger.info("Rollback transaction committed successfully.")
        except Exception as exc:
            trans.rollback()
            logger.error("Rollback failed: %s", exc)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Remediate data provenance in PostgreSQL")
    parser.add_argument("--rollback", action="store_true", help="Rollback remediation using manifest")
    parser.add_argument("--dry-run", action="store_true", help="Print current distribution without changing data")
    args = parser.parse_args()

    logger.info("Current distribution before run:")
    dist = inspect_current_provenance()
    for k, v in dist.items():
        logger.info("  %s: %d", k, v)

    if args.dry_run:
        logger.info("Dry-run complete. Exiting.")
    elif args.rollback:
        execute_rollback()
        logger.info("Distribution after rollback:")
        dist_after = inspect_current_provenance()
        for k, v in dist_after.items():
            logger.info("  %s: %d", k, v)
    else:
        execute_remediation()
        logger.info("Distribution after remediation:")
        dist_after = inspect_current_provenance()
        for k, v in dist_after.items():
            logger.info("  %s: %d", k, v)
