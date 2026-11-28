"""
scripts/audit_postgres_provenance_deep.py
Mission 4N.24A.1: Deep inspection of PostgreSQL data provenance, relationship integrity,
orphans, duplicates, and model configuration in database settings.
"""

import sys
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from soar.iam.db import engine
import sqlalchemy as sa
import json

def main():
    print("=" * 80)
    print("POSTGRESQL DEEP DATA PROVENANCE & SETTINGS INSPECTION")
    print("=" * 80)

    with engine.connect() as conn:
        # 1. Inspect soar_system_settings structure & content
        cols = conn.execute(sa.text(
            "SELECT column_name, data_type FROM information_schema.columns "
            "WHERE table_name = 'soar_system_settings' ORDER BY ordinal_position"
        )).fetchall()
        print("\n[soar_system_settings Columns]:")
        for c in cols:
            print(f"  {c[0]} ({c[1]})")

        rows = conn.execute(sa.text("SELECT * FROM soar_system_settings")).mappings().fetchall()
        print(f"\n[soar_system_settings Content] ({len(rows)} rows):")
        for r in rows:
            print(" ", dict(r))

        # 2. Inspect soar_alerts provenance and timestamps
        print("\n" + "=" * 80)
        print("INSPECTING 1,949 ALERTS & CASES PROVENANCE")
        print("=" * 80)

        alert_sources = conn.execute(sa.text(
            "SELECT source, COUNT(*) as cnt FROM soar_alerts GROUP BY source ORDER BY cnt DESC"
        )).fetchall()
        print("\n[Alerts by Source]:")
        for s in alert_sources:
            print(f"  Source: '{s[0]}' -> {s[1]} rows")

        alert_sevs = conn.execute(sa.text(
            "SELECT severity, COUNT(*) as cnt FROM soar_alerts GROUP BY severity ORDER BY cnt DESC"
        )).fetchall()
        print("\n[Alerts by Severity]:")
        for s in alert_sevs:
            print(f"  Severity: '{s[0]}' -> {s[1]} rows")

        # Inspect soar_alerts columns
        alert_cols = conn.execute(sa.text(
            "SELECT column_name, data_type FROM information_schema.columns "
            "WHERE table_name = 'soar_alerts' ORDER BY ordinal_position"
        )).fetchall()
        print("\n[soar_alerts Columns]:")
        for c in alert_cols:
            print(f"  {c[0]} ({c[1]})")

        time_range = conn.execute(sa.text(
            "SELECT MIN(occurred_at), MAX(occurred_at), MIN(received_at), MAX(received_at) FROM soar_alerts"
        )).fetchone()
        print("\n[Alerts Timestamp Range]:")
        print(f"  Min Occurred At: {time_range[0]}")
        print(f"  Max Occurred At: {time_range[1]}")
        print(f"  Min Received At: {time_range[2]}")
        print(f"  Max Received At: {time_range[3]}")

        # Check source_mode distribution
        modes = conn.execute(sa.text(
            "SELECT source_mode, COUNT(*) FROM soar_alerts GROUP BY source_mode"
        )).fetchall()
        print("\n[Alerts source_mode distribution]:")
        for m in modes:
            print(f"  source_mode: '{m[0]}' -> {m[1]} rows")

        # Check raw_event structure and provenance clues
        sample_raw = conn.execute(sa.text(
            "SELECT alert_id, source, source_mode, sanitized_payload FROM soar_alerts LIMIT 5"
        )).fetchall()
        print("\n[Sample Alert Raw Events & Metadata]:")
        for s in sample_raw:
            raw_str = json.dumps(s[3]) if isinstance(s[3], dict) else str(s[3])
            print(f"  Alert ID: {s[0]} | Source: {s[1]} | Mode: {s[2]} | Payload snippet: {raw_str[:120]}...")

        # Helper to get columns
        def get_cols(tbl):
            return [r[0] for r in conn.execute(sa.text(
                f"SELECT column_name FROM information_schema.columns WHERE table_name = '{tbl}' ORDER BY ordinal_position"
            )).fetchall()]

        print("\n[Table Columns Overview]:")
        for tbl in ['soar_cases', 'soar_case_tasks', 'soar_recommendations', 'soar_approvals']:
            print(f"  {tbl}: {get_cols(tbl)}")
        dup_fingerprints = conn.execute(sa.text(
            "SELECT fingerprint, COUNT(*) as cnt FROM soar_alerts "
            "WHERE fingerprint IS NOT NULL GROUP BY fingerprint HAVING COUNT(*) > 1"
        )).fetchall()
        print(f"\n[Duplicate Fingerprints in soar_alerts]: {len(dup_fingerprints)}")

        # 4. Check case to alert relationship & orphans
        case_orphans = conn.execute(sa.text(
            "SELECT c.case_id, c.alert_id FROM soar_cases c "
            "LEFT JOIN soar_alerts a ON c.alert_id = a.alert_id "
            "WHERE a.alert_id IS NULL"
        )).fetchall()
        print(f"\n[Orphaned Cases (Missing Alert)]: {len(case_orphans)}")

        # Check task to case relationship & orphans
        task_orphans = conn.execute(sa.text(
            "SELECT t.id, t.case_id FROM soar_case_tasks t "
            "LEFT JOIN soar_cases c ON t.case_id = c.case_id "
            "WHERE c.case_id IS NULL"
        )).fetchall()
        print(f"[Orphaned Tasks (Missing Case)]: {len(task_orphans)}")

        # Check recommendation to case/alert relationship
        rec_orphans = conn.execute(sa.text(
            "SELECT r.recommendation_id, r.alert_id FROM soar_recommendations r "
            "LEFT JOIN soar_alerts a ON r.alert_id = a.alert_id "
            "WHERE a.alert_id IS NULL"
        )).fetchall()
        print(f"[Orphaned Recommendations (Missing Alert)]: {len(rec_orphans)}")

        # Check approval to alert relationship
        app_orphans = conn.execute(sa.text(
            "SELECT ap.approval_id, ap.alert_id FROM soar_approvals ap "
            "LEFT JOIN soar_alerts a ON ap.alert_id = a.alert_id "
            "WHERE a.alert_id IS NULL"
        )).fetchall()
        print(f"[Orphaned Approvals (Missing Alert)]: {len(app_orphans)}")

        # Check approvals executed status invariant
        app_exec_counts = conn.execute(sa.text(
            "SELECT executed, COUNT(*) FROM soar_approvals GROUP BY executed"
        )).fetchall()
        print(f"\n[soar_approvals 'executed' invariant status]:")
        for ec in app_exec_counts:
            print(f"  executed = {ec[0]}: {ec[1]} records")

        # Deep dive into source_mode = 'live' vs 'simulation' vs 'dataset_replay'
        print("\n" + "=" * 80)
        print("SOURCE_MODE FORENSIC BREAKDOWN")
        print("=" * 80)
        for sm in ['live', 'simulation', 'dataset_replay']:
            cnt_sm = conn.execute(sa.text(f"SELECT COUNT(*) FROM soar_alerts WHERE source_mode = '{sm}'")).scalar()
            rows_sm = conn.execute(sa.text(
                f"SELECT alert_id, source, sanitized_payload FROM soar_alerts WHERE source_mode = '{sm}' LIMIT 3"
            )).fetchall()
            print(f"\n[Samples for source_mode = '{sm}']: Total count: {cnt_sm}")
            for r in rows_sm:
                payload = r[2] if isinstance(r[2], dict) else {}
                rule_id = payload.get("rule", {}).get("id") or payload.get("rule_id")
                agent = payload.get("agent", {})
                host = payload.get("host") or agent.get("name")
                desc = payload.get("rule", {}).get("description") or payload.get("description") or payload.get("summary")
                print(f"  Alert ID: {r[0]} | Source: {r[1]} | Host: {host} | Rule: {rule_id} | Desc: {desc}")

        # Check if the 705 wazuh_benchmark alerts are synthetic
        bench_count = conn.execute(sa.text(
            "SELECT COUNT(*) FROM soar_alerts WHERE source = 'wazuh_benchmark'"
        )).scalar()
        print(f"\n[wazuh_benchmark alerts]: {bench_count} rows")
        sample_bench = conn.execute(sa.text(
            "SELECT alert_id, source_mode, sanitized_payload FROM soar_alerts WHERE source = 'wazuh_benchmark' LIMIT 2"
        )).fetchall()
        for b in sample_bench:
            print("  Benchmark sample:", b[0], b[1], str(b[2])[:150])

if __name__ == "__main__":
    main()
