import sys
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import json
from soar.iam.db import engine
import sqlalchemy as sa

def main():
    with engine.connect() as conn:
        print("=== 1. ALL DISTINCT SOURCES AND SOURCE_MODES IN soar_alerts ===")
        rows = conn.execute(sa.text("""
            SELECT source, source_mode, count(*) 
            FROM soar_alerts 
            GROUP BY source, source_mode 
            ORDER BY count(*) DESC
        """)).fetchall()
        for r in rows:
            print(f"Source: {r[0]:25} | source_mode: {r[1]:15} | count: {r[2]}")

        print("\n=== 2. SEARCH FOR lab-win-client ===")
        vm4_count = conn.execute(sa.text("""
            SELECT count(*) 
            FROM soar_alerts 
            WHERE alert_id LIKE '%lab-win-client%' 
               OR source_alert_id LIKE '%lab-win-client%'
               OR sanitized_payload::text LIKE '%lab-win-client%'
        """)).scalar()
        print("Total alerts mentioning lab-win-client:", vm4_count)

        if vm4_count > 0:
            vm4_samples = conn.execute(sa.text("""
                SELECT alert_id, source, source_alert_id, severity, source_mode, occurred_at, sanitized_payload
                FROM soar_alerts 
                WHERE alert_id LIKE '%lab-win-client%' 
                   OR source_alert_id LIKE '%lab-win-client%'
                   OR sanitized_payload::text LIKE '%lab-win-client%'
                LIMIT 3
            """)).fetchall()
            for s in vm4_samples:
                print("\nSample vm4 alert:")
                print("Alert ID:", s[0])
                print("Source:", s[1])
                print("Source Alert ID:", s[2])
                print("Severity:", s[3])
                print("Source Mode:", s[4])
                print("Occurred At:", s[5])
                print("Payload:", json.dumps(s[6], indent=2, default=str)[:300])

        print("\n=== 3. SEARCH FOR wazuh_benchmark / p1w ===")
        p1w_count = conn.execute(sa.text("""
            SELECT count(*), source, source_mode
            FROM soar_alerts
            WHERE alert_id LIKE 'p1w-%' OR source = 'wazuh_benchmark'
            GROUP BY source, source_mode
        """)).fetchall()
        print("Benchmark count by source and source_mode:", p1w_count)

        sample_p1w = conn.execute(sa.text("""
            SELECT alert_id, source, source_alert_id, severity, source_mode, occurred_at, sanitized_payload
            FROM soar_alerts
            WHERE alert_id LIKE 'p1w-%' OR source = 'wazuh_benchmark'
            LIMIT 2
        """)).fetchall()
        for s in sample_p1w:
            print("\nSample p1w alert:")
            print("Alert ID:", s[0])
            print("Source:", s[1])
            print("Source Alert ID:", s[2])
            print("Source Mode:", s[4])
            print("Payload:", json.dumps(s[6], indent=2, default=str)[:300])

if __name__ == "__main__":
    main()
