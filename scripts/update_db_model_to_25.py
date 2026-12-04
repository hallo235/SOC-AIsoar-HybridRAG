import sys
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import json
from datetime import datetime, timezone
from soar.iam.db import engine
import sqlalchemy as sa

def main():
    # Gemini model migration (2026-11-26): this historical script writes RETIRED model IDs (404 for this project's
    # key). It is kept for audit history only and refuses to run. Model routing now lives in soar/gemini_models.py.
    raise SystemExit("Refused: retired by the Gemini model migration (writes retired model IDs). "
                     "See reports/gemini-model-migration/MIGRATION_REPORT.md.")
    with engine.connect() as conn:
        row = conn.execute(sa.text("SELECT key, value FROM soar_system_settings WHERE key = 'soar_global_config'")).fetchone()
        if row:
            print("Current soar_global_config in DB:", row[1])
            val = row[1] if isinstance(row[1], dict) else json.loads(row[1])
            if "agent" in val:
                val["agent"]["model"] = "models/gemini-2.5-flash"
                val["agent"]["fallback_model"] = "models/gemini-2.5-flash-lite"
            val["remediated_at"] = datetime.now(timezone.utc).isoformat()
            val["remediated_by"] = "Mission_4N.24A.2_Agent"
            
            conn.execute(
                sa.text("UPDATE soar_system_settings SET value = :v, updated_at = NOW() WHERE key = 'soar_global_config'"),
                {"v": json.dumps(val)}
            )
            conn.commit()
            print("Successfully updated soar_global_config in PostgreSQL!")

        updated = conn.execute(sa.text("SELECT key, value FROM soar_system_settings WHERE key = 'soar_global_config'")).fetchone()
        print("Verified setting in DB:", updated[1])

if __name__ == "__main__":
    main()
