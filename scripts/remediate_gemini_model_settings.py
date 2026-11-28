"""
scripts/remediate_gemini_model_settings.py
Mission 4N.24A.1: Update obsolete model identifiers in soar_system_settings
from models/gemini-3.5-flash to models/gemini-2.0-flash and models/gemini-2.0-flash-lite.
"""

import sys
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from soar.iam.db import engine
import sqlalchemy as sa
import json

def remediate():
    # Gemini model migration (2026-11-26): this historical script writes RETIRED model IDs (404 for this project's
    # key). It is kept for audit history only and refuses to run. Model routing now lives in soar/gemini_models.py.
    raise SystemExit("Refused: retired by the Gemini model migration (writes retired model IDs). "
                     "See reports/gemini-model-migration/MIGRATION_REPORT.md.")
    with engine.begin() as conn:
        row = conn.execute(sa.text("SELECT value FROM soar_system_settings WHERE key = 'soar_global_config'")).scalar()
        if row:
            cfg = row if isinstance(row, dict) else json.loads(row)
            old_model = cfg.get("agent", {}).get("model")
            old_fallback = cfg.get("agent", {}).get("fallback_model")
            print(f"Current soar_system_settings agent.model: {old_model}, fallback: {old_fallback}")
            cfg["agent"]["model"] = "models/gemini-2.0-flash"
            cfg["agent"]["fallback_model"] = "models/gemini-2.0-flash-lite"
            conn.execute(
                sa.text("UPDATE soar_system_settings SET value = :val, updated_at = NOW() WHERE key = 'soar_global_config'"),
                {"val": json.dumps(cfg)}
            )
            print("Successfully updated soar_system_settings to official Gemini 2.0 models!")

if __name__ == "__main__":
    remediate()
