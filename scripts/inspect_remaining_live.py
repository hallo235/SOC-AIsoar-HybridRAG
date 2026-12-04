import sys
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import json
from soar.iam.db import engine
import sqlalchemy as sa

with engine.connect() as conn:
    rows = conn.execute(sa.text("SELECT alert_id, source, source_mode, sanitized_payload FROM soar_alerts WHERE source_mode = 'live'")).fetchall()
    print(f"Found {len(rows)} alerts with source_mode = 'live':")
    for r in rows:
        print("\nAlert ID:", r[0])
        print("Source:", r[1])
        print("Payload:", json.dumps(r[3], indent=2))
