import sys
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from soar.iam.db import engine
import sqlalchemy as sa
import json

with engine.connect() as conn:
    print("=== SOAR_ALERTS COLUMNS ===")
    cols = conn.execute(sa.text("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'soar_alerts' ORDER BY ordinal_position")).fetchall()
    for c in cols:
        print(f"  {c[0]} ({c[1]})")

    print("\n=== PLAYBOOK VERSIONS ===")
    v_rows = conn.execute(sa.text("SELECT playbook_id, version, release_status, test_status FROM soar_playbook_versions")).fetchall()
    for vr in v_rows:
        print(f"  {vr[0]} v{vr[1]}: release={vr[2]}, test={vr[3]}")

    print("\n=== KNOWLEDGE SOURCES ===")
    k_rows = conn.execute(sa.text("SELECT soar_knowledge_sources.id, name, source_type, soar_knowledge_sources.status, record_count FROM soar_knowledge_sources LEFT JOIN soar_knowledge_releases ON soar_knowledge_sources.id = soar_knowledge_releases.source_id")).fetchall()
    for kr in k_rows:
        print(f"  {kr[0]} ({kr[1]}, type={kr[2]}): status={kr[3]}, records={kr[4]}")
