import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soar.iam.db import engine
import sqlalchemy as sa

with engine.connect() as conn:
    res = conn.execute(sa.text("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name"))
    tables = [r[0] for r in res]
    print(f"Total PostgreSQL Tables: {len(tables)}")
    for t in tables:
        print(f"  Table: {t}")

    res_v = conn.execute(sa.text("SELECT version_num FROM alembic_version"))
    versions = [r[0] for r in res_v]
    print(f"Alembic Versions in DB: {versions}")
    print(f"Engine Dialect: {engine.dialect.name}")
    print(f"Pool Status: {engine.pool.status()}")
