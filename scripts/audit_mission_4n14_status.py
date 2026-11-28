import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soar.iam.db import engine
import sqlalchemy as sa

def check_postgres():
    print("=== POSTGRESQL TABLES & ROW COUNTS ===")
    with engine.connect() as conn:
        res = conn.execute(sa.text("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name"))
        tables = [r[0] for r in res]
        for t in tables:
            cnt = conn.execute(sa.text(f'SELECT count(*) FROM "{t}"')).scalar()
            print(f"  {t}: {cnt} rows")

if __name__ == "__main__":
    check_postgres()
