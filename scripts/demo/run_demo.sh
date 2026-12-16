#!/usr/bin/env bash
# scripts/demo/run_demo.sh — run the console on http://127.0.0.1:8765 with the FIXED demo accounts (admin, soc1, soc2).
#
#   bash scripts/demo/run_demo.sh [DEMO_DIR]          # default DEMO_DIR: ../soar-demo (next to the repository)
#   bash scripts/demo/run_demo.sh [DEMO_DIR] --seed-only
#
# Everything the demo writes stays in DEMO_DIR (isolated *ephemeral* databases); the real local data
# (data/*.db, chroma_db/), Neo4j, PostgreSQL and Gemini are never used. Passwords: DEMO_DIR/credentials.local.json
# (mode 600, outside git). Data and every action recorded during a demo persist between runs; delete DEMO_DIR to reset.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO_DIR="${1:-${REPO}/../soar-demo}"
mkdir -p "${DEMO_DIR}"
DEMO_DIR="$(cd "${DEMO_DIR}" && pwd)"
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) DM="$(cygpath -m "${DEMO_DIR}")"; PY="${REPO}/.venv/Scripts/python" ;;
                      *) DM="${DEMO_DIR}"; PY="${REPO}/.venv/bin/python" ;; esac

export IAM_DATABASE_URL="sqlite:///${DM}/soar_demo_ephemeral_iam.db"
export SOAR_RECOMMENDATION_DB="${DM}/soar_demo_ephemeral_recommendations.db"
export CHROMA_DB_DIR="${DM}/no-chroma"
# Demo mode: no external services, whatever the developer's .env contains (empty values win over .env).
export NEO4J_URI="" NEO4J_PASSWORD="" NEO4J_USERNAME="" NEO4J_USER="" GOOGLE_API_KEY="" GEMINI_API_KEY=""
export POSTGRES_HOST="" POSTGRES_PORT="" POSTGRES_DB="" POSTGRES_USER="" POSTGRES_PASSWORD=""
export SOAR_ENABLE_LIVE_ENRICHMENT=false SOC_IAM_STRICT=true PYTHONIOENCODING=utf-8 PYTHONUTF8=1
export SOAR_CONSOLE_LIVE_ONLY=false   # LIVE-01: the demo shows its labelled synthetic alerts

cd "${REPO}"
"${PY}" scripts/seed_demo_users.py --credentials "${DM}/credentials.local.json" 2>&1 | grep -v GEMINI_MODEL || true
echo "Fixed accounts: admin / soc1 / soc2 — passwords in ${DM}/credentials.local.json"
[ "${2:-}" = "--seed-only" ] && exit 0
echo "Console: http://127.0.0.1:8765/soc1.html   (Ctrl+C to stop)"
exec "${PY}" -m uvicorn soc_dashboard.server:app --host 127.0.0.1 --port 8765 --log-level warning
