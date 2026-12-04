#!/usr/bin/env bash
# deploy/ubuntu/apply_patch.sh — apply a CODE-ONLY patch (soar/ + soc_dashboard/ + playbooks/) built by scripts/release/build_patch.py
#
#   sudo bash /opt/soc-aisoar/deploy/ubuntu/apply_patch.sh /tmp/soar-patch-<sha12>.tar.gz
#
# Never touches: .env, TLS certificates, nginx, systemd units, .venv, chroma_db, backups, Tailscale, the database.
# Refuses the patch when it needs a schema migration or different Python dependencies (use the full release path).
# Backs up the current code, restarts soar-api + soar-worker, waits for liveness and rolls back automatically on failure.
set -euo pipefail
cd /
APP_DIR="${APP_DIR:-/opt/soc-aisoar}"
SOC_USER="socuser"; SOC_GROUP="socgroup"
TARBALL="${1:-}"
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }
[ -f "${TARBALL}" ] || { echo "Usage: $0 /path/to/soar-patch-<sha12>.tar.gz"; exit 1; }

echo "[1/7] checksum"
SUM="${TARBALL}.sha256"
[ -f "${SUM}" ] || { echo "missing ${SUM}"; exit 1; }
( cd "$(dirname "${TARBALL}")" && sed 's/\r$//' "$(basename "${SUM}")" | sha256sum -c - )

echo "[2/7] extract"
STAGE_ROOT=$(mktemp -d /tmp/soar-patch.XXXXXX)
chmod 755 "${STAGE_ROOT}"   # the import check runs as socuser
trap 'rm -rf "${STAGE_ROOT}"' EXIT
tar xzf "${TARBALL}" -C "${STAGE_ROOT}"
STAGE=$(find "${STAGE_ROOT}" -mindepth 1 -maxdepth 1 -type d -name 'soar-patch-*' | head -1)
[ -n "${STAGE}" ] && [ -f "${STAGE}/PATCH.json" ] || { echo "not a code-only patch archive"; exit 1; }
for entry in "${STAGE}"/*; do
    case "$(basename "${entry}")" in soar|soc_dashboard|playbooks|PATCH.json) ;; *) echo "unexpected entry in patch: ${entry}"; exit 1;; esac
done
manifest() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "${STAGE}/PATCH.json" "$1"; }
P_COMMIT=$(manifest commit); P_HEAD=$(manifest alembic_head); P_REQ=$(manifest requirements_sha256)
echo "patch commit ${P_COMMIT}"

echo "[3/7] compatibility gates (schema + dependencies)"
CUR_HEAD=$(sudo -u "${SOC_USER}" bash -c "cd '${APP_DIR}' && .venv/bin/alembic current 2>/dev/null" | awk '/^[0-9a-f]+/ {print $1; exit}')
CUR_REQ=$(sha256sum "${APP_DIR}/requirements.txt" | cut -d' ' -f1)
if [ "${CUR_HEAD}" != "${P_HEAD}" ]; then
    echo "REFUSED: database is at '${CUR_HEAD}', patch expects '${P_HEAD}'. A migration is needed — use the full release."
    exit 2
fi
if [ "${CUR_REQ}" != "${P_REQ}" ]; then
    echo "REFUSED: requirements.txt differs from the patch build. Dependencies changed — use the full release."
    exit 2
fi
echo "database head ${CUR_HEAD} and requirements match"

echo "[4/7] import check of the patched code (no service touched yet)"
# PATCH-01 (2026-11-30, first real run): the check ran from "/" without the service environment, so the IAM module fell
# back to the relative SQLite path "data/iam.db" and failed with PermissionError on "/data". Importing the server also
# bootstraps IAM, so the check must NOT see the service environment file either (it would write role sync to the production database
# before the patch is accepted). It runs as socuser in its own scratch directory with a cleared environment and
# throw-away SQLite databases; the staged tree has no environment file, so nothing reaches PostgreSQL, Neo4j or Gemini.
CHECK_DIR="${STAGE_ROOT}/import-check"
mkdir -p "${CHECK_DIR}" && chown "${SOC_USER}:${SOC_GROUP}" "${CHECK_DIR}"
( cd "${CHECK_DIR}" && sudo -u "${SOC_USER}" env -i \
    PATH=/usr/local/bin:/usr/bin:/bin HOME="${CHECK_DIR}" LANG=C.UTF-8 PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH="${STAGE}:${APP_DIR}" \
    IAM_DATABASE_URL="sqlite:///${CHECK_DIR}/iam_importcheck_ephemeral.db" \
    SOAR_RECOMMENDATION_DB="${CHECK_DIR}/recommendations_importcheck_ephemeral.db" \
    CHROMA_DB_DIR="${CHECK_DIR}/no-chroma" SOAR_ENABLE_LIVE_ENRICHMENT=false \
    "${APP_DIR}/.venv/bin/python" -c "import soc_dashboard.server, soar.worker" ) >/dev/null 2>"${STAGE_ROOT}/import.err" \
    || { echo "REFUSED: patched code does not import:"; tail -5 "${STAGE_ROOT}/import.err"; exit 3; }

echo "[5/7] backup current code"
TS=$(date -u +%Y%m%dT%H%M%SZ)
BACKUP="/opt/soc-aisoar-code-prepatch-${TS}.tgz"
tar czf "${BACKUP}" -C "${APP_DIR}" soar soc_dashboard $( [ -d "${APP_DIR}/playbooks" ] && echo playbooks ) $( [ -f "${APP_DIR}/PATCH.json" ] && echo PATCH.json )
echo "backup: ${BACKUP}"

# PERM-01: code is never group/world-writable, whatever modes the archive or an older backup carried.
strip_write() {
    chmod -R go-w "${APP_DIR}/soar" "${APP_DIR}/soc_dashboard"
    [ -d "${APP_DIR}/playbooks" ] && chmod -R go-w "${APP_DIR}/playbooks"
    [ -f "${APP_DIR}/PATCH.json" ] && chmod go-w "${APP_DIR}/PATCH.json"
    return 0
}

rollback() {
    echo "ROLLING BACK to ${BACKUP}"
    tar xzf "${BACKUP}" -C "${APP_DIR}"
    chown -R "${SOC_USER}:${SOC_GROUP}" "${APP_DIR}/soar" "${APP_DIR}/soc_dashboard"
    [ -d "${APP_DIR}/playbooks" ] && chown -R "${SOC_USER}:${SOC_GROUP}" "${APP_DIR}/playbooks"
    strip_write
    systemctl restart soar-api soar-worker
}

echo "[6/7] install code + restart"
cp -a "${STAGE}/soar/." "${APP_DIR}/soar/"
cp -a "${STAGE}/soc_dashboard/." "${APP_DIR}/soc_dashboard/"
if [ -d "${STAGE}/playbooks" ]; then mkdir -p "${APP_DIR}/playbooks"; cp -a "${STAGE}/playbooks/." "${APP_DIR}/playbooks/"; chown -R "${SOC_USER}:${SOC_GROUP}" "${APP_DIR}/playbooks"; fi
cp "${STAGE}/PATCH.json" "${APP_DIR}/PATCH.json"
chown -R "${SOC_USER}:${SOC_GROUP}" "${APP_DIR}/soar" "${APP_DIR}/soc_dashboard" "${APP_DIR}/PATCH.json"
strip_write
find "${APP_DIR}/soar" "${APP_DIR}/soc_dashboard" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
systemctl restart soar-api soar-worker

echo "[7/7] health"
for _ in $(seq 1 45); do
    curl -sf -m 3 http://127.0.0.1:8765/api/v1/system/liveness >/dev/null && break
    sleep 2
done
if ! curl -sf -m 5 http://127.0.0.1:8765/api/v1/system/readiness >/dev/null; then
    echo "API not ready after 90 s"; rollback; exit 4
fi
systemctl is-active --quiet soar-worker || { echo "worker not active"; rollback; exit 4; }
echo "=== PATCH ${P_COMMIT:0:12} APPLIED (backup ${BACKUP}) ==="
