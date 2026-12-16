#!/usr/bin/env bash
# deploy/ubuntu/rollback.sh — Emergency Rollback Script for Ubuntu 24.04 LTS
#
# Mission 4N.32 — viết lại vì bản cũ không làm đúng điều nó tuyên bố:
#   * "reload" unit không có ExecReload (bị `|| true` nuốt) -> SOAR_INGRESS_ENABLED=false không có hiệu lực;
#   * `sed ... || echo >>` không bao giờ thêm biến nếu .env chưa có (sed vẫn exit 0);
#   * kiểm tra 503 bằng GET lên endpoint chỉ nhận POST (luôn 405);
#   * restore gọi không có DB đích -> dữ liệu được khôi phục vào "soc_aisoar_restore_test", KHÔNG phải DB production,
#     và tìm file "soar_db_*.sql.gz" trong khi backup_postgres.sh đặt tên "${POSTGRES_DB}_backup_*.sql.gz";
#   * không quay lui code.
#
# Các bước phá hủy phải bật TƯỜNG MINH:
#   ROLLBACK_RESTORE_DB=1     khôi phục CSDL chính từ backup mới nhất (mất dữ liệu phát sinh sau thời điểm backup)
#   ROLLBACK_GIT_REF=<ref>    checkout code về tag/commit ổn định (vd. tags/last_known_good)
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/soc-aisoar}"
ENV_FILE="${APP_DIR}/.env"
BACKUP_DIR="${BACKUP_DIR:-${APP_DIR}/backups}"
API="http://127.0.0.1:8765"

set_env_flag() {  # set_env_flag KEY VALUE — cập nhật hoặc thêm vào .env
    local key="$1" value="$2"
    if grep -qE "^${key}=" "${ENV_FILE}"; then
        sed -i "s/^${key}=.*/${key}=${value}/" "${ENV_FILE}"
    else
        echo "${key}=${value}" >> "${ENV_FILE}"
    fi
}

echo "=========================================================="
echo " EMERGENCY ROLLBACK INITIATED: SOC-AIsoar-HybridRAG"
echo " Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo " ROLLBACK_RESTORE_DB=${ROLLBACK_RESTORE_DB:-0}  ROLLBACK_GIT_REF=${ROLLBACK_GIT_REF:-<none>}"
echo "=========================================================="

# PHASE 1: Ngắt ingest (restart để EnvironmentFile mới có hiệu lực)
echo "[Phase 1] Disabling webhook ingress..."
set_env_flag SOAR_INGRESS_ENABLED false
systemctl restart soar-api.service

# PHASE 2: Dừng worker
echo "[Phase 2] Stopping background workers..."
systemctl stop soar-worker.service || true

# PHASE 3: Xác minh ingest trả 503
echo "[Phase 3] Verifying HTTP 503 ingress rejection..."
sleep 2
STATUS_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" -d '{}' \
    "${API}/api/webhook/wazuh" || true)
echo "Webhook status: ${STATUS_CODE} (expected 503)"
if [ "${STATUS_CODE}" != "503" ]; then
    echo "CẢNH BÁO: ingress chưa bị ngắt (status ${STATUS_CODE}). Dừng rollback để tránh ghi dữ liệu trong lúc khôi phục."
    exit 1
fi

# PHASE 4: Khôi phục CSDL (chỉ khi bật tường minh)
if [ "${ROLLBACK_RESTORE_DB:-0}" = "1" ]; then
    set -a; . "${ENV_FILE}"; set +a
    DB_NAME="${POSTGRES_DB:-soc_aisoar}"
    LATEST_BACKUP=$(ls -t "${BACKUP_DIR}/${DB_NAME}"_backup_*.sql.gz 2>/dev/null | head -n 1 || true)
    if [ -z "${LATEST_BACKUP}" ]; then
        echo "[Phase 4] Không tìm thấy backup ${BACKUP_DIR}/${DB_NAME}_backup_*.sql.gz. Dừng."
        exit 1
    fi
    echo "[Phase 4] Restoring PRIMARY database '${DB_NAME}' from ${LATEST_BACKUP}..."
    ALLOW_RESTORE_INTO_PRIMARY=1 bash "${APP_DIR}/deploy/scripts/restore_postgres.sh" "${LATEST_BACKUP}" "${DB_NAME}"
else
    echo "[Phase 4] Bỏ qua khôi phục CSDL (đặt ROLLBACK_RESTORE_DB=1 để khôi phục DB chính)."
fi

# PHASE 5: Quay lui code (chỉ khi chỉ định ref)
if [ -n "${ROLLBACK_GIT_REF:-}" ]; then
    echo "[Phase 5] Checking out ${ROLLBACK_GIT_REF}..."
    git -C "${APP_DIR}" fetch --tags --quiet || true
    git -C "${APP_DIR}" checkout --quiet "${ROLLBACK_GIT_REF}"
    "${APP_DIR}/.venv/bin/pip" install --quiet -r "${APP_DIR}/requirements.txt"
else
    echo "[Phase 5] Code KHÔNG được quay lui (đặt ROLLBACK_GIT_REF=<tag|commit>)."
fi

# PHASE 6-7: Bật lại ingest và khởi động dịch vụ
echo "[Phase 6] Re-enabling ingress and restarting services..."
set_env_flag SOAR_INGRESS_ENABLED true
systemctl daemon-reload
systemctl restart soar-api.service
systemctl restart soar-worker.service
systemctl reload nginx

# PHASE 8: Kiểm tra sức khỏe
echo "[Phase 8] Validating post-rollback health..."
sleep 2
curl -sf "${API}/api/v1/system/liveness" || { echo "Liveness probe failed!"; exit 1; }
curl -sf "${API}/api/v1/system/readiness" || { echo "Readiness probe failed!"; exit 1; }

echo "=========================================================="
echo " Rollback finished. DB restored: ${ROLLBACK_RESTORE_DB:-0}. Code ref: ${ROLLBACK_GIT_REF:-unchanged}."
echo "=========================================================="
