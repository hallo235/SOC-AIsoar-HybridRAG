#!/usr/bin/env bash
# deploy/ubuntu/deploy.sh — Production / Staging Deployment Script for Ubuntu 24.04 LTS
# Target Project: SOC-AIsoar-HybridRAG
# Exit immediately if a command exits with a non-zero status
set -euo pipefail

APP_DIR="/opt/soc-aisoar"
SOC_USER="socuser"
SOC_GROUP="socgroup"
ENV_FILE="${APP_DIR}/.env"

echo "=========================================================="
echo " Starting SOC-AIsoar-HybridRAG Ubuntu Staging Deployment"
echo " Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "=========================================================="

# 1. Ensure required system packages
echo "[1/7] Verifying system dependencies..."
command -v python3 >/dev/null 2>&1 || { echo "Python 3 is required but not installed. Aborting."; exit 1; }
command -v psql >/dev/null 2>&1 || { echo "PostgreSQL client is required. Aborting."; exit 1; }
command -v nginx >/dev/null 2>&1 || { echo "Nginx is required. Aborting."; exit 1; }

# >>> tls-preflight (4N.38 TLS-01)
# nginx-soar.conf references TLS files this script never creates. Without them `nginx -t` fails at step 7, AFTER
# migrations and systemd changes were applied. Check up front and abort before changing anything.
require_tls_files() {
    local conf="$1" missing=0 pem
    for pem in $(awk '$1 == "ssl_certificate" || $1 == "ssl_certificate_key" { sub(/;$/, "", $2); print $2 }' "$conf"); do
        if [ ! -r "$pem" ]; then
            echo "TLS file referenced by ${conf} is missing or unreadable: ${pem}"
            missing=1
        fi
    done
    if [ "$missing" -ne 0 ]; then
        echo "Install a certificate (certbot for a real domain) or create a lab self-signed pair (see quick_start.sh) first. Aborting."
        return 1
    fi
}
# <<< tls-preflight
# TLS-02 (2026-11-28): the repo template points at /etc/letsencrypt/live/soc/. A deploy must NEVER silently swap
# the certificate a Wazuh sender trusts: use SOAR_TLS_CERT/SOAR_TLS_KEY from .env, else keep the paths of the site
# config already installed, else the template default. The rendered config is what gets checked and installed.
NGINX_SITE=/etc/nginx/sites-available/soar.conf
RENDERED_NGINX=$(mktemp /tmp/soar-nginx.XXXXXX.conf)
env_val() { grep -E "^$1=" "${ENV_FILE}" 2>/dev/null | tail -1 | cut -d= -f2- || true; }
current_tls() { [ -f "${NGINX_SITE}" ] && awk -v k="$1" '$1 == k { sub(/;$/, "", $2); print $2; exit }' "${NGINX_SITE}" || true; }
TLS_CERT="$(env_val SOAR_TLS_CERT)"; TLS_CERT="${TLS_CERT:-$(current_tls ssl_certificate)}"
TLS_KEY="$(env_val SOAR_TLS_KEY)";   TLS_KEY="${TLS_KEY:-$(current_tls ssl_certificate_key)}"
cp "${APP_DIR}/deploy/ubuntu/nginx-soar.conf" "${RENDERED_NGINX}"
[ -n "${TLS_CERT}" ] && sed -i -E "s#^(\s*ssl_certificate)\s+[^;]+;#\1 ${TLS_CERT};#" "${RENDERED_NGINX}"
[ -n "${TLS_KEY}" ]  && sed -i -E "s#^(\s*ssl_certificate_key)\s+[^;]+;#\1 ${TLS_KEY};#" "${RENDERED_NGINX}"
echo "TLS certificate for nginx: $(awk '$1 == "ssl_certificate" { print $2; exit }' "${RENDERED_NGINX}")"
require_tls_files "${RENDERED_NGINX}" || exit 1

# 2. Ensure application user and directories
echo "[2/7] Verifying service user and permissions..."
# Mission 4N.32: trước đây `useradd --user-group` tạo group tên "socuser" trong khi chown và unit systemd dùng
# "socgroup" -> trên máy mới `chown socuser:socgroup` lỗi và `set -e` dừng toàn bộ deploy.
if ! getent group "${SOC_GROUP}" >/dev/null 2>&1; then
    groupadd --system "${SOC_GROUP}"
fi
if ! id "${SOC_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --gid "${SOC_GROUP}" --shell /usr/sbin/nologin "${SOC_USER}"
fi

mkdir -p "${APP_DIR}/data" "${APP_DIR}/logs" "${APP_DIR}/reports" "${APP_DIR}/chroma_db"
chown -R "${SOC_USER}:${SOC_GROUP}" "${APP_DIR}"
chmod 750 "${APP_DIR}"

# Mission 4N.32: kiểm tra .env trước khi khởi động dịch vụ (fail sớm, không deploy cấu hình thiếu an toàn).
if [ ! -f "${ENV_FILE}" ]; then
    echo "Thiếu ${ENV_FILE} (tạo từ .env.example). Aborting."; exit 1
fi
chown "root:${SOC_GROUP}" "${ENV_FILE}"
chmod 640 "${ENV_FILE}"
if ! grep -qE "^SESSION_SECRET_KEY=.+" "${ENV_FILE}"; then
    echo "Thiếu biến bắt buộc SESSION_SECRET_KEY trong ${ENV_FILE}. Aborting."; exit 1
fi
# soar/iam/db.py: dùng IAM_DATABASE_URL, hoặc đủ bộ POSTGRES_HOST/PORT/DB/USER/PASSWORD.
if ! grep -qE "^IAM_DATABASE_URL=.+" "${ENV_FILE}"; then
    for required in POSTGRES_HOST POSTGRES_PORT POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD; do
        if ! grep -qE "^${required}=.+" "${ENV_FILE}"; then
            echo "Thiếu cấu hình CSDL: cần IAM_DATABASE_URL hoặc ${required} trong ${ENV_FILE}. Aborting."; exit 1
        fi
    done
fi
if grep -qE "^SESSION_SECRET_KEY=replace_with" "${ENV_FILE}"; then
    echo "SESSION_SECRET_KEY vẫn là giá trị mẫu. Aborting."; exit 1
fi
if grep -qiE "^SOC_IAM_STRICT=(false|0|no)" "${ENV_FILE}"; then
    echo "SOC_IAM_STRICT phải là true trên staging/production. Aborting."; exit 1
fi
if ! grep -qiE "^SOC_ALLOW_REMOTE=(true|1|yes)" "${ENV_FILE}"; then
    # uvicorn mặc định proxy_headers=True và tin X-Forwarded-For từ 127.0.0.1 (Nginx) -> ứng dụng thấy IP thật
    # của người dùng; thiếu cờ này, mọi request qua Nginx bị 403 "localhost-only".
    echo "CẢNH BÁO: SOC_ALLOW_REMOTE chưa bật — console sẽ trả 403 cho người dùng truy cập qua Nginx."
fi
if ! grep -qiE "^SOC_COOKIE_SECURE=(true|1|yes)" "${ENV_FILE}"; then
    echo "CẢNH BÁO: SOC_COOKIE_SECURE chưa bật — bắt buộc khi Nginx phục vụ HTTPS (cookie phiên thiếu cờ Secure)."
fi

# 3. Virtual environment setup
echo "[3/7] Setting up Python virtual environment..."
if [ ! -d "${APP_DIR}/.venv" ]; then
    python3 -m venv "${APP_DIR}/.venv"
fi
"${APP_DIR}/.venv/bin/pip" install --upgrade pip
"${APP_DIR}/.venv/bin/pip" install -r "${APP_DIR}/requirements.txt"

# 4. Database schema migration
echo "[4/7] Applying Alembic database migrations..."
cd "${APP_DIR}"
"${APP_DIR}/.venv/bin/alembic" upgrade head

# 5. Bootstrap IAM schema and admin user
echo "[5/7] Bootstrapping IAM schema & initial admin credentials..."
"${APP_DIR}/.venv/bin/python" -m soar.iam.cli bootstrap

# 6. Install and reload systemd unit files
echo "[6/7] Configuring systemd services..."
cp "${APP_DIR}/deploy/ubuntu/soar-api.service" /etc/systemd/system/soar-api.service
cp "${APP_DIR}/deploy/ubuntu/soar-worker.service" /etc/systemd/system/soar-worker.service
systemctl daemon-reload
systemctl enable soar-api.service soar-worker.service
systemctl restart soar-api.service soar-worker.service
# Operator CLI: `soar` on PATH plus bash completion (both read-only for the service; see docs/operations/RUNBOOK.md)
install -m 0755 "${APP_DIR}/deploy/ubuntu/soar-cli.sh" /usr/local/bin/soar
if [ -d /etc/bash_completion.d ]; then
    SOAR_APP_DIR="${APP_DIR}" /usr/local/bin/soar completion bash > /etc/bash_completion.d/soar || echo "note: bash completion not installed"
fi

# 7. Configure Nginx reverse proxy
echo "[7/7] Configuring Nginx..."
NGINX_BACKUP=""
if [ -f "${NGINX_SITE}" ]; then NGINX_BACKUP="${NGINX_SITE}.bak.$(date -u +%Y%m%dT%H%M%SZ)"; cp -p "${NGINX_SITE}" "${NGINX_BACKUP}"; fi
cp "${RENDERED_NGINX}" "${NGINX_SITE}"
ln -sf "${NGINX_SITE}" /etc/nginx/sites-enabled/
if ! nginx -t; then
    echo "nginx -t failed — restoring the previous site config (${NGINX_BACKUP:-none})"
    [ -n "${NGINX_BACKUP}" ] && cp -p "${NGINX_BACKUP}" "${NGINX_SITE}"
    exit 1
fi
systemctl reload nginx
rm -f "${RENDERED_NGINX}"

echo "=========================================================="
echo " Deployment Successfully Finished! Verifying health..."
echo "=========================================================="
# The API needs several seconds to import ChromaDB/LangChain after a restart (2026-11-28: ~4 s on the staging VM),
# so a single check after `sleep 2` reported a false failure. Poll for up to 90 s.
for _ in $(seq 1 45); do
    curl -sf -m 3 http://127.0.0.1:8765/api/v1/system/liveness >/dev/null && break
    sleep 2
done
curl -sf http://127.0.0.1:8765/api/v1/system/liveness || { echo "Liveness check failed after 90 s (journalctl -u soar-api)!"; exit 1; }
curl -sf http://127.0.0.1:8765/api/v1/system/readiness || { echo "Readiness check failed!"; exit 1; }
echo "Deployment verified. System is HEALTHY."
