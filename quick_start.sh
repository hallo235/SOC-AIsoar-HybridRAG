#!/usr/bin/env bash
# quick_start.sh — One-Click Automated Setup for SOC-AIsoar-HybridRAG on Ubuntu
# Usage: sudo ./quick_start.sh
set -euo pipefail

TARGET_DIR="/opt/soc-aisoar"
CURRENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=========================================================="
echo " 🚀 SOC-AISOAR-HYBRIDRAG: ONE-CLICK UBUNTU SETUP"
echo " Target Directory: ${TARGET_DIR}"
echo "=========================================================="

# 1. Require root privileges
if [ "$EUID" -ne 0 ]; then
    echo " [ERROR] Vui long chay script voi quyen sudo: sudo ./quick_start.sh"
    exit 1
fi

# 2. Tu dong kiem tra va cai dat cac goi he thong can thiet
echo "[1/5] Kiem tra va cai dat cac goi phan mem he thong (Python, PostgreSQL, Nginx)..."
MISSING_PKGS=()
command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=("python3")
command -v psql >/dev/null 2>&1 || MISSING_PKGS+=("postgresql" "postgresql-contrib")
command -v nginx >/dev/null 2>&1 || MISSING_PKGS+=("nginx")
command -v curl >/dev/null 2>&1 || MISSING_PKGS+=("curl")
python3 -c "import venv" >/dev/null 2>&1 || MISSING_PKGS+=("python3-venv" "python3-pip" "python3-dev")

if [ ${#MISSING_PKGS[@]} -gt 0 ]; then
    echo "      Dang cai dat cac goi con thieu: ${MISSING_PKGS[*]}..."
    apt-get update -y
    apt-get install -y "${MISSING_PKGS[@]}"
fi

# Khoi dong postgresql neu chua chay
systemctl enable --now postgresql

# Tao chung chi SSL tu ky neu chua co chung chi Let's Encrypt
if [ ! -f "/etc/letsencrypt/live/soc/fullchain.pem" ]; then
    echo "      Khoi tao chung chi SSL tu ky (Self-Signed SSL) cho Nginx..."
    mkdir -p /etc/letsencrypt/live/soc
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
        -keyout /etc/letsencrypt/live/soc/privkey.pem \
        -out /etc/letsencrypt/live/soc/fullchain.pem \
        -subj "/CN=soc-aisoar.local" >/dev/null 2>&1 || true
fi

# 3. Sync repository into /opt/soc-aisoar
echo "[2/5] Chuan bi thu muc ung dung tai ${TARGET_DIR}..."
mkdir -p "${TARGET_DIR}"
if [ "${CURRENT_DIR}" != "${TARGET_DIR}" ]; then
    echo "      Dang sao chep ma nguon tu ${CURRENT_DIR} sang ${TARGET_DIR}..."
    cp -r "${CURRENT_DIR}/." "${TARGET_DIR}/"
fi

# 4. Ensure .env file exists and has secure secrets
echo "[3/5] Kiem tra va tao file cau hinh .env..."
if [ ! -f "${TARGET_DIR}/.env" ]; then
    if [ -f "${TARGET_DIR}/.env.example" ]; then
        cp "${TARGET_DIR}/.env.example" "${TARGET_DIR}/.env"
        echo "      Da tao .env tu .env.example."
    else
        touch "${TARGET_DIR}/.env"
    fi
    # Generate random secret key if missing or default
    RANDOM_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))" 2>/dev/null || openssl rand -hex 32)
    sed -i "s/^SESSION_SECRET_KEY=.*/SESSION_SECRET_KEY=${RANDOM_SECRET}/" "${TARGET_DIR}/.env" || echo "SESSION_SECRET_KEY=${RANDOM_SECRET}" >> "${TARGET_DIR}/.env"
    
    # Ensure remote access through Nginx is permitted
    if ! grep -q "^SOC_ALLOW_REMOTE=" "${TARGET_DIR}/.env"; then
        echo "SOC_ALLOW_REMOTE=true" >> "${TARGET_DIR}/.env"
    else
        sed -i "s/^SOC_ALLOW_REMOTE=.*/SOC_ALLOW_REMOTE=true/" "${TARGET_DIR}/.env"
    fi
    if ! grep -q "^SOC_IAM_STRICT=" "${TARGET_DIR}/.env"; then
        echo "SOC_IAM_STRICT=true" >> "${TARGET_DIR}/.env"
    fi
    if ! grep -q "^POSTGRES_DB=" "${TARGET_DIR}/.env"; then
        echo "POSTGRES_DB=soar_db" >> "${TARGET_DIR}/.env"
    fi
fi

# Dam bao CSDL PostgreSQL ton tai tren local
sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname = 'soar_db'" | grep -q 1 || \
    sudo -u postgres psql -c "CREATE DATABASE soar_db;" 2>/dev/null || true

# 5. Make scripts executable
chmod +x "${TARGET_DIR}/deploy/ubuntu/"*.sh 2>/dev/null || true

# 6. Run the core deployment script
echo "[4/5] Dang thuc thi deploy.sh..."
"${TARGET_DIR}/deploy/ubuntu/deploy.sh"

# 7. Display IP and access instructions
VM_IP=$(hostname -I | awk '{print $1}')
echo ""
echo "=========================================================="
echo " 🎉 TRIEN KHAI SOAR THANH CONG 100%!"
echo "=========================================================="
echo " 👉 Truy cap Web Dashboard tren trinh duyet:"
echo "    Local trong Ubuntu:  http://127.0.0.1:8765"
echo "    Tu may that Windows: http://${VM_IP}:8765 hoac https://${VM_IP}"
echo ""
echo " 👉 Quan ly dich vu bang Systemd:"
echo "    systemctl status soar-api.service"
echo "    systemctl status soar-worker.service"
echo "=========================================================="
