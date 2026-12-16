#!/usr/bin/env bash
# ==============================================================================
# SOC-AIsoar-HybridRAG | Safe PostgreSQL Restore Script
# Restores a compressed SQL backup into a specified or disposable test database
# ==============================================================================

set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: $0 <path_to_backup.sql.gz> [target_database]"
    exit 1
fi

BACKUP_FILE="$1"
TARGET_DB="${2:-soc_aisoar_restore_test}"
DB_USER="${POSTGRES_USER:-soc_admin}"
DB_HOST="${POSTGRES_HOST:-localhost}"
DB_PORT="${POSTGRES_PORT:-5432}"

# Mission 4N.32: dump được tạo với --clean (DROP rồi tạo lại). Chặn restore nhầm đè lên CSDL chính.
PRIMARY_DB="${POSTGRES_DB:-soc_aisoar}"
if [ "${TARGET_DB}" = "${PRIMARY_DB}" ] && [ "${ALLOW_RESTORE_INTO_PRIMARY:-0}" != "1" ]; then
    echo "[-] Từ chối: target '${TARGET_DB}' là CSDL chính. Đặt ALLOW_RESTORE_INTO_PRIMARY=1 nếu thật sự muốn ghi đè."
    exit 1
fi

if [ ! -f "${BACKUP_FILE}" ]; then
    echo "[-] Error: Backup file not found: ${BACKUP_FILE}"
    exit 1
fi

MANIFEST_FILE="${BACKUP_FILE%.sql.gz}.sha256"
if [ -f "${MANIFEST_FILE}" ]; then
    echo "[+] Verifying SHA-256 checksum..."
    sha256sum -c "${MANIFEST_FILE}"
fi

export PGPASSWORD="${POSTGRES_PASSWORD:-}"

echo "[+] Creating target restore database '${TARGET_DB}' if not exists..."
psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d postgres -c "CREATE DATABASE ${TARGET_DB};" || true

echo "[+] Restoring backup into '${TARGET_DB}'..."
gunzip -c "${BACKUP_FILE}" | psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${TARGET_DB}" -v ON_ERROR_STOP=1

echo "[+] Verifying restored table count..."
TABLE_COUNT=$(psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${TARGET_DB}" -t -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';")
echo "[+] Restored public tables: ${TABLE_COUNT}"

echo "[+] Restore completed successfully."
