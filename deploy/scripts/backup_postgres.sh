#!/usr/bin/env bash
# ==============================================================================
# SOC-AIsoar-HybridRAG | Automated PostgreSQL Logical Backup Script
# Creates compressed, timestamped database dumps with SHA-256 checksums
# ==============================================================================

set -euo pipefail
# Mission 4N.32: dump chứa dữ liệu vận hành và hash mật khẩu IAM -> chỉ chủ sở hữu được đọc (0600/0700).
umask 077

BACKUP_DIR="${BACKUP_DIR:-/opt/soc-aisoar/backups}"
TIMESTAMP=$(date -u +"%Y%m%d_%H%M%SZ")
DB_NAME="${POSTGRES_DB:-soc_aisoar}"
DB_USER="${POSTGRES_USER:-soc_admin}"
DB_HOST="${POSTGRES_HOST:-localhost}"
DB_PORT="${POSTGRES_PORT:-5432}"
RETENTION_DAYS="${RETENTION_DAYS:-7}"

mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

BACKUP_FILE="${BACKUP_DIR}/${DB_NAME}_backup_${TIMESTAMP}.sql.gz"
MANIFEST_FILE="${BACKUP_DIR}/${DB_NAME}_backup_${TIMESTAMP}.sha256"

echo "[$(date -u)] Starting logical backup of database '${DB_NAME}'..."

export PGPASSWORD="${POSTGRES_PASSWORD:-}"
pg_dump -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" --no-owner --clean --if-exists | gzip -9 > "${BACKUP_FILE}"

# Compute SHA-256 checksum
sha256sum "${BACKUP_FILE}" > "${MANIFEST_FILE}"

echo "[$(date -u)] Backup completed successfully: ${BACKUP_FILE}"
echo "[$(date -u)] SHA-256 Checksum: $(cat "${MANIFEST_FILE}")"

# Rotate backups older than RETENTION_DAYS
echo "[$(date -u)] Rotating backups older than ${RETENTION_DAYS} days..."
find "${BACKUP_DIR}" -type f \( -name "*.sql.gz" -o -name "*.sha256" \) -mtime "+${RETENTION_DAYS}" -exec rm -f {} +

echo "[$(date -u)] Backup and rotation procedure finished."
