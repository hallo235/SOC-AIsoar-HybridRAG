#!/usr/bin/env bash
# ==============================================================================
# SOC-AIsoar-HybridRAG | Linux VPS Health Check Probe
# Periodically queries /api/v1/system/health and alerts on degradation
# ==============================================================================

set -euo pipefail

API_URL="${API_URL:-http://127.0.0.1:8000/api/v1/system/health}"
OUTPUT=$(curl -sf --max-time 10 "${API_URL}" || echo '{"status":"FAILED"}')

STATUS=$(echo "${OUTPUT}" | grep -o '"status":"[^"]*"' | head -n1 | cut -d'"' -f4)

if [ "${STATUS}" = "ready" ]; then
    echo "[HEALTH OK] System is healthy and ready: ${OUTPUT}"
    exit 0
else
    echo "[HEALTH DEGRADED] System health degraded or unreachable! Status: ${STATUS}"
    echo "Raw Response: ${OUTPUT}"
    exit 1
fi
