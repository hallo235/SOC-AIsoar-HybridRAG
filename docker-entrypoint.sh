#!/bin/sh
set -e

# ==============================================================================
# SOC-AIsoar-HybridRAG | Container Entrypoint Script
# Handles safe startup for API, Worker, and Migration roles
# ==============================================================================

if [ "$1" = 'api' ] || [ -z "$1" ]; then
    echo "[Entrypoint] Starting SOC-AIsoar ASGI Server on port ${PORT:-8000}..."
    exec uvicorn soc_dashboard.server:app --host "${HOST:-0.0.0.0}" --port "${PORT:-8000}" --log-level info
elif [ "$1" = 'worker' ]; then
    shift
    echo "[Entrypoint] Starting SOC-AIsoar Dedicated Worker..."
    exec python -m soar.worker "$@"
elif [ "$1" = 'migrate' ]; then
    echo "[Entrypoint] Executing Alembic database migrations (upgrade head)..."
    exec alembic upgrade head
else
    exec "$@"
fi
