#!/usr/bin/env bash
# /usr/local/bin/soar — run the SOAR CLI from any directory on the Ubuntu host.
#   sudo install -m 0755 deploy/ubuntu/soar-cli.sh /usr/local/bin/soar
#   soar completion bash | sudo tee /etc/bash_completion.d/soar >/dev/null
#
# Console commands (login, alerts, approvals, watch, health, overview) run as YOU: they call the local API like the
# browser does and keep your session in ~/.config/soar-cli (mode 600). No .env or root access is needed.
# Maintenance commands that open the database (doctor, status, db, queue, cases, triage, replay) need the service
# environment: sudo -u socuser soar doctor
set -euo pipefail
APP_DIR="${SOAR_APP_DIR:-/opt/soc-aisoar}"
PY="${APP_DIR}/.venv/bin/python"
[ -x "${PY}" ] || { echo "soar: ${PY} not found (set SOAR_APP_DIR)" >&2; exit 127; }
export PYTHONPATH="${APP_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
export PYTHONDONTWRITEBYTECODE=1   # never write __pycache__ into the deployed tree as another user
export PYTHONUTF8=1
exec "${PY}" -m soar "$@"
