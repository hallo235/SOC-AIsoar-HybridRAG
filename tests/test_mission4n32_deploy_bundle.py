"""
tests/test_mission4n32_deploy_bundle.py
Mission 4N.32 — kiểm tra tĩnh bundle triển khai Ubuntu (KHÔNG phải bằng chứng runtime trên Ubuntu).

F-18  deploy.sh tạo group "socuser" (--user-group) nhưng chown/unit dùng "socgroup" -> deploy dừng trên máy mới.
F-19  deploy/systemd/soc-api.service bind 0.0.0.0 -> uvicorn lộ trực tiếp, bỏ qua Nginx/TLS.
F-20  deploy.sh không kiểm tra .env (quyền, SESSION_SECRET_KEY mẫu, SOC_IAM_STRICT).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = (ROOT / "deploy" / "ubuntu" / "deploy.sh").read_text(encoding="utf-8")
UNITS = sorted((ROOT / "deploy").rglob("*.service"))


def _unit_value(text: str, key: str) -> str:
    m = re.search(rf"^{key}=(.+)$", text, re.M)
    return m.group(1).strip() if m else ""


def test_every_api_unit_binds_loopback_only():
    for unit in UNITS:
        text = unit.read_text(encoding="utf-8")
        if "uvicorn" in text:
            assert "--host 127.0.0.1" in text and "0.0.0.0" not in _unit_value(text, "ExecStart"), unit


def test_deploy_script_creates_the_group_used_by_units():
    sock_group = re.search(r'^SOC_GROUP="([^"]+)"', DEPLOY, re.M).group(1)
    sock_user = re.search(r'^SOC_USER="([^"]+)"', DEPLOY, re.M).group(1)
    assert 'groupadd --system "${SOC_GROUP}"' in DEPLOY
    useradd_lines = [line for line in DEPLOY.splitlines() if line.strip().startswith("useradd")]
    assert useradd_lines and all('--gid "${SOC_GROUP}"' in line and "--user-group" not in line for line in useradd_lines)
    for unit in (ROOT / "deploy" / "ubuntu").glob("*.service"):
        text = unit.read_text(encoding="utf-8")
        assert _unit_value(text, "User") == sock_user, unit
        assert _unit_value(text, "Group") == sock_group, unit


def test_nginx_upstream_matches_api_unit_port():
    unit = (ROOT / "deploy" / "ubuntu" / "soar-api.service").read_text(encoding="utf-8")
    port = re.search(r"--port (\d+)", unit).group(1)
    nginx = (ROOT / "deploy" / "ubuntu" / "nginx-soar.conf").read_text(encoding="utf-8")
    assert f"server 127.0.0.1:{port};" in nginx
    assert f"127.0.0.1:{port}/api/v1/system/liveness" in DEPLOY


def test_deploy_script_refuses_unsafe_env():
    assert 'chmod 640 "${ENV_FILE}"' in DEPLOY
    assert "SESSION_SECRET_KEY=replace_with" in DEPLOY
    assert "SOC_IAM_STRICT=(false|0|no)" in DEPLOY


@pytest.mark.skipif(shutil.which("bash") is None, reason="cần bash")
@pytest.mark.parametrize("script", sorted(str(p.relative_to(ROOT)) for p in (ROOT / "deploy").rglob("*.sh")))
def test_shell_scripts_parse(script):
    proc = subprocess.run(["bash", "-n", str(ROOT / script)], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr


def test_backup_script_restricts_dump_permissions():
    text = (ROOT / "deploy" / "scripts" / "backup_postgres.sh").read_text(encoding="utf-8")
    assert "umask 077" in text
    assert text.index("umask 077") < text.index("pg_dump")


# ── F-32: rollback.sh trước 4N.32 không ngắt ingest, restore nhầm DB, sai mẫu tên backup ─────────────

ROLLBACK = (ROOT / "deploy" / "ubuntu" / "rollback.sh").read_text(encoding="utf-8")


def test_rollback_restarts_api_so_ingress_flag_takes_effect():
    assert "systemctl reload soar-api.service" not in ROLLBACK  # unit không có ExecReload
    unit = (ROOT / "deploy" / "ubuntu" / "soar-api.service").read_text(encoding="utf-8")
    assert "ExecReload" not in unit
    phase1 = ROLLBACK[ROLLBACK.index("[Phase 1]"):ROLLBACK.index("[Phase 2]")]
    assert "systemctl restart soar-api.service" in phase1


def test_rollback_probe_uses_post_and_aborts_when_ingress_still_open():
    phase3 = ROLLBACK[ROLLBACK.index("[Phase 3]"):ROLLBACK.index("PHASE 4")]
    assert "-X POST" in phase3 and "exit 1" in phase3


def test_rollback_restores_primary_db_only_on_explicit_opt_in_with_matching_backup_name():
    code_lines = "\n".join(line for line in ROLLBACK.splitlines() if not line.lstrip().startswith("#"))
    assert "soar_db_*.sql.gz" not in code_lines
    assert '"${BACKUP_DIR}/${DB_NAME}"_backup_*.sql.gz' in code_lines
    assert 'ROLLBACK_RESTORE_DB:-0}" = "1"' in ROLLBACK
    assert 'restore_postgres.sh" "${LATEST_BACKUP}" "${DB_NAME}"' in ROLLBACK
    backup = (ROOT / "deploy" / "scripts" / "backup_postgres.sh").read_text(encoding="utf-8")
    assert '${DB_NAME}_backup_${TIMESTAMP}.sql.gz' in backup


def test_ingress_disabled_returns_503_before_auth(monkeypatch):
    from starlette.testclient import TestClient
    from soc_dashboard.server import app

    monkeypatch.setenv("SOAR_INGRESS_ENABLED", "false")
    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post("/api/webhook/wazuh", json={})
    assert resp.status_code == 503


# ---------------------------------------------------------------- 4N.38 TLS-01: TLS preflight


def _tls_preflight_function() -> str:
    start = DEPLOY.index("# >>> tls-preflight")
    end = DEPLOY.index("# <<< tls-preflight")
    return DEPLOY[start:end]


def test_tls_preflight_runs_before_any_change():
    # TLS-02: the preflight checks the RENDERED config (cert paths preserved from .env / the installed site).
    call = DEPLOY.index('require_tls_files "${RENDERED_NGINX}" || exit 1')
    assert DEPLOY.index('cp "${APP_DIR}/deploy/ubuntu/nginx-soar.conf" "${RENDERED_NGINX}"') < call < DEPLOY.index("[2/7]")


@pytest.mark.skipif(shutil.which("bash") is None, reason="cần bash")
def test_tls_preflight_detects_missing_and_present_files(tmp_path):
    cert, key = tmp_path / "fullchain.pem", tmp_path / "privkey.pem"
    conf_src = (ROOT / "deploy" / "ubuntu" / "nginx-soar.conf").read_text(encoding="utf-8")
    assert "ssl_certificate " in conf_src and "ssl_certificate_key " in conf_src
    conf = tmp_path / "nginx.conf"
    conf.write_text(
        conf_src.replace("/etc/letsencrypt/live/soc/fullchain.pem", cert.as_posix())
        .replace("/etc/letsencrypt/live/soc/privkey.pem", key.as_posix()),
        encoding="utf-8",
    )
    script = _tls_preflight_function() + f'\nrequire_tls_files "{conf.as_posix()}"\n'

    def run():
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)

    missing = run()
    assert missing.returncode == 1
    assert "fullchain.pem" in missing.stdout and "privkey.pem" in missing.stdout
    cert.write_text("x", encoding="utf-8")
    assert run().returncode == 1  # key still missing
    key.write_text("x", encoding="utf-8")
    ok = run()
    assert ok.returncode == 0, ok.stdout + ok.stderr
