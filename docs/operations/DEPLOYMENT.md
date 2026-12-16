# DEPLOYMENT — Windows → GitHub → Ubuntu

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-29
**Every production run needs explicit approval from the project owner. Agents never deploy, SSH or restart services.**
Host: Ubuntu 22.04.5 (`<soar-tailnet-ip>`, `tag:soar`), `/opt/soc-aisoar`, user `socuser`, PostgreSQL 14, nginx 1.18,
Python 3.10 (A-02, VERIFIED 2026-11-28). Diagnostics: [RUNBOOK.md](RUNBOOK.md).

## 1. Two delivery paths
| Path | When | Tool | Touches |
|---|---|---|---|
| **Code-only patch** (normal) | change limited to `soar/` and `soc_dashboard/`, same Alembic head and `requirements.txt` | `scripts/release/build_patch.py <sha>` → `deploy/ubuntu/apply_patch.sh` | code only; backs up, restarts `soar-api` + `soar-worker`, rolls back automatically if liveness fails |
| **Full release** | schema migration, new dependency, systemd/nginx/wrapper change | `scripts/release/build_release.py <sha>` → `deploy/ubuntu/deploy.sh` | venv, migrations, IAM bootstrap, systemd units, nginx, `/usr/local/bin/soar` |

Both build from ONE commit (never the working tree) and refuse a tree with CRLF or missing runtime files.
Never copy the working tree to the host (the old `deploy_to_vm.bat` did; removed by ADR-67).
The [VM AI/EDR update guide](VM_AI_EDR_UPDATE_GUIDE.md) is a sanitized historical snapshot only; it is not an executable deployment procedure.

## 2. Before building (dev host)
1. `git status -s` is empty; the commit is pushed to `origin` (public repository: check what you push).
2. `python -m pytest -rs -q` (hermetic, strict IAM) and, for database changes, the PostgreSQL suite with
   `SOAR_EPHEMERAL_PG_URL` ([RUNBOOK.md](RUNBOOK.md) §2). Record the counts in [../STATE.md](../STATE.md).
3. `python scripts/documentation/run_all_checks.py`; `gitleaks git --redact` on the pushed range.

## 3. Code-only patch **[APPROVAL]**
```bash
python scripts/release/build_patch.py <sha> --out D:/soar-release        # dev host: soar-patch-<sha12>.tar.gz + .sha256
# copy the archive and deploy/ubuntu/apply_patch.sh to the host (/tmp), then on the host:
sudo bash /tmp/apply_patch.sh /tmp/soar-patch-<sha12>.tar.gz              # no dry-run flag: steps 1-4 are gates before any file is replaced
```
The patch carries `soar/`, `soc_dashboard/` and `playbooks/` (runtime playbook data, ADR-42). The script refuses a patch whose Alembic head or `requirements.txt` hash differs from the host, never touches `.env`,
TLS, nginx, systemd, `.venv`, the database or Tailscale, and restores the previous code if `/api/v1/system/liveness`
does not answer. Browsers need Ctrl+F5 after a console change.
One-time after the first patch that ships the operator CLI (the wrapper is not part of a code-only patch):
`sudo install -m 0755 /opt/soc-aisoar/deploy/ubuntu/soar-cli.sh /usr/local/bin/soar` (from a full checkout) — see
[RUNBOOK.md](RUNBOOK.md) §1a.

## 4. Full release **[APPROVAL]**
### 4.1 Environment (`/opt/soc-aisoar/.env`, `root:socgroup 0640`; names only)
`SESSION_SECRET_KEY`, `IAM_DATABASE_URL` or `POSTGRES_*`, `SOC_IAM_STRICT=true`, `SOC_ALLOW_REMOTE=true`,
`SOC_COOKIE_SECURE=true`, `SOAR_QUEUE_REQUIRE_DB=1`, Gemini/Neo4j settings; webhook: `SOAR_WEBHOOK_TOKEN` =
`SOAR_WEBHOOK_SECRET` (≥ 32 random chars, = Wazuh `api_key`), `SOAR_WEBHOOK_REQUIRE_AUTH=true`,
`SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true`, `SOAR_WEBHOOK_HMAC_V2_REQUIRED` (`true` once the Wazuh side runs the updated
sender), `SOAR_WEBHOOK_RATE_LIMIT` (default 120/min per client). Optional
`SOAR_INTERNAL_CIDRS` (comma-separated internal ranges of the lab/production network; never in git): sources inside them
are investigated instead of blocked for the non-S6 lab rules (ADR-42). Indexer pull only after
[../integrations/WAZUH.md](../integrations/WAZUH.md) §6: `WAZUH_PULL_ENABLED`, `WAZUH_INDEXER_URL`,
`WAZUH_INDEXER_USERNAME`, `WAZUH_INDEXER_PASSWORD_FILE`, `WAZUH_INDEXER_CA_CERT` (files in `/etc/soc-aisoar`,
`root:socgroup 0750`).

### 4.2 Network
Inbound: `tailscale0` and LAN → nginx 443/80 only (never 8443, 8765, 5432). Outbound: `tag:soar →
<wazuh-tailnet-fqdn>:9200`, Gemini and Neo4j Aura. The nginx certificate needs a SAN matching the name Wazuh uses
(`tailscale cert` or a lab CA) and must exist before `deploy.sh` runs.

### 4.3 Read-only preflight
```bash
cd /opt/soc-aisoar && sudo -u socuser git rev-parse HEAD && soar services        # or systemctl status soar-api soar-worker nginx
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/alembic current'
df -h /opt/soc-aisoar /var/lib/postgresql; pg_dump --version                       # client major >= server major
```
```sql
SELECT version_num FROM alembic_version;                              -- the head the release expects as its base
SELECT count(*) FROM soar_approvals WHERE requested_by IS NOT NULL AND requested_by = decided_by;   -- MUST be 0
SELECT status, count(*) FROM soar_ingest_queue GROUP BY status;       -- note in-flight rows
```
Stop if any value differs from what the release notes expect; never edit violating rows.

### 4.4 Backup with a restore test
```bash
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/backup_postgres.sh'
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/restore_postgres.sh /opt/soc-aisoar/backups/<file>.sql.gz soar_restore_check_<ts>'   # scratch DB, never the primary
sudo cp -p /opt/soc-aisoar/.env /opt/soc-aisoar/.env.bak.$(date -u +%Y%m%dT%H%M%SZ)
sudo -u socuser git -C /opt/soc-aisoar rev-parse HEAD > /tmp/soar_previous_sha
```

### 4.5 Install the exact commit
```bash
cd /opt/soc-aisoar && sudo -u socuser git fetch origin && sudo -u socuser git checkout --detach <sha>
sudo systemctl stop soar-worker                                       # no new leases during the migration
sudo bash deploy/ubuntu/deploy.sh                                     # venv, alembic upgrade head, IAM bootstrap, units, nginx, soar CLI
```
`deploy.sh` checks required variables, TLS files and `SOC_IAM_STRICT`, then waits up to 90 s for liveness and
readiness. `soar-wazuh-pull` stays disabled until `python -m soar.wazuh_indexer.health` reports
`integration_verified: true`.

### 4.6 After the install (read-only)
`soar health` (or `curl -fsS http://127.0.0.1:8765/api/v1/system/readiness`), `soar services`, `soar logs worker -n 50`;
in SQL: `alembic_version` = code head (`f6b2c8d4e0a1` since ADR-48; the VM is still at `d3f5a7b9c1e2` until a full release), `ck_soar_approvals_four_eyes` validated, 4 audit triggers
(`trg_%audit_logs_no_%`), no growth of `DEAD_LETTER`. On start the API synchronises the IAM role catalog (system roles
exactly, ADR-38) and imports the repository playbooks into the registry (ADR-40).

## 5. Rollback **[APPROVAL]**
| Situation | Action |
|---|---|
| Code-only patch fails | `apply_patch.sh` restores the backup it took; manual: `sudo bash <patch dir>/rollback.sh` |
| Full release: migration failed | single transaction rolled back; `git checkout $(cat /tmp/soar_previous_sha)`, restart services |
| Code fails, DB migrated, data fine | check out the previous commit, restart, keep the DB; watch `journalctl` for trigger/constraint errors |
| DB must return to the pre-deploy state | do **not** restore a `--clean` dump over a migrated DB; restore into a new database (`restore_postgres.sh <backup> soar_db_rollback_<ts>`), verify, then switch `POSTGRES_DB` in `.env` (owner) and restart — data written after the backup is lost |

`deploy/ubuntu/rollback.sh` (`ROLLBACK_GIT_REF=<ref>`, optional `ROLLBACK_RESTORE_DB=1`) restores over the primary
database: use it only with a backup taken after the migration. Keep `SOAR_WEBHOOK_TOKEN` set when rolling code back.
