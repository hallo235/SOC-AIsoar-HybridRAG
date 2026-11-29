# RUNBOOK — diagnostics and recovery

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-29 · Deployment: [DEPLOYMENT.md](DEPLOYMENT.md)
Marked **[APPROVAL]** = changes state; needs explicit owner approval (and `sudo` on Ubuntu). No command prints secrets.
Ubuntu paths: `/opt/soc-aisoar`, user `socuser`, services `soar-api`, `soar-worker`, `soar-wazuh-pull`, `nginx`, `postgresql`.
Operator guide (Vietnamese): CLI commands and the patch update procedure on Ubuntu — [deploy/ubuntu/HUONG_DAN_LENH_UBUNTU.md](../../deploy/ubuntu/HUONG_DAN_LENH_UBUNTU.md).

## 1. Read-only (dev host, Windows)
```bash
git branch --show-current && git rev-parse --short HEAD && git status -s | wc -l
python -m pytest -rs -q                                   # hermetic suite
python scripts/documentation/run_all_checks.py            # doc drift checks
python scripts/tailscale/validate_policy.py               # Tailscale policy (offline)
python -m soar doctor          # health table; --json; --check-gemini spends a live call (needs approval)
python -m soar status [--json] | python -m soar queue inspect | python -m soar db status
python -m soar triage [--severity high] [--format json] | python -m soar cases list --limit 10 | python -m soar version
python -m soar replay --dry-run                           # validate replay data without enqueueing
python -m soar.wazuh_indexer.health                       # NOT_CONFIGURED unless WAZUH_PULL_ENABLED=true
```
`soar.bat` wraps `python -m soar` on Windows. Never run a script that writes to a database before reading it
(`scripts/_test_env_guard.py` refuses non-isolated DBs).

## 1a. Operator CLI on Ubuntu (`soar`, parity with the web console)
One-time install on the host (done by `deploy.sh`; on a host updated by code-only patches, run it once after the patch):
```bash
sudo install -m 0755 /opt/soc-aisoar/deploy/ubuntu/soar-cli.sh /usr/local/bin/soar   # wrapper: venv python -m soar
soar completion bash | sudo tee /etc/bash_completion.d/soar >/dev/null               # then open a new shell
```
Console commands call the local API (`http://127.0.0.1:8765`, override with `--url`/`SOAR_API_URL`) with your own
account, exactly like the browser: the backend enforces RBAC, Four-Eyes and the audit trail. The session token is kept
in `~/.config/soar-cli/session.json` (mode 600); the password is only read from the prompt or `--password-stdin`.
```bash
soar login -u <user>            soar whoami            soar overview            soar health    # exit 1 if not ready
soar alerts list [--severity high] [--status new] [--limit 50] [--json]
soar alerts show <rec-id>       # investigation: rule, attacker → host, AI mode, proposed actions (executed: false), tasks, notes
soar alerts ack <rec-id>        soar alerts set-status <rec-id> RESOLVED --note "..."
soar alerts note <rec-id> <text>          soar alerts task <rec-id> <task-id> [--undo]
soar alerts escalate <rec-id> --reason "..."     # you become the requester ⇒ you cannot approve it (Four-Eyes)
soar approvals list [--status PENDING|APPROVED|REJECTED|ALL]
soar approvals approve|reject <appr-id> --reason "..." [--yes]   # confirmation prompt; --yes required in scripts
soar watch [--min-severity high] [--show-updates]                  # live tail (polls the console's incremental endpoint)
soar logout
```
Administrator only (the server refuses other roles):
```bash
soar users list | soar users create <user> --role SOC_ANALYST_L1 --email <e> | soar users update <user> --role SENIOR_SOC_ANALYST
soar users update <user> --reset-password | soar users delete <user> --yes     # account with history is retired, not erased
soar playbooks list | soar playbooks disable WAF-010 --reason "..." | soar playbooks enable WAF-010 --reason "..."
```
Host commands (read-only, no root; nothing restarts a service):
```bash
soar services [--json]                       # soar-api, soar-worker, soar-wazuh-pull, nginx, postgresql; exit 1 if a required unit is down
soar logs worker -n 200 [-f] [--since "1 hour ago"] [-p warning] [--grep ERROR]   # needs group adm or systemd-journal
sudo -u socuser soar doctor | status | queue inspect | db status                   # maintenance commands read the DB via .env
```
Exit codes: 0 ok · 1 failed check · 2 usage · 3 API unreachable · 4 not logged in/expired · 5 forbidden (RBAC/Four-Eyes)
· 6 not found. `--json` on every console command for scripts (`jq`).

## 1b. Demo environment (dev host; fixed accounts)
`bash scripts/demo/run_demo.sh [DEMO_DIR]` (default `../soar-demo`) seeds or repairs the fixed accounts `admin`
(SUPER_ADMIN), `soc1` (SOC_ANALYST_L1), `soc2` (SENIOR_SOC_ANALYST) and 12 synthetic alerts (labelled simulation) in
isolated `soar_demo_ephemeral_*` databases, then serves http://127.0.0.1:8765. Passwords: `DEMO_DIR/credentials.local.json`
(mode 600, never in git). No Neo4j/Gemini/PostgreSQL is used; data and actions persist; delete the folder to reset.
Four-Eyes demo: `soc2` escalates, `admin` decides. These are the only accounts used for tests and demos.

## 2. Isolated PostgreSQL for tests (safe, local only)
PostgreSQL 18 binaries: `C:\Program Files\PostgreSQL\18\bin`.
```bash
initdb -D <scratch>/pgdata -U ephemeral_owner --auth=trust -E UTF8
postgres -D <scratch>/pgdata -p 55432 -c listen_addresses=127.0.0.1      # run in background
psql -h 127.0.0.1 -p 55432 -U ephemeral_owner -d postgres -c "CREATE DATABASE soar_x_ephemeral;"
SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/soar_x_ephemeral python -m pytest -rs -q
pg_ctl stop -m fast -D <scratch>/pgdata
```
Database names must contain `ephemeral` or `_bench`. Never point tests at `soar_db`.

## 3. Read-only (Ubuntu SOAR host)
```bash
cd /opt/soc-aisoar && git log --oneline -3 && git status -s | head
systemctl is-active soar-api soar-worker soar-wazuh-pull nginx postgresql
ss -ltnp | grep -E ':(443|80|8765|5432)\b'          # 8765 and 5432 must be 127.0.0.1 only
journalctl -u soar-api -n 100 --no-pager | grep -iE 'error|webhook'
journalctl -u soar-wazuh-pull -n 20 --no-pager
tailscale status --self=true --peers=false
tailscale ping --c 3 <peer-tailnet-ip-1>                  # WireGuard path only — NOT an integration result
getent hosts <wazuh-tailnet-fqdn>
timeout 5 bash -c '</dev/tcp/<wazuh-tailnet-fqdn>/9200' && echo tcp-9200-open
openssl s_client -connect <wazuh-tailnet-fqdn>:9200 -servername <wazuh-tailnet-fqdn> \
  -CAfile /etc/soc-aisoar/wazuh-indexer-root-ca.pem -verify_return_error </dev/null 2>/dev/null | grep -E 'Verify return code|subject='
curl -sk https://127.0.0.1/api/v1/system/liveness ; curl -sk https://127.0.0.1/api/v1/system/readiness
```
With `sudo -u socuser` (reads `.env`, prints no secrets) **[APPROVAL for sudo]**:
```bash
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/alembic current'
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/python -m soar.wazuh_indexer.health'
```
Interpretation: Wazuh pull works only when the health JSON says `"integration_verified": true`. Push works when
`/api/v1/integrations/health` shows `wazuh` with `accepted > 0` from a tailnet peer.

## 4. Safe diagnostic actions
- `python -m soar.wazuh_indexer.puller --once` on Ubuntu with pull enabled: one read-only cycle; prints a JSON
  summary (`status`, `fetched`, `enqueued`, `duplicates`, `error_category`). It writes to the queue → run only when
  pull is approved.
- Re-send spooled alerts on the Wazuh side: partner runs `custom-soar-integration.py --replay-spool …`.

## 5. Mutating actions **[APPROVAL]**
| Action | Command |
|---|---|
| Restart API / worker | `sudo systemctl restart soar-api soar-worker` |
| Enable / disable pull | `sudo systemctl enable --now soar-wazuh-pull` / `sudo systemctl disable --now soar-wazuh-pull` |
| Disable ingress quickly | set `SOAR_INGRESS_ENABLED=false` in `.env`, restart `soar-api` (webhook ⇒ 503) |
| Replay a DLQ item | `POST /api/v1/ingest/queue/dlq/{ingress_id}/replay` (admin permission `ingest.dlq.replay`) |
| Backup PostgreSQL | `sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/backup_postgres.sh'` |

## 6. Emergency recovery **[APPROVAL]**
| Symptom | First checks | Recovery |
|---|---|---|
| Webhook returns 503 "credential … not configured" | `.env` has `SOAR_WEBHOOK_TOKEN`/`SECRET` | set both (same value as Wazuh `api_key`), restart `soar-api` |
| Webhook 503 persistence failure | `systemctl status postgresql`, disk space | fix PostgreSQL; Wazuh spool replays alerts |
| Queue items stuck `PROCESSING` | `python -m soar queue inspect` | wait for lease expiry (worker reclaims with a new fencing token); never edit rows by hand |
| Pull `ERROR` `TLS_VERIFY` | `openssl s_client` above | partner fixes certificate (SAN, key identifiers) or CA file path; never disable verification |
| Pull `AUTH` / `FORBIDDEN` | health layers 5–8 | partner checks the read-only role |
| Bad deployment | — | [DEPLOYMENT.md](DEPLOYMENT.md) §7 rollback (`deploy/ubuntu/rollback.sh`) |
