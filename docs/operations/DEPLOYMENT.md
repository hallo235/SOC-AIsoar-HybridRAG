# DEPLOYMENT — Windows → GitHub → Ubuntu

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-27
**Production deployment requires explicit approval from the project owner for every run. Agents never deploy.**
Target: Ubuntu 24.04 host `<soar-tailnet-ip>` (`tag:soar`), `/opt/soc-aisoar`, user `socuser`. Diagnostics: [RUNBOOK.md](RUNBOOK.md).

## 1. Process and current reality
| Step | Intended process | Current tooling | Status |
|---|---|---|---|
| Source | reviewed commit on a branch in the Windows repo | same | branch `feature/wazuh-live-integration` (`274bd76`) not pushed |
| Transfer | `git push` to GitHub → `git fetch` + checkout of the approved commit on Ubuntu | `deploy_to_vm.bat` (copies with `scp`); GitHub `origin/main` is far behind | NOT VERIFIED; the repo is public — check what you push |
| Install | `deploy/ubuntu/deploy.sh` (venv, `pip install -r requirements.txt`, `alembic upgrade head`, IAM bootstrap, systemd units, nginx) | same | last run NOT VERIFIED |
| Rollback | `deploy/ubuntu/rollback.sh` (+ explicit `ROLLBACK_RESTORE_DB=1`, `ROLLBACK_GIT_REF=<ref>`) | same | NOT VERIFIED on the host |

## 2. Pre-deployment verification (dev host)
1. `git status -s` — know exactly what is in the commit; uncommitted legacy work is not deployed by `git` transfer.
2. `python -m pytest -rs -q` and the PostgreSQL suite with `SOAR_EPHEMERAL_PG_URL` (record counts in [../STATE.md](../STATE.md)).
3. `python scripts/documentation/run_all_checks.py`; `gitleaks git --redact` on the commits to be pushed.
4. Record the commit SHA; after transfer compare `git rev-parse HEAD` on Ubuntu (artifact integrity).

## 3. Environment (`/opt/soc-aisoar/.env`, `root:socgroup 0640`; names only here)
Existing: `SESSION_SECRET_KEY`, `IAM_DATABASE_URL` or `POSTGRES_*`, `SOC_IAM_STRICT=true`, `SOC_ALLOW_REMOTE=true`,
`SOC_COOKIE_SECURE=true`, `SOAR_QUEUE_REQUIRE_DB=1`, Gemini/Neo4j settings.
Webhook (4N.40): `SOAR_WEBHOOK_TOKEN` = `SOAR_WEBHOOK_SECRET` (random ≥ 32 chars, = Wazuh `api_key`),
`SOAR_WEBHOOK_REQUIRE_AUTH=true`, `SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true` (needs NTP on both sides). Without a token the
webhook answers 503 to every proxied request.
Pull (only after [../integrations/WAZUH.md](../integrations/WAZUH.md) §6 D1–D4): `WAZUH_PULL_ENABLED=true`,
`WAZUH_INDEXER_URL`, `WAZUH_INDEXER_USERNAME`, `WAZUH_INDEXER_PASSWORD_FILE=/etc/soc-aisoar/wazuh-indexer.password`
(`root:socgroup 0640`), `WAZUH_INDEXER_CA_CERT=/etc/soc-aisoar/wazuh-indexer-root-ca.pem` (`0644`), optional tuning
variables (see `.env.example`). Directory `/etc/soc-aisoar` `root:socgroup 0750`.

## 4. Dependencies and network
`requirements.txt` (no new runtime dependency in 4N.40; `cryptography` only in `requirements-dev.txt`). Outbound:
`tag:soar → <wazuh-tailnet-fqdn>:9200` (Tailscale), Gemini and Neo4j Aura (internet). Inbound: `tailscale0` and LAN →
Nginx 443/80 only. If `ufw` is active: `sudo ufw allow in on tailscale0 to any port 443 proto tcp`. Do not open 8443,
8765 or 5432. Nginx config `deploy/ubuntu/nginx-soar.conf` (webhook location 256 KiB, `X-Forwarded-For $remote_addr`);
its TLS certificate must have a SAN matching the name Wazuh uses (Let's Encrypt cannot issue for tailnet IPs — use
`tailscale cert` or a lab CA) and must exist before `deploy.sh` runs (preflight aborts otherwise).

## 5. Database migrations
Code head `d3f5a7b9c1e2` (uncommitted, ADR-34). Live `soar_db` was last seen at `f4a91b2c3d4e`, so `alembic upgrade head`
also applies `a7c3e5d9b1f2` (Four-Eyes CHECK — **fails if existing approvals violate it**; check first), `b8d4f6a0c2e3`
(append-only audit triggers), `c9e2a4f6b8d1` (new table only) and `d3f5a7b9c1e2` (`soar_ai_usage`, new table only).
Always back up first (`deploy/scripts/backup_postgres.sh`). All four were verified on an isolated PostgreSQL 18, never on
the live DB.

## 6. Install, restart, health checks **[APPROVAL]**
```bash
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/backup_postgres.sh'
sudo cp -p /opt/soc-aisoar/.env /opt/soc-aisoar/.env.bak.$(date -u +%Y%m%dT%H%M%SZ)
cd /opt/soc-aisoar && sudo -u socuser git fetch origin && sudo -u socuser git checkout <approved-sha>
sudoedit /opt/soc-aisoar/.env                       # webhook token/secret; pull settings only when unblocked
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/pip install -r requirements.txt; .venv/bin/alembic upgrade head'
sudo cp deploy/ubuntu/nginx-soar.conf /etc/nginx/sites-available/soar.conf && sudo nginx -t
sudo cp deploy/ubuntu/soar-api.service deploy/ubuntu/soar-worker.service deploy/ubuntu/soar-wazuh-pull.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl restart soar-api soar-worker && sudo systemctl reload nginx
```
Then run the read-only checks in [RUNBOOK.md](RUNBOOK.md) §3. Enable `soar-wazuh-pull` only after
`python -m soar.wazuh_indexer.health` reports `integration_verified: true`. `deploy/ubuntu/deploy.sh` performs the
same install steps with preflight checks (required env vars, TLS files, `SOC_IAM_STRICT`).

## 7. Rollback **[APPROVAL]**
```bash
sudo systemctl disable --now soar-wazuh-pull                     # pull off; push unaffected
cd /opt/soc-aisoar && sudo -u socuser git checkout <previous-sha>
sudo cp deploy/ubuntu/soar-api.service /etc/systemd/system/ && sudo cp deploy/ubuntu/nginx-soar.conf /etc/nginx/sites-available/soar.conf
sudo systemctl daemon-reload && sudo nginx -t && sudo systemctl restart soar-api soar-worker && sudo systemctl reload nginx
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/alembic downgrade b8d4f6a0c2e3'   # optional: drops only the checkpoint table
sudo cp -p /opt/soc-aisoar/.env.bak.<timestamp> /opt/soc-aisoar/.env
```
Restoring the database (`deploy/ubuntu/rollback.sh` with `ROLLBACK_RESTORE_DB=1`) loses data written after the backup.
Rolling code back to before 4N.40 reopens the anonymous-webhook hole if `SOAR_WEBHOOK_TOKEN` is empty — keep the token.

## Release archive from a commit (2026-11-28, `scripts/release/build_release.py`)
`python scripts/release/build_release.py <sha> --out dist/` extracts `git archive <sha>` into a temp directory and writes
`dist/soc-aisoar-<sha12>.tar.gz` + `.sha256` (with `VERSION.json` inside) **only if** every gate passes: required runtime
files present, exactly one Alembic head, `soc_dashboard.server` / `soar.worker` / `soar.wazuh_indexer.puller` import in a
clean interpreter without `.env`. Status: **BLOCKED until A-01** — on the current HEAD the gate fails and lists the
untracked runtime files (`tests/test_release_builder.py`). Do not use `deploy_to_vm.bat` (it packs the working tree).
