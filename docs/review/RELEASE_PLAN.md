# Release plan — baseline A-01 → GitHub → Ubuntu (prepared 2026-11-28, NOT yet executed)

Status: **phase 1 (preparation) only.** Nothing staged, committed, pushed or deployed. Every value derived from `.env`
is described by key name only. Owner approvals required are marked **[OWNER]**.

## 1. Git baseline inventory
- Branch `docs/documentation-consolidation` @ `8eacc1f`; `origin/main` = `81bff7b`; **18 local commits not on origin**
  (`2c50f0d` … `8eacc1f`); branches `feature/wazuh-live-integration` and this one were never pushed.
- Local-only refs `agents/*/checkpoints/*` (e.g. `dfa509b`) are **not** ancestors of HEAD and are never pushed by a branch push.
- Uncommitted entries (`git status --untracked-files=all`): **1672**.

| Class | Modified | Untracked | Plan |
|---|---|---|---|
| runtime source (`soar/`, `soc_dashboard/`, `integrations/`, `playbooks/`, root `.py`, `requirements.txt`) | 43 | 64 | commit |
| tests | 13 | 91 | commit |
| scripts | 1 | 94 | commit |
| deploy / CI / container | 0 | 20 | commit |
| migrations | 0 | 12 | commit |
| docs (canonical) | 7 | 12 | commit |
| data (evaluation datasets, replay fixtures, `soar_config.json`) | 1 | 22 | commit (~1 MB) |
| `docs/archive/` | 7 (tracked redactions) | 918 | commit the 7 tracked modifications only; untracked archive stays local (`.gitignore`) |
| generated (`artifacts/` 210 MB, `reports/`, `__pycache__`) | 0 | 367 | never commit (`.gitignore`) |
| secret-suspect (`.env*`, keys, certs) | 0 | 0 | `.env`, `.env.*`, `data/*.db`, `chroma_db/` already ignored; only `.env.example` tracked |

## 2. Secret and infrastructure exposure report
**Credentials.** gitleaks on the push range `origin/main..HEAD`: **0 findings**. gitleaks on the 380 candidate files: 5
findings, all synthetic test fixtures (redaction tests); none equals a current `.env` secret. gitleaks over all local
refs: 615 findings — 600 in the third-party `data/Security-Datasets` samples, the rest in local agent checkpoints and
tracked archive logs; **no current `.env` secret appears in any commit.** Six candidate files contain database URLs
with passwords: CI/test throw-away credentials for `localhost` or `{DB_HOST}` templates, none matching `.env`.

**Infrastructure identifiers.**

| Identifier | Already public on `origin/main` | In the 18 unpushed commits / candidate files |
|---|---|---|
| Neo4j instance host + user (`NEO4J_URI`, `NEO4J_USER`) | **yes** (since `81bff7b`, cannot be removed without history rewrite) | redacted in the working tree (`docs/archive/PRODUCT_CURRENT_ARCHITECTURE_AUDIT.md`, `scripts/verify_mission4d_live_intelligence.py`) |
| Tailscale IP of the SOAR node `<soar-tailnet-ip>` | no | yes — 9 tracked files + candidate docs/tests |
| Two other tailnet IPs | no | yes — 3 + 1 tracked files |
| `<wazuh-tailnet-fqdn>` | no | yes — 14 tracked files |
| Lab LAN IP of the staging host | no | yes — 2 tracked files |
| `POSTGRES_DB` name, generic private 10.x/192.168.x examples | partly | yes (low sensitivity) |

**Consequence:** pushing this branch to the public repository would publish the tailnet layout for the first time.
History must not be rewritten, so the decision has to be made **before** the push. **[OWNER]** choose one:

| Option | Effect | Ubuntu impact |
|---|---|---|
| **A (recommended)** Make `hallo235/SOC-AIsoar-HybridRAG` private, then push the branch as is | nothing new becomes public; the already-public Neo4j host remains in old public clones/forks | Ubuntu needs read access: a read-only deploy key (SSH) or a fine-grained PAT; `git remote set-url` once |
| B Keep public; push a *new* release branch based on `origin/main` whose commits contain a redacted tree (Tailscale identifiers replaced by `<soar-tailnet-ip>` etc. and read from `.env`) | the 18 local commits stay local (not rewritten, just not pushed); public history gets one consolidated set of commits | none; but runtime defaults that embed the Wazuh tailnet name must move to `.env` first (code change + tests) |
| C Push to a separate private repository (new remote) | same as A without changing the public repo | as A |

Independently of the option: the Neo4j host/user were public since `81bff7b` → **[OWNER]** confirm the Neo4j instance
password was rotated (or rotate it) and that the instance is not reachable with default credentials. Local
`POSTGRES_PASSWORD` is a 5-character dictionary-like value — make sure production does not reuse it.

## 3. Logical commit plan (12 commits, 380 files; lists in `scratchpad/release/commit_plan.json`, reproduced on request)

| # | Commit message | Files | Content |
|---|---|---|---|
| 01 | `chore(repo): ignore generated artifacts and pin dependencies` | 3 | `.gitignore` (+dist/logs/artifacts/reports/docs/archive), `.dockerignore`, `requirements.txt` |
| 02 | `feat(db): alembic environment and schema migrations up to d3f5a7b9c1e2` | 15 | `alembic.ini`, `migrations/**` (10 revisions, single head), `soar/persistence/**` (models, PG store incl. APR-01 guard) |
| 03 | `feat(iam): RBAC/ABAC authorization, break-glass and IAM API guards` | 10 | `soar/iam/**`, `soc_dashboard/iam_*.py`, `login.html` (demo credentials removed) |
| 04 | `feat(wazuh): indexer pull client, webhook ingestion and source adapters` | 22 | `soar/wazuh_indexer/**`, `integrations/**`, `soar/adapters/**`, `soar/edr/**`, `webhook_guard.py` |
| 05 | `feat(core): durable queue, worker, orchestration, approvals and correlation` | 28 | queue/worker/orchestrator/workflow/rule & playbook engines, approval store (APR-01), `incident_correlation.py` (COR-01) |
| 06 | `feat(ai): Gemini analyst governance, Hybrid RAG evidence model and usage telemetry` | 27 | analyst, router, cache, token budget (AI-06), usage store, prompts (PI-02), Hybrid RAG (RAG-01/03), `app.py`, `base_rag.py`, `graph_rag.py`, `playbooks/` |
| 07 | `feat(console): SOC console, API routes, incidents and AI usage views` | 17 | `soc_dashboard/**` (server, routes, web), `soc_ui.py` |
| 08 | `build(deploy): container, CI and Ubuntu deployment scripts` | 18 | `Dockerfile`, compose files, `deploy/**`, `.github/workflows/ci.yml`, helper launchers |
| 09 | `test: hermetic unit, integration, PostgreSQL and regression suites` | 104 | `tests/**` |
| 10 | `chore(scripts): verification, evaluation, release and documentation tooling` | 95 | `scripts/**` (historical mission scripts included; triage = A-11) |
| 11 | `data: evaluation datasets, replay fixtures and runtime config` | 23 | `data/evaluation/**`, `data/replay/**`, demo alert archive, `data/soar_config.json` (model → `gemini-3.5-flash-lite`) |
| 12 | `docs: canonical documentation, ADR-29..36 and release plan` | 25 | `docs/**` (no untracked archive), 7 tracked archive redactions, `README.md`; under option B also redaction of tailnet identifiers |

Intermediate commits are not individually deployable (tests land in 09); the release is built from commit 12.
Before committing: `gitleaks git --staged --redact` per commit (CLAUDE.md §5). No history rewrite, no force push.

## 4. Verification already done on the candidate tree
A simulated tree (`git archive HEAD` + the 380 candidate files, no `.env`, no `chroma_db/`, no local DBs) was built in
the scratchpad: release-builder gates and the full suite were run on it (results in the handoff). Offline migration
SQL `f4a91b2c3d4e → d3f5a7b9c1e2` generated with `alembic upgrade f4a91b2c3d4e:head --sql`: **one transaction**
(`BEGIN … COMMIT`): Four-Eyes `CHECK … NOT VALID` + `VALIDATE`, append-only triggers on `soar_audit_logs` and
`iam_audit_logs`, new tables `soar_ingest_checkpoints` and `soar_ai_usage`.

## 5. Ubuntu runbook (owner runs; paste outputs back for review)
Variables: `APP=/opt/soc-aisoar`, `SHA=<commit 12 full sha>`. All commands as written; nothing here edits `.env`.

### 5.1 Read-only baseline (Phase 1 / A-02)
```bash
hostnamectl; lsb_release -a; python3 --version; openssl version          # W-08 needs OpenSSL >= 3.0
cd $APP && sudo -u socuser git rev-parse HEAD && sudo -u socuser git status -s | head
systemctl --no-pager status soar-api soar-worker nginx | head -40
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/alembic current'
psql --version; pg_dump --version                                            # client must be >= server major
df -h $APP /var/lib/postgresql
```

### 5.2 Migration preflight (read-only SQL; run with `psql "$DB" -v ON_ERROR_STOP=1`)
```sql
SELECT version_num FROM alembic_version;                                     -- expected f4a91b2c3d4e
SELECT count(*) AS four_eyes_violations FROM soar_approvals
 WHERE requested_by IS NOT NULL AND decided_by IS NOT NULL AND requested_by = decided_by;   -- MUST be 0
SELECT approval_id, status, decided_at FROM soar_approvals
 WHERE requested_by = decided_by ORDER BY decided_at LIMIT 50;               -- ids only, for the report
SELECT conname FROM pg_constraint WHERE conname = 'ck_soar_approvals_four_eyes';            -- expected 0 rows
SELECT to_regclass('soar_ingest_checkpoints') AS checkpoints, to_regclass('soar_ai_usage') AS ai_usage;  -- both NULL
SELECT tgname FROM pg_trigger WHERE tgname LIKE 'trg_%audit_logs_no_%';      -- expected 0 rows
SELECT status, count(*) FROM soar_approvals GROUP BY status;
SELECT status, count(*) FROM soar_ingest_queue GROUP BY status;              -- note in-flight LEASED/RETRY rows
SELECT (SELECT count(*) FROM soar_audit_logs) AS soar_audit, (SELECT count(*) FROM iam_audit_logs) AS iam_audit;
```
**Stop rule:** if `four_eyes_violations > 0`, or `alembic current` is not `f4a91b2c3d4e`, or any "expected" check
differs → **do not migrate**; send the output. Violating rows are never edited or deleted by this process.

### 5.3 Backup (before anything changes)
```bash
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/backup_postgres.sh'
ls -l /opt/soc-aisoar/backups/ | tail -3 && sha256sum -c /opt/soc-aisoar/backups/<db>_backup_<ts>.sha256
# restore test into a scratch DB (never the primary): verifies the dump is usable
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/restore_postgres.sh /opt/soc-aisoar/backups/<file>.sql.gz soar_restore_check_<ts>'
sudo cp -p $APP/.env $APP/.env.bak.$(date -u +%Y%m%dT%H%M%SZ)
sudo -u socuser git -C $APP rev-parse HEAD > /tmp/soar_previous_sha    # rollback target
```

### 5.4 Deploy exact commit
```bash
cd $APP && sudo -u socuser git fetch origin <branch>
sudo -u socuser git cat-file -t $SHA                     # must print "commit"
sudo -u socuser git checkout --detach $SHA && sudo -u socuser git rev-parse HEAD   # must equal $SHA
sha256sum -c soc-aisoar-<sha12>.tar.gz.sha256            # if the release archive is used instead of git
sudo systemctl stop soar-worker                          # drain: no new leases during migration
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/pip install -r requirements.txt'
# re-run 5.2 (state may have changed) — then:
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/alembic upgrade head && .venv/bin/alembic current'
sudo nginx -t && sudo systemctl daemon-reload && sudo systemctl restart soar-api soar-worker && sudo systemctl reload nginx
```
`soar-wazuh-pull` stays disabled until `python -m soar.wazuh_indexer.health` reports `integration_verified: true` (W-02).

### 5.5 Post-deploy health (read-only)
```bash
curl -fsS -k https://127.0.0.1/api/v1/system/liveness; curl -fsS -k https://127.0.0.1/api/v1/system/readiness
systemctl --no-pager status soar-api soar-worker | head -30; journalctl -u soar-worker -n 50 --no-pager
```
```sql
SELECT version_num FROM alembic_version;                                             -- d3f5a7b9c1e2
SELECT convalidated FROM pg_constraint WHERE conname = 'ck_soar_approvals_four_eyes'; -- t
SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'trg_%audit_logs_no_%';            -- 4
SELECT status, count(*) FROM soar_ingest_queue GROUP BY status;                      -- no growth of DLQ
```
Then the read-only checks in [../operations/RUNBOOK.md](../operations/RUNBOOK.md) §3; console login with a
non-demo account (A-04 rotation still open).

## 6. Rollback runbook
| Situation | Action |
|---|---|
| Migration failed | nothing to undo in the DB (single transaction rolled back); `git checkout $(cat /tmp/soar_previous_sha)`, restart services |
| Code fails, DB migrated, data fine | checkout previous SHA, restart, keep the DB at `d3f5a7b9c1e2`. The new tables are additive, but whether the *previous* code ever UPDATEs/DELETEs audit rows (now blocked by triggers) or writes self-approvals (now blocked by the CHECK) is **NOT VERIFIED** — the previous SHA on Ubuntu is unknown until 5.1; watch `journalctl` for trigger/constraint errors and fall back to the next row if they appear |
| DB must return to the pre-deploy state | **do not** restore the `--clean` dump over the migrated DB (the new tables/triggers/functions would remain while `alembic_version` goes back → the next upgrade fails). Restore into a new database: `restore_postgres.sh <backup> soar_db_rollback_<ts>`, verify counts, then **[OWNER]** switch `POSTGRES_DB` in `.env` (or rename databases during a maintenance window) and restart. Data written after the backup is lost — export it first |
| Alternative schema rollback | `alembic downgrade f4a91b2c3d4e` drops `soar_ai_usage`, `soar_ingest_checkpoints`, the triggers and the constraint (usage/checkpoint history lost); only with owner approval |

`deploy/ubuntu/rollback.sh` with `ROLLBACK_RESTORE_DB=1` restores over the primary — given the row above, use it
only for a backup taken **after** the migration.
