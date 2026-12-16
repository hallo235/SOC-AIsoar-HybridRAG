# SECURITY — baseline

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-29 · Open security tasks: [../TASKS.md](../TASKS.md)
(SEC-*, AI-01, A-09, W-05, CRED-02). Earlier audits: git history (removed from the tree, ADR-41).

## 1. Authentication
- Console/API: IAM sessions (`soar/iam/`, `soc_dashboard/iam_guard.py`); Argon2id password hashing; HttpOnly session
  cookie (+ bearer token); `SOC_IAM_STRICT` defaults to strict outside pytest and `deploy.sh` refuses `false`.
  Known weaknesses: `?token=` accepted on all routes (SEC-02); demo passwords in `login.html` (SEC-01).
- Webhook: see §6. Wazuh Indexer: read-only Basic-auth account, password via env or `WAZUH_INDEXER_PASSWORD_FILE`.
- Break-glass: `BREAK_GLASS_SUPERUSER` only with an ACTIVE `BreakGlassSession` (15 min TTL).

## 2. Authorization
Backend-enforced RBAC (`soar/iam/permission_catalog.py`: 102 permission codes = 62 official + 40 legacy; 11 seeded roles
= 5 canonical + 6 legacy, IAM-01). Write endpoints require write permissions (4N.38). The UI only hides controls;
every API call is checked server-side. Four-Eyes: `requested_by != approver` checked in `soar/approval_store.py` and by
DB CHECK `ck_soar_approvals_four_eyes`; pipeline approvals start as `requested_by = "system:orchestrator"` and the first
human escalation becomes the requester. Tests of Four-Eyes must use that real flow (`tests/test_mission4n32_four_eyes_e2e.py`).

### 2.1 Roles of the fixed accounts — least privilege (ADR-38, measured 2026-11-29 on the demo server)
| Capability (endpoint) | `soc1` SOC_ANALYST_L1 | `soc2` SENIOR_SOC_ANALYST | `admin` SUPER_ADMIN |
|---|---|---|---|
| Queue, investigation, notes/tasks, acknowledge, escalate / request approval | yes | yes | yes |
| Incidents, Operational Security Graph, RAG lookup, integration health | yes | yes | yes |
| Decide approvals (never your own: Four-Eyes) | — | yes | yes |
| Audit & activity view | — | yes | yes |
| Accounts and roles (create, edit, reset password, delete/retire) | — | — | yes |
| Playbook registry (enable/disable, versions), knowledge sources | — | — | yes |
| AI usage/cost, SOAR configuration, dataset catalog/dry-run, simulated alerts (`telemetry.replay`) | — | — | yes |
| Console workspaces | L1 only | L2 only | all |

SUPER_ADMIN holds every permission by design; separation of duties still applies (it cannot author playbooks or import
knowledge unless it also holds SOAR_DEVELOPER, and Four-Eyes applies to its approvals). System roles are re-synchronised
with the catalog on every start (grants removed from the catalog are revoked); custom roles are untouched.
`tests/test_rbac_lp01_least_privilege.py` compares every permission enforced in the code with the analyst allow-lists.
Account deletion keeps accountability: an account with history is retired, not erased (ADR-39).

## 3. Secrets
Never in git, docs, logs, test output or chat. Production values live in `/opt/soc-aisoar/.env` (`root:socgroup 0640`)
and `/etc/soc-aisoar/*` files. `.env.example` holds names only. Before each commit: `gitleaks git --staged --redact`.
The public GitHub history already contains the Neo4j Aura host (no password); see the earlier security audit in git history.
Open: rotate the Gemini key exposed in a screenshot (GEM-03).

## 4. TLS
Certificate verification is never optional: Wazuh sender (CA file, no remote plaintext), Indexer client
(`CERT_REQUIRED`, hostname check, TLS ≥ 1.2, RFC 5280 strict; `http://` and `VERIFY_TLS=false` rejected). Nginx
terminates TLS for the console and webhook; its certificate SAN must match the name the partner's Wazuh uses.

## 5. Network boundaries
Uvicorn `127.0.0.1:8765` with `--proxy-headers --forwarded-allow-ips 127.0.0.1`; PostgreSQL `127.0.0.1:5432`; only Nginx
listens externally. Tailscale Model A (proposed, ADR-19): `tag:wazuh → tag:soar:443`, `tag:soar → tag:wazuh:9200`; no
subnet routes. The app never reads `X-Forwarded-For` values itself; Nginx overwrites the header for the webhook.

## 6. Webhook protection (`soc_dashboard/webhook_guard.py`)
Credential required for proxied/remote requests or with `SOC_ALLOW_REMOTE` / `SOAR_WEBHOOK_REQUIRE_AUTH`; missing
configuration ⇒ 503 (fail-closed). Constant-time token compare, HMAC-SHA256 of the body, streamed size limit
(256 KiB; Nginx location matches), schema/depth/key limits, per-client rate limit, metadata-only logging. 202 only after
a durable commit; persistence failure ⇒ 503.

## 7. Replay protection
`X-SOC-Timestamp` window (±300 s; `SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true` makes it mandatory). HMAC v2 (W-05, ADR-44):
`X-SOC-Signature-V2: v2=HMAC(key, timestamp "." body)` binds the timestamp to the body, so a captured request cannot be
replayed later with a fresh timestamp; the repository sender sends v1 and v2. `SOAR_WEBHOOK_HMAC_V2_REQUIRED=true`
refuses v1-only requests (set it once the Wazuh side runs the updated sender). Inside the ±300 s window a replay is
answered `DUPLICATE` by idempotent dedup (fingerprint + alert id).

## 7a. Analyst workflow guard (WF-01, ADR-44)
`PATCH /api/v1/recommendations/{id}/status` refuses pipeline-only statuses (`RECEIVED` … `RECOMMENDED`, `FAILED`: 400)
and refuses closing/de-escalating an `ESCALATED` case whose human-requested approval is still `PENDING` (409): the
approval is decided through the Four-Eyes endpoint first. Case tasks accept a closed status vocabulary; unknown task ⇒ 404.
Login brute force: per-account lockout in the application + Nginx `soar_auth_limit` 10 attempts/min per client IP.

## 8. Data provenance (AGENTS.md §2.3)
Tiers: `REAL_OPERATIONAL_TELEMETRY`, `AUTHORITATIVE_PUBLIC_KNOWLEDGE` (SKG read-only), `PUBLIC_DEMONSTRATION_DATASET`,
`SYNTHETIC_TEST_FIXTURE`, `UNKNOWN_PROVENANCE`. Synthetic data is never labelled live. Push: `live` only for an explicit,
unambiguous, authenticated declaration; conflicts/unknown values ⇒ non-live with a reason in `_ingest_provenance`. Pull:
`live` because the channel is authenticated TLS to the configured Indexer. Replay: `source_mode="replay"`.

## 9. Audit
`soar_audit_logs` and `iam_audit_logs` are append-only via PostgreSQL triggers (migration `b8d4f6a0c2e3`; not yet
applied to live DBs — DB-01). Logs record actors, decisions and metadata, never secrets or full payloads.

## 10. Advisory-only response policy
Recommendations carry `executed: false`; nothing in ingestion, pull or AI paths executes containment. Live active
response through the Manager API exists only behind `SOAR_EDR_LIVE_RESPONSE_ENABLED` plus Four-Eyes and is off.
Agents must never trigger active response, block IPs, kill processes or attack lab systems.

## SEC-05 credential exposure report (2026-11-28, no values reproduced)
| Location | What | Impact | Status |
|---|---|---|---|
| `soc_dashboard/web/login.html` (tracked; in public git history) | 10 demo account passwords for 10 roles incl. break-glass and super admin | anyone can log into any environment still using them | removed from the working tree (SEC-01); **history unchanged ⇒ rotate/remove the accounts (A-04)** |
| `scripts/seed_demo_users.py`, `capture_mission_4n8_screenshots.py` (removed 2026-12-07, HEALTH-01), `scripts/capture_mission_4n8_1_screenshots.py`, `scripts/capture_mission_4n10_screenshots.py`, `scripts/benchmark_mission4n8_performance.py` (untracked) | same values as literals | would be published by a careless `git add` | replaced by `scripts/_demo_credentials.py` (`SOAR_DEMO_PASSWORD_<USER>` / `SOAR_DEMO_PASSWORD`) |
| former `IMPLEMENTATION_REPORT.md`, `UNIFIED_FRONTEND_IAM_REPORT.md` (deleted 2026-11-29) | same values in tables | in public git history | redacted in the working tree; history unchanged |
| `.env.example` | placeholders only | none | checked |
| `/api/soar/config` | operational settings | no secret fields in `config_store` | checked |
| logs | `log_event` sanitised (ADR-29); no password/token logging found by grep | — | checked (grep, not exhaustive) |
Guard: `tests/test_sec05_demo_credentials.py` fails if any published value (stored only as SHA-256) reappears in code.
