# SECURITY — baseline

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-27 · Open security tasks: [../TASKS.md](../TASKS.md)
(SEC-*, AI-01, A-09, W-05, CRED-02). Earlier audits: `docs/archive/security/`, `docs/archive/infrastructure/CONNECTIVITY_SECURITY_REVIEW.md`.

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

## 3. Secrets
Never in git, docs, logs, test output or chat. Production values live in `/opt/soc-aisoar/.env` (`root:socgroup 0640`)
and `/etc/soc-aisoar/*` files. `.env.example` holds names only. Before each commit: `gitleaks git --staged --redact`.
The public GitHub history already contains the Neo4j Aura host (no password); see `docs/archive/SECURITY_AUDIT_REPORT.md`.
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
Optional `X-SOC-Timestamp` window (±300 s; `SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true` makes it mandatory). The timestamp is
**not** inside the HMAC (W-05), so the effective replay defence is idempotent dedup by fingerprint.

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
| `scripts/seed_demo_users.py`, `scripts/capture_mission_4n8_screenshots.py`, `scripts/capture_mission_4n8_1_screenshots.py`, `scripts/capture_mission_4n10_screenshots.py`, `scripts/benchmark_mission4n8_performance.py` (untracked) | same values as literals | would be published by a careless `git add` | replaced by `scripts/_demo_credentials.py` (`SOAR_DEMO_PASSWORD_<USER>` / `SOAR_DEMO_PASSWORD`) |
| `docs/archive/IMPLEMENTATION_REPORT.md`, `docs/archive/UNIFIED_FRONTEND_IAM_REPORT.md` (tracked) | same values in tables | in public git history | redacted in the working tree; history unchanged |
| `.env.example` | placeholders only | none | checked |
| `/api/soar/config` | operational settings | no secret fields in `config_store` | checked |
| logs | `log_event` sanitised (ADR-29); no password/token logging found by grep | — | checked (grep, not exhaustive) |
Guard: `tests/test_sec05_demo_credentials.py` fails if any published value (stored only as SHA-256) reappears in code.
