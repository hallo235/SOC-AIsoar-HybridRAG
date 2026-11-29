# STATE — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-29 (release branch is the single working line; working tree cleaned)
**Rule:** facts only, each with a label; history lives in git and `docs/archive/`. Update when status changes.

## 1. Snapshot
| Item | Value |
|---|---|
| Current branch | `release/2026-11-28-baseline` (pushed; PR open against `main`). `docs/documentation-consolidation` keeps 18 local commits with tailnet identifiers — never push it |
| Last verified code commit | `dc423df` — GitHub Actions run 46223706082 green (offline-tests 1523 passed + postgres-integration); local suite with requirements-pinned deps (Starlette 1.10) 1523 passed |
| `main` | `af33651` (unchanged; nothing pushed) |
| Uncommitted work | none on the release branch (`git status` clean, 2026-11-29). The old working tree is kept in `git stash` (`pre-cleanup snapshot 2026-11-29`) and in local backups; 426 of its 434 changed files were byte-identical to `dc423df`, the other 8 were older copies. `docs/archive/`, `reports/`, `artifacts/` stay ignored and untracked |
| Phase | Realtime Wazuh push → SOAR VERIFIED on staging (2026-11-28); code-only patch `soar-patch-dc423df372c2` built, not yet applied on the VM |
| Overall status | **STAGING LIVE (push path)** — Indexer pull path still BLOCKED on the partner (W-02/W-03) |
| Alembic code head | `d3f5a7b9c1e2` (`soar_ai_usage`, uncommitted, ADR-34) ← `c9e2a4f6b8d1` (Indexer pull checkpoints) ← `b8d4f6a0c2e3` ← `a7c3e5d9b1f2` ← `f4a91b2c3d4e` … |
| SQLAlchemy tables | 27 (metadata count, 2026-11-27) |

## 2. Completed (recent, with evidence)
| Work | Status | Evidence |
|---|---|---|
| Durable queue: single lease/fencing contract, `process_sync` no longer steals leases, no silent RAM fallback | TESTED (SQLite + isolated PostgreSQL 18) | commit `73ebce8`; `tests/test_mission4n40_queue_contract.py`, `tests/test_mission4n40_pg_queue_concurrency.py` |
| Webhook: credential mandatory behind proxy, 503 on persistence failure, 202 only when durable, streamed size limit | TESTED (local) | `tests/test_mission4n40_webhook_security.py` |
| Live provenance only from explicit authenticated declaration | TESTED | same file, `TestProvenance` |
| Source-aware fingerprint (wazuh-alert-v2 + legacy lookup) | TESTED | `tests/test_mission4n40_queue_contract.py::TestFingerprint` |
| Wazuh Indexer pull client, puller, checkpoints (migration `c9e2a4f6b8d1`) | TESTED with MOCK Indexer + isolated PostgreSQL | commit `499a7d2`; `tests/test_mission4n40_wazuh_indexer.py`, `tests/test_mission4n40_pg_checkpoints.py` |
| Layered 10-step Indexer health check, wired into `/api/v1/integrations/health` | TESTED with MOCK | commit `cb2b9be`; `tests/test_mission4n40_wazuh_indexer_health.py` |
| Gemini model routing centralised in `soar/gemini_models.py` (2026-11-26) | IMPLEMENTED, uncommitted | `reports/gemini-model-migration/` |
| 4N.38 security fixes (write-permission routes, append-only audit triggers, isolated-DB guard) | TESTED | `docs/archive/engineering/missions/mission_4n38/` |
| 4N.39 evidence-based integration health, hardened Wazuh sender, Tailscale package | TESTED (offline) | `docs/infrastructure/tailscale/`, `tests/test_mission4n39_*.py` |

## 3. In progress
- Apply `soar-patch-dc423df372c2` on the VM and measure (owner) — see [HANDOFF.md](HANDOFF.md).

## 4. Blocked (needs people)
Infrastructure partner: read-only Indexer account, Indexer CA (with RFC 5280 key identifiers), ACL
`tag:soar → tag:wazuh:9200`, real index mappings, integratord retargeted from `:8443` to `https://<soar>:443/api/webhook/wazuh`,
trust of the SOAR certificate, authorisation for a controlled test alert.
Owner: apply the code-only patch on the VM, production `.env` webhook token, migration of live
`soar_db` (DB-01), Gemini billing/key rotation (GEM-02/03), staging/production host access (RUN-01).
Task IDs and details: [TASKS.md](TASKS.md).

## 5. Latest verified test results
| Date | Command | Result |
|---|---|---|
| 2026-11-29 | GitHub Actions on `dc423df` (Ubuntu, `SOC_IAM_STRICT=true`) | **1523 passed, 33 skipped**; postgres-integration PASS |
| 2026-11-29 | `.venv` from `requirements.txt` (Starlette 1.10.0): `python -m pytest -q --ignore=tests/live` | **1523 passed, 0 failed, 33 skipped** |
| 2026-11-27 | `SOAR_EPHEMERAL_PG_URL=…soar_4n40_ephemeral python -m pytest -rs -q` (tree of `cb2b9be`) | **1208 passed, 1 failed, 7 skipped** (227.9 s) |
| 2026-11-27 | Alembic full chain on empty isolated PostgreSQL 18 + downgrade/upgrade round-trip | PASS (20 PostgreSQL tests) |
| 2026-11-27 | `python -m pytest -rs -q` on the docs branch (no PostgreSQL URL) | 1188 passed, 1 failed (same vmrun test), 27 skipped |
| 2026-11-27 | `python scripts/documentation/run_all_checks.py` on the docs branch | 4/4 PASS |
The single failure is pre-existing and unrelated: `test_mission4d_live_intelligence_graph.py::test_wazuh_hypervisor_probe_accuracy`
(`vmrun list` output not decodable as cp1258). Skips: live tests (need `SOAR_LIVE_TESTS`), POSIX file modes,
`SOAR_POSTGRES_INTEGRATION_TESTS`, 2 real-Wazuh tests (BLOCKED).

## 6. Production and infrastructure
- **2026-11-28 14:13–14:19 UTC — Wazuh → SOAR realtime path VERIFIED (owner + partner, live infrastructure):** tailnet (via DERP) + TCP 443 + TLS against the lab CA (`Verify return code: 0`) + token/HMAC (`202 Accepted`) → durable queue → worker → one recommendation per Wazuh event id (37 at 14:13–14:15, 107 in the console at 14:19; SQLi T1190, XSS T1059, scanner T1595; < 1 s receive→recommendation) → console over WebSocket (`REALTIME`). **LIVE confirmed ~14:30 UTC:** after the partner switched the sender to `source_mode=live`, 90 live queue rows → 90 live recommendations (1:1); console badge `WAZUH: RECEIVING` (evidence-based, UI-06) and `REALTIME`. Open: rotate the webhook key (exposed in a chat).
- **2026-11-28 staging deploy VERIFIED (owner-run):** release `64cf494f0057` (`VERSION.json`) on `/opt/soc-aisoar`; `soar_db` at `d3f5a7b9c1e2`; liveness/readiness 200; HTTPS 303 to login; `soar-api`/`soar-worker` active; backup `soar_db_backup_20261128_093746Z.sql.gz` restore-tested. Wazuh push/pull still BLOCKED (W-01/W-02); demo-password rotation (A-04) still open.
| Item | Status |
|---|---|
| Ubuntu SOAR host `<soar-tailnet-ip>` (`/opt/soc-aisoar`) | NOT VERIFIED — no agent access; 4N.40 code not deployed |
| Earlier "staging VM `<lab-lan-ip-131>`" | NOT VERIFIED — unreachable on 2026-11-25. **Conflict:** older docs call it staging; the 4N.40 brief calls `<soar-tailnet-ip>` production. Whether they are the same machine is unknown (owner to confirm). |
| Live `soar_db` migration state | NOT VERIFIED (last seen `f4a91b2c3d4e` in 4N.32); upgrading applies Four-Eyes CHECK, audit triggers, checkpoints |
| Tailscale SOAR ↔ Wazuh | PARTIALLY VERIFIED by the partner only (reported `tailscale ping` OK, ACL OK, `:8443` refused); not observed by an agent |
| Wazuh push into SOAR | BLOCKED BY EXTERNAL INFRASTRUCTURE (sender targets :8443; design is :443) |
| Wazuh Indexer pull | BLOCKED BY EXTERNAL INFRASTRUCTURE (D1–D4 in [integrations/WAZUH.md](integrations/WAZUH.md)) |
| Neo4j Aura / ChromaDB contents | NOT VERIFIED since 4N.35 (claimed 218–221 nodes, 24 chunks) |
| Live Gemini | PARTIALLY VERIFIED 2026-11-26 (3.5/3.1-flash-lite respond on the Free Tier key) |

## 7. Open defects (top; full list in TASKS.md)
| ID | P | Defect | Label |
|---|---|---|---|
| SEC-01 | P0 | `soc_dashboard/web/login.html` ships plaintext demo passwords for every role | FIXED locally 2026-11-28 (uncommitted); copies remain in scripts/archive (SEC-05) and git history (rotate, A-04) |
| CRED-02 | P1 | Staging may hold accounts with passwords published in this public repo | NOT VERIFIED |
| AI-01 | P1 | Live Gemini path bypassed schema validation, cache and token budget | FIXED locally 2026-11-28 (ADR-33, uncommitted) |
| SEC-02 | P2 | `?token=` accepted on every route (token in logs/Referer) | FIXED locally 2026-11-28 (uncommitted) |
| W-05 | P2 | Webhook timestamp not covered by HMAC (replay mitigated only by dedup) | VERIFIED (code) |
| RAG-01 | P2 | Vector/graph evidence labelled `OBSERVED_FACT` | FIXED locally 2026-11-28 (origin-derived category, uncommitted) |
| AI-05 | P1 | AI-01 recorded `success` in lowercase → counted as errors → circuit breaker opened after 5 successful calls; usage visible only in the calling process | FIXED locally 2026-11-28 (ADR-34, `soar_ai_usage`, uncommitted) |
| AI-03 | P2 | Single-flight follower could call the model and release the leader's entry; none on the production path | FIXED locally 2026-11-28 (ADR-34, uncommitted) |
| PI-01 | P2 | Legacy prompt (`SOAR_PROMPT_VERSION=1.0.0`) let alert/evidence text close the UNTRUSTED_DATA frame | FIXED locally 2026-11-28 (sanitised; v2/v3 were already safe) |
| AI-06 | P1 | Breaker had no half-open state (all callers probe at once), one counter for all providers; daily limit summed a bounded list | FIXED locally 2026-11-28 (ADR-35, uncommitted) |
| PI-02 | P1 | Disguised delimiters (full-width/zero-width/spaced) and unsanitized host/IP/evidence-id fields; model could waive approval flags | FIXED locally 2026-11-28 (ADR-35, uncommitted) |
| RAG-03 | P2 | Analyst `authoritative_knowledge`/`correlations` always empty in the pipeline; unverified retrieval called authoritative | FIXED locally 2026-11-28 (ADR-35, uncommitted) |
| SEC-06 | P2 | Any authenticated user could wipe the AI cache via `/api/ai/cache/invalidate` | FIXED locally 2026-11-28 (uncommitted) |
| APR-01 | P1 | Concurrent approvers in two API processes: last decision overwrote the first; stale payload could reopen | FIXED locally 2026-11-28 (ADR-36; PG race test; uncommitted) |
| IAM-01 | P2 | 6 legacy roles still seeded next to the 5 canonical roles | VERIFIED (code) |

| Q-01 | P1 | Same-process retry after a post-ingestion failure marked PROCESSED without recommendation | FIXED locally 2026-11-28 (reproduced first) |
| W-08 | P1 | Indexer TLS strictness depended on the Python version | FIXED locally (ADR-31); host OpenSSL must be ≥ 3.0 |
| W-09 | P1 | Sync webhook path: 500 after durable commit; recovery depends on the worker | code FIXED (ADR-32); worker/DLQ on Ubuntu NOT VERIFIED |

## 8. Immediate next priorities
1. Owner: approve and deploy 4N.40 with `SOAR_WEBHOOK_TOKEN` set (W-04); partner then retargets push to :443 (W-01)
   and provides pull prerequisites D1–D4 (W-02); then run `tests/test_mission4n40_wazuh_indexer_live.py` on Ubuntu (W-03).
2. Agent: SEC-01 (remove plaintext credentials from `login.html`), then AI-01.
3. Owner: decide on committing the ~290 legacy paths (GIT-01) and on deploying branch `feature/wazuh-live-integration`.
