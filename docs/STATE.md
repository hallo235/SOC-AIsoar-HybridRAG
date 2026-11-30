# STATE — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-30 (staging patched, live-only console, Vietnamese UI, active-response contract)
**Rule:** facts only, each with a label; older history lives in git. Update when status changes.

## 1. Snapshot
| Item | Value |
|---|---|
| Working branch | `release/2026-11-28-baseline` (pushed; PR open against `main`) — the single working line |
| Last pushed commit | everything committed and pushed (latest feature commit `1721947`); patch `soar-patch-b5f6a29a0dec` built, not applied (owner: wait) |
| Uncommitted work | none |
| Staging/production host | patch `b5f6a29a0dec` applied 2026-12-01 (owner; VERIFIED: services active, API READY, dead-letter 0); `soar_db` at `d3f5a7b9c1e2`; AI NOT_CONFIGURED on the VM; EDR live response OFF |
| Alembic head | `d3f5a7b9c1e2` (no migration in the 2026-11-29 work) |
| Overall status | **STAGING LIVE (Wazuh push path VERIFIED 2026-11-28)** — Indexer pull BLOCKED on the partner (W-02/W-03) |
| Demo environment | fixed accounts `admin` / `soc1` / `soc2`, isolated DBs outside the repo, `bash scripts/demo/run_demo.sh` (DEMO-01) |

## 2. Audit 2026-11-29 (second pass; measured on the demo server with the fixed accounts)
| Area | Before | Now | Evidence | Remaining limit |
|---|---|---|---|---|
| Authorization & least privilege | 9.0 | 9.0 | live matrix (ADR-38); browser: analysts see one workspace, URL forcing blocked, simulator hidden | legacy roles unchanged; A-04 on staging |
| Data truthfulness | 8.5 | 9.0 | lab contract 13/13 rules (was 4/13, ADR-42); registry drives steps/containment and the AI analysis; KPIs/OSG counted | contract not yet seen on live lab alerts |
| Business workflow per role | 8.5 | 9.0 | 6 lab playbooks (network/AD); browser 22/22 views, 0 JS errors; every action persisted | — |
| Dashboard performance | 8.0 | 9.0 | 500-row summary at 600 alerts 683 → 176 ms (PG path verified); console 72 KB gzip | — |
| CLI | 8.5 | 9.0 | console + admin + incidents/graph/audit; 33 end-to-end tests; `--help` 0.22 s | not yet run on Ubuntu |
| Reliability & operations | 8.0 | 8.5 | patches carry `playbooks/`; truthful health; PostgreSQL suite 1618 passed | the VM still runs `64cf494` (owner action) — 9.0 needs the patch applied and verified |
| Tests | 9.0 | 9.5 | 1591 passed (SQLite) and 1618 passed (PostgreSQL 18), 0 failed; mutation checks | — |
| Maintainability | 7.5 | 8.5 | console split into html/css/js; ADRs; docs v2 | `soc1.js` is still one 159 KB file |
| Integration | 5.0 | 5.0 | push VERIFIED on staging | Indexer pull BLOCKED (partner) |
| **Overall** | ≈ 8.3 | **≈ 8.8** | | |

## 3. Latest verified test results
| Date | Command | Result |
|---|---|---|
| 2026-11-30 | `python -m pytest -q -rf -p no:cacheprovider` (strict IAM) on `1721947` | **1662 passed, 0 failed, 34 skipped** |
| 2026-11-30 | headless Edge audit, fixed accounts (`D:/soar-tools/browser_audit.py`) | soc1 7, soc2 9, admin 6 views; 0 JS errors; 0 HTTP 5xx |
| 2026-11-29 | `python -m pytest -q -rf` (strict IAM, requirements-pinned `.venv`, working tree of today) | **1591 passed, 0 failed, 34 skipped** |
| 2026-11-29 | same + `SOAR_EPHEMERAL_PG_URL=…/soar_perf01_ephemeral` (isolated PostgreSQL 18, migrated to `d3f5a7b9c1e2`) | **1618 passed, 0 failed, 7 skipped** |
| 2026-11-29 | headless Edge audit, fixed accounts (`D:/soar-tools/browser_audit.py`) | soc1 7/7, soc2 9/9, admin 6/6 views; 0 JS errors; 0 HTTP 5xx |
| 2026-11-29 | GitHub Actions on `dc423df` | 1523 passed, 33 skipped; postgres-integration PASS |
| 2026-11-27 | `SOAR_EPHEMERAL_PG_URL=…_ephemeral python -m pytest -rs -q` | 1208 passed, 1 failed (vmrun cp1258), 7 skipped |

Skips: live tests (need `SOAR_LIVE_TESTS`), POSIX file modes, `SOAR_POSTGRES_INTEGRATION_TESTS`, real-Wazuh tests
(BLOCKED). Known Windows-only flake: `test_real_wazuh_sender_to_real_http_server_end_to_end` (WinError 10053).

## 4. Production and infrastructure
| Item | Status |
|---|---|
| Wazuh → SOAR push (token + HMAC, durable queue, worker, console realtime) | VERIFIED 2026-11-28 (owner + partner; `source_mode=live` 90 → 90) |
| Staging deploy `64cf494`, `soar_db` `d3f5a7b9c1e2`, backup restore-tested | VERIFIED 2026-11-28 (owner-run) |
| Wazuh Indexer pull | BLOCKED BY EXTERNAL INFRASTRUCTURE (D1–D4 in [integrations/WAZUH.md](integrations/WAZUH.md)) |
| Operator CLI on Ubuntu (`/usr/local/bin/soar`) | VERIFIED 2026-11-30 (owner: `soar services`, `soar health`, `soar login`, `soar overview`) |
| Code-only patch path (`apply_patch.sh`) | VERIFIED 2026-11-30 (`9bf095ce48bf` applied after PATCH-01; automatic backup) |
| Wazuh active response (`soar_response`, :55000) | contract matched to the lab's real curl samples; live call NOT run (gateway off, owner decision) |
| Neo4j Aura / ChromaDB contents | NOT VERIFIED since 4N.35 |
| Live Gemini | PARTIALLY VERIFIED 2026-11-26 (Free Tier; 3.5/3.1-flash-lite respond) |

## 5. Open defects and risks (full list in [TASKS.md](TASKS.md))
| ID | P | Item | Label |
|---|---|---|---|
| A-04 / CRED-02 | P1 | staging may hold accounts whose passwords were published in this public repo | NOT VERIFIED (owner) |
| IAM-01 | P2 | 6 legacy roles still seeded; not narrowed by RBAC-LP-01 | VERIFIED (code) |
| WEB-RL | P3 | webhook rate limit 120/min per client — owner to confirm the value for production bursts | decision pending |

## 6. Immediate next priorities
1. Owner: apply `soar-patch-b5f6a29a0dec` when ready (live-only console, backlog, Vietnamese UI, fixes).
2. Active response S4/S7: DECIDED and wired (ADR-47, off by default); S4 live test from the SOAR host after the `.env` setup; S7 waits for the lab's netsh dry-run.
3. Owner: A-04 (published-password accounts) — staging passwords were reset 2026-11-30 to one shared demo password,
   acceptable only for the lab demo (one person can act as L1 and L2).
4. Partner: Indexer pull prerequisites D1–D4 (W-02), then the live tests (W-03).
