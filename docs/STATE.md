# STATE — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-30 (staging patched, live-only console, Vietnamese UI, active-response contract)
**Rule:** facts only, each with a label; older history lives in git. Update when status changes.

## 1. Snapshot
| Item | Value |
|---|---|
| Working branch | `release/2026-11-28-baseline` (pushed; PR open against `main`) — the single working line |
| Last pushed commit | everything committed and pushed (latest feature commit `45b20da`); patch `soar-patch-45b20da0781d` built, not applied (owner: wait) |
| Uncommitted work | none |
| Staging/production host | patch `b5f6a29a0dec` applied 2026-12-01 (owner; VERIFIED: services active, API READY, dead-letter 0); `soar_db` at `d3f5a7b9c1e2`; AI NOT_CONFIGURED on the VM; EDR live response OFF |
| Alembic head | `d3f5a7b9c1e2` (no migration in the 2026-11-29 work) |
| Overall status | **STAGING LIVE (Wazuh push path VERIFIED 2026-11-28)** — Indexer pull BLOCKED on the partner (W-02/W-03) |
| Demo environment | fixed accounts `admin` / `soc1` / `soc2`, isolated DBs outside the repo, `bash scripts/demo/run_demo.sh` (DEMO-01) |

## 2. Self-assessment 2026-12-01 (measured; scale 0–10)
| Area | Score | Evidence | Remaining limit |
|---|---|---|---|
| Authorization & least privilege | 9.0 | role matrix (ADR-38); Four-Eyes in API + store; WF-01/APR-02 | one shared demo password on staging (demo only) |
| Data truthfulness | 9.0 | live-only console (ADR-46); BACKLOG vs new; persisted Wazuh evidence (EVID-01) | — |
| Business workflow per role | 9.0 | escalate → approve → governed block → 651/652 folded (ADR-47) | S4 live run pending; S7 waits for netsh |
| UI stability & usability | 9.0 | UI audit 3 roles × 3 widths, 66 renders, 0 failures; Vietnamese layer; exact times | `soc1.js` still one large file |
| Backend reliability | 9.0 | 1674 passed; patch path verified on staging twice; dead-letter 0 | PostgreSQL ephemeral run not repeated for LIVE-01/APR-02 |
| EDR readiness (Wazuh active response) | 8.5 | contract matched to real curl samples; allowlist, TTL dedup, never-block, strict TLS; UI shows execution | first live call not made yet |
| Integration | 6.5 | webhook push VERIFIED live; AR results pushed by the lab | Indexer pull BLOCKED (partner) |
| **Overall** | **≈ 8.9** | | |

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
1. Owner: apply `soar-patch-45b20da0781d` when ready (layout fix, EDR execution view, dc01/netsh results, status workflow row).
2. Active response S4/S7: DECIDED and wired (ADR-47, off by default); S4 live test from the SOAR host after the `.env` setup; S7 waits for the lab's netsh dry-run.
3. Owner: A-04 (published-password accounts) — staging passwords were reset 2026-11-30 to one shared demo password,
   acceptable only for the lab demo (one person can act as L1 and L2).
4. Partner: Indexer pull prerequisites D1–D4 (W-02), then the live tests (W-03).
