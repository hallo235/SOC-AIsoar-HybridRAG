# STATE — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-12-01 (Agent Core: four role agents, independent QA, Failure KB)
**Rule:** facts only, each with a label; older history lives in git. Update when status changes.

## 1. Snapshot
| Item | Value |
|---|---|
| Working branch | `release/2026-11-28-baseline` (pushed; PR open against `main`) — the single working line |
| Last pushed commit | `ad96ee8` pushed; AGENT-01 committed locally, NOT pushed (mission rule: push needs separate approval); patch `soar-patch-45b20da0781d` is the last code-only patch |
| Uncommitted work | none after the AGENT-01 commit |
| Staging/production host | patch `b5f6a29a0dec` applied 2026-12-01 (owner; VERIFIED: services active, API READY, dead-letter 0); `soar_db` at `d3f5a7b9c1e2`; AI NOT_CONFIGURED on the VM; EDR live response OFF |
| Alembic head | `f6b2c8d4e0a1` (ADR-48 agent tables, 2026-12-01; code-only patches refuse this head: the VM needs a full release + `alembic upgrade head`) |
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

## 2b. Weighted scorecard 2026-12-01 after AGENT-01 (mission matrix; independent QA by 5 agents)
| Category (weight) | Score | Evidence | Defects / limits | Confidence |
|---|---|---|---|---|
| Business workflow (20) | 17 | L1 15 scenarios (`test_qa_agent_l1.py`), L2 investigation/hunt/response (`test_qa_agent_l2.py`), handoff L1→L2 and Dev→Admin with Four-Eyes | rules-only on real data; no live-alert TP/FP study | medium |
| Backend & API (15) | 13 | full suite 1822 passed / 0 failed; agent API auth, 429, 413, IDOR 404 | agent routes not exercised over HTTP on PostgreSQL | high |
| Frontend UX (15) | 12 | headless Edge: UI audit 3 roles × 3 widths 0 failures; agent panel 30 visual cases 0 failures; UI-QA-1..10 fixed and re-verified | SOAR Dev workspace not browser-tested (no demo account) | medium |
| Data integrity (15) | 12 | REAL PG 18: migrations up/down/up, constraints, handoff race, `alembic check` clean, 72 + 99 PG tests | Neo4j/Chroma consistency and reconciliation not tested | medium |
| AI agent quality (15) | 10 | grounded findings with tool refs, confidence cap, unobserved tactics never asserted, LLM guards (unknown IP / execution claim) | real Gemini wording never evaluated (demo/test = AI_DEGRADED); small scenario set | low |
| Security & RBAC (15) | 13 | `test_qa_agent_admin_security.py`: no escalation, no Four-Eyes bypass, secrets redacted, no write tool | shared demo password on staging (A-04) | high |
| Performance & cost (5) | 4 | chat p50 26–62 ms, max 79 ms (demo, deterministic path) | latency with Gemini not measured | medium |
| **Total** | **81 / 100** | quality gate 80–89: targeted optimisation required | no critical security defect open | |

## 3. Latest verified test results
| Date | Command | Result |
|---|---|---|
| 2026-12-01 | `python -m pytest -q -p no:cacheprovider -rf` (deselect WinError 10053 flake) | **1822 passed, 0 failed, 52 skipped** |
| 2026-12-01 | `SOAR_EPHEMERAL_PG_URL=…/soar_agentfix_ephemeral` (REAL PostgreSQL 18, head `f6b2c8d4e0a1`): 9 PG files + agent/QA files | **72 passed, 2 skipped (live Indexer BLOCKED)**; **99 passed** |
| 2026-12-01 | `D:/soar-tools/ui_regression_audit.py` + `qa_ui/agent_*_v2/v3.py` (independent UI QA) | 0 failures |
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
1. Owner: decide when to push AGENT-01 and release it; it needs a FULL release with `alembic upgrade head` (new head), not a code-only patch.
   `soar-patch-45b20da0781d` remains valid for the VM until then.
2. Active response S4/S7: DECIDED and wired (ADR-47, off by default); S4 live test from the SOAR host after the `.env` setup; S7 waits for the lab's netsh dry-run.
3. Owner: A-04 (published-password accounts) — staging passwords were reset 2026-11-30 to one shared demo password,
   acceptable only for the lab demo (one person can act as L1 and L2).
4. Partner: Indexer pull prerequisites D1–D4 (W-02), then the live tests (W-03).
