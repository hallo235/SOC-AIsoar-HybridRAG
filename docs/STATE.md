# STATE — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-12-07 (full release 3245204 on the VM, ADR-70/71)
**Rule:** facts only, each with a label; older history lives in git. Update when status changes.

## 1. Snapshot
| Item | Value |
|---|---|
| Working branch | `release/2026-11-28-baseline` (pushed; PR open against `main`) — the single working line |
| Last pushed commit | see `docs/FINAL_RELEASE_REPORT.md` (graduation release 2026-12-04; code up to `9ab7d2e`) |
| VM code (2026-12-03) | code-only patch `e54baff6990a` INSTALLED 19:43 UTC (VERIFIED from owner output: gates OK, READY, queue empty); `SOAR_ASYNC_INGESTION=true`; EDR live response ON, scope agents 001/002, rule ids = every lab rule (ADR-63) |
| Uncommitted work | TRACE-01 / CLEAN-01 (ADR-67, 2026-12-07) — see HANDOFF. VM: code-only patch `88dfd227b34c` (ADR-65/66) installed by the owner 2026-12-04 18:55 (+07) — PARTIALLY VERIFIED (services active, BM25 attack 706, no `+ssc`; APPLIED line/readiness/webhook 202 not yet seen, SKG-02); installed files group/world-writable → PERM-01/F-088 fixed in the builders, VM `chmod go-w` pending |
| Staging/production host | full release `3ada072` installed 2026-12-01 13:11 UTC by the owner with the phase scripts (VERIFIED from phase 3/4 output: migration `d3f5a7b9c1e2 → f6b2c8d4e0a1`, liveness/readiness OK, `soar-api`/`soar-worker`/`nginx` active, Four-Eyes constraint valid, 4 audit triggers, 4 agent tables, queue PROCESSED 493 / DEAD_LETTER 0, no errors); pre-deploy DB backup `soar_db_backup_20261201_131018Z` + code snapshot kept on the VM; AI NOT_CONFIGURED (VM has no outbound DNS); EDR live response OFF; Wazuh push VERIFIED after the install: 4 live alerts 2026-12-01 20:16 (+07) → HTTP 202, queue PROCESSED 4, 4 recommendations, no dead-letter |
| VM code (2026-12-07) | code-only patch `79a70f461569` (ADR-67/68/69, UI-BURST-01) INSTALLED 17:14 (+07) — VERIFIED from owner output: soar-api/soar-worker/nginx active, readiness READY, queue ok (0 pending, DLQ 0, postgresql), worker log `max_processing=300s`; `SOAR_WORKER_PROCESSES` not set (1). EDR reconnect 10:16Z (`vm_connect_edr.sh`): API UP 4.14.11 pinned CA, web01 (001) active, dc01 (002) disconnected; scope 001,002 + 13 lab rules kept; live blocking restored ON |
| VM code (2026-12-07 evening) | FULL release `3245204` installed 13:43 UTC by the lead (phase scripts, owner standing authorisation) — VERIFIED from phase 3/4 output: deploy.sh HEALTHY, `langchain-chroma` installed, `SOAR_WORKER_PROCESSES=2`, warm-up logged, Four-Eyes valid, no errors; first live alert on the new code NOT VERIFIED yet |
| Alembic head | `f6b2c8d4e0a1` in code AND on the VM (since 2026-12-01 13:11 UTC) |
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
| Backend & API (15) | 13 | filtered hermetic suite 1838 passed / 0 failed; agent API auth, 429, 413, IDOR 404 | agent routes not exercised over HTTP on PostgreSQL | high |
| Frontend UX (15) | 12 | headless Edge: UI audit 3 roles × 3 widths 0 failures; agent panel 30 visual cases 0 failures; UI-QA-1..10 fixed and re-verified | SOAR Dev workspace not browser-tested (no demo account) | medium |
| Data integrity (15) | 12 | REAL PG 18: migrations up/down/up, constraints, handoff race, `alembic check` clean, 72 + 99 PG tests; reliability gate isolated PG suites 31 + 21 passed | Neo4j/Chroma consistency and reconciliation not tested | medium |
| AI agent quality (15) | 10 | grounded findings with tool refs, confidence cap, unobserved tactics never asserted, LLM guards (unknown IP / execution claim) | real Gemini wording never evaluated (demo/test = AI_DEGRADED); small scenario set | low |
| Security & RBAC (15) | 13 | `test_qa_agent_admin_security.py`: no escalation, no Four-Eyes bypass, secrets redacted, no write tool | shared demo password on staging (A-04) | high |
| Performance & cost (5) | 4 | chat p50 26–62 ms, max 79 ms (demo, deterministic path) | latency with Gemini not measured | medium |
| **Total** | **81 / 100** | quality gate 80–89: targeted optimisation required | no critical security defect open | |

## 3. Latest verified test results
| Date | Command | Result |
|---|---|---|
| 2026-12-07 | working tree on `fa1833a` + TRACE-01..02, WQ-01, UI-BURST-01, QH-01, QW-02: `python -m pytest -rf -q -p no:cacheprovider` | **2103 passed, 63 skipped, 0 failed** (SQLite hermetic) |
| 2026-12-04 | release HEAD `9ab7d2e`: `python -m pytest -rs -q -p no:cacheprovider` | **2039 passed, 63 skipped, 0 failed** (SQLite hermetic) |
| 2026-12-04 | same suite, `SOAR_EPHEMERAL_PG_URL=…/soar_release_ephemeral` (fresh PostgreSQL 18, migrated to head) | **2095 passed, 7 skipped, 0 failed** (cluster deleted afterwards) |
| 2026-12-03 | browser (isolated :8766 demo copies): ADR-62 / ADR-61 / assistant / INV-01 | 86/86, 64/64, 10/10, 19/19 |
| 2026-12-02 | `b65c262` (ADR-59): `SOAR_EPHEMERAL_PG_URL=…/soar_final3_ephemeral python -m pytest -q` (migrated to head) | **2041 passed, 7 skipped, 0 failed**; browser checks 23/23 + guards PASS |
| 2026-12-02 | final audit of `c327004`: `python -m pytest -q -k "not test_real_wazuh_sender_to_real_http_server_end_to_end"` | **1944 passed, 62 skipped, 0 failed** (SQLite); same with `SOAR_EPHEMERAL_PG_URL` on a fresh PostgreSQL 18 cluster: **1999 passed, 7 skipped, 0 failed** (cluster deleted afterwards) |
| 2026-12-02 | browser guards `D:/soar-tools/qa_ui` (isolated copy of the demo DBs, :8766) | Sign out 38/38, multi-tab L1→L2 flow 24/24, assistant + MTTA 10/10; 0 JS errors |
| 2026-12-02 | `scripts/gemini_model_probe.py` with the rotated key (GEM-03) | `gemini-3.5-flash-lite` HTTP 200, schema OK; `gemini-3.1-flash-lite` 503 (provider overload) |
| 2026-12-01 | `python -m pytest -rs -q -k "not test_real_wazuh_sender_to_real_http_server_end_to_end"` after durable outbox fix | **1838 passed, 63 skipped, 1 deselected, 1 warning**; zero live/real-data access attempts |
| 2026-12-01 | `SOAR_EPHEMERAL_PG_URL=…/soc_reliability_ephemeral python -m pytest -rs -q tests/test_qa_agent_soar_data.py` | **31 passed** on a newly created local PostgreSQL 18 cluster; included L1 review atomicity/concurrency, handoff constraints and duplicate-message integrity handling |
| 2026-12-01 | Isolated PostgreSQL approval first-decision-wins, summary-list and append-only-audit test modules | **21 passed**; case preservation, summary and append-only audit |
| 2026-12-01 | `python -m pytest -q tests/test_agent_core.py -k "handoff_related_alerts or handoff_l1_to_l2"` | **2 passed, 38 deselected**; source-IP-only related alert omitted |
| 2026-12-01 | `python -m pytest -rs -q -k "not test_real_wazuh_sender_to_real_http_server_end_to_end"` after handoff atomicity fix | **1836 passed, 61 skipped, 1 deselected**; zero live/real-data access attempts |
| 2026-12-01 | Same filtered full suite after prior audit-helper fix | **1835 passed, 61 skipped, 1 deselected**; superseded by the latest run above |
| 2026-12-01 | `python -m pytest -rs -q` before audit-helper fix | **1833 passed, 61 skipped, 1 failed**; sole failure `test_real_wazuh_sender_to_real_http_server_end_to_end` with known Windows `WinError 10053` |
| 2026-12-01 | focused approval/case regressions (phase2 approval API, mission3 pipeline, stale case, APR-01 file) | **7 passed, 1 skipped**; PostgreSQL requires unset `SOAR_EPHEMERAL_PG_URL` |
| 2026-12-01 | deterministic offline evaluation on 80 samples | **PASS**; Recall@1 0.9605, threshold 0.60; 53 abstentions, 13 calibrated predictions; not Gemini evidence |
| 2026-12-01 | `tests/test_mission4n26_evaluation_and_calibration.py` + `tests/test_hybrid_rag_and_grounding.py` | **44 passed** |
| 2026-12-01 | `python -m pytest -q -p no:cacheprovider -rs tests/test_agent_core.py tests/test_qa_agent_l1.py tests/test_qa_agent_admin_security.py tests/test_soc_l1_workflow.py tests/test_wf01_workflow_guard.py tests/test_apr01_approval_first_decision_wins.py tests/test_qa_agent_l2.py` | **178 passed, 1 skipped**; `test_apr01_approval_first_decision_wins.py:104` requires `SOAR_EPHEMERAL_PG_URL`; PostgreSQL NOT VERIFIED |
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
| Wazuh Manager API (EDR) | VERIFIED 2026-12-03 (owner output: API 4.14.11 over the pinned lab CA; agent 001 web01 active, 002 dc01 disconnected) |
| Wazuh active response after Four-Eyes | VERIFIED once 2026-12-03 17:28:40Z (lab: iptables DROP on web01, attacker lost connectivity); 651/652 results did not reach SOAR (stuck in the lab's integratord) — NOT VERIFIED |
| Wazuh → SOAR push (token + HMAC, durable queue, worker, console realtime) | VERIFIED 2026-11-28 (owner + partner; `source_mode=live` 90 → 90) |
| Staging deploy `64cf494`, `soar_db` `d3f5a7b9c1e2`, backup restore-tested | VERIFIED 2026-11-28 (owner-run) |
| Wazuh Indexer pull | BLOCKED BY EXTERNAL INFRASTRUCTURE (D1–D4 in [integrations/WAZUH.md](integrations/WAZUH.md)) |
| Operator CLI on Ubuntu (`/usr/local/bin/soar`) | VERIFIED 2026-11-30 (owner: `soar services`, `soar health`, `soar login`, `soar overview`) |
| Code-only patch path (`apply_patch.sh`) | VERIFIED 2026-11-30 (`9bf095ce48bf` applied after PATCH-01; automatic backup) |
| Wazuh active response (`soar_response`, :55000) | contract matched to the lab's real curl samples; live call NOT run (gateway off, owner decision) |
| Neo4j Aura SKG | VERIFIED 2026-12-04 (ADR-65): MITRE ATT&CK Enterprise v20.1 from STIX loaded, 1,939 nodes / 20,670 relationships, 0 non-ATT&CK tactic edges; read back through `Neo4jKnowledgeRetriever` (T1059.001, T1110, T1190, T1047) |
| ChromaDB contents | VERIFIED 2026-12-04 from a read-only copy: 1 collection (3072-dim), 24 chunks, 5 sources, 0 duplicates (ADR-66); semantic retrieval needs Gemini and does not run on the VM |
| Knowledge channel (BM25) | TESTED 2026-12-04 offline (ADR-66): test-split hit@5 1.00 (independent and real lab), 0 % retrieval-induced unsupported licensing; `data/evaluation/knowledge_context_eval_rag_opt01.json` |
| Live Gemini | PARTIALLY VERIFIED 2026-11-26 (Free Tier; 3.5/3.1-flash-lite respond) |

## 5. Open defects and risks (full list in [TASKS.md](TASKS.md))
| ID | P | Item | Label |
|---|---|---|---|
| AUDIT-01 | P2 | Handoff mutations and success IAM audit share one `AgentStore` transaction; audit failure rolls back state. API failure-injection tests cover create/decision | FIXED / TESTED |
| AUDIT-02 | P2 | SQLite-backed L1 review and IAM audit use separate commits; a durable recommendation-DB outbox and Starlette lifespan worker retry audit delivery every 5 seconds. The API errors if its required event remains pending; prolonged IAM unavailability can leave queued work | FIXED / TESTED; SQLite writes are not cross-database atomic |
| HF-04-CORR | P2 | Related-alert references require same provenance/time window, correlation membership and at least two distinct shared entity types; source-IP-only match is excluded | FIXED / TESTED |
| A-04 / CRED-02 | P1 | staging may hold accounts whose passwords were published in this public repo | NOT VERIFIED (owner) |
| IAM-01 | P2 | 6 legacy roles still seeded; not narrowed by RBAC-LP-01 | VERIFIED (code) |
| WEB-RL | P3 | webhook rate limit 120/min per client — owner to confirm the value for production bursts | decision pending |

## 6. Immediate next priorities
1. Owner: review [RELIABILITY_RELEASE_GATE.md](audit/RELIABILITY_RELEASE_GATE.md); consider the retry-required SQLite audit recovery limitation before release.
2. Verify the current L1 review → handoff → L2 flow in a browser against an isolated staging build; NOT VERIFIED here.
3. Arrange owner-approved live Wazuh, Gemini and Hybrid RAG verification; NOT VERIFIED in this mission.
4. Owner: decide when to push AGENT-01 and release it; it needs a FULL release with `alembic upgrade head` (new head), not a code-only patch.
   `soar-patch-45b20da0781d` remains valid for the VM until then.
5. Active response S4/S7: DECIDED and wired (ADR-47, off by default); S4 live test from the SOAR host after the `.env` setup; S7 waits for the lab's netsh dry-run.
6. Owner: A-04 (published-password accounts) — staging passwords were reset 2026-11-30 to one shared demo password,
   acceptable only for the lab demo (one person can act as L1 and L2).
7. Partner: Indexer pull prerequisites D1–D4 (W-02), then the live tests (W-03).
