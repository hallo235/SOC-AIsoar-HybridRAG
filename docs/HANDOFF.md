# HANDOFF — cross-session / cross-agent continuity

**Project:** SOC-AIsoar-HybridRAG · **Updated:** 2026-12-01 by the lead agent (AGENT-01)
A handoff is navigation, not proof: re-check git state, the files and the tests before continuing.
Session diaries are not kept here (CLAUDE.md §6); history is in git and [decisions/ADR.md](decisions/ADR.md).

## 1. Context
| Item | Value |
|---|---|
| Branch | `release/2026-11-28-baseline` (single working line; everything committed and pushed; PR #1 open against `main`, not merged) |
| Latest patch | `D:/soar-release/soar-patch-45b20da0781d.tar.gz` (commit `45b20da`: layout fix, EDR-AR-03, WF-02) — built, not yet applied (staging runs `b5f6a29a0dec`) |
| Staging host | runs patch `b5f6a29a0dec` (applied 2026-12-01 00:06 +07 by the owner: 7/7 steps, services active, API READY, queue 0, dead-letter 0; backup `/opt/soc-aisoar-code-prepatch-20261130T170608Z.tgz`); CLI installed; EDR live response still OFF (no `.env` values yet) |
| Not part of git | `D:/soar-demo` (demo DBs + `credentials.local.json`), `D:/soar-release` (patches), `D:/soar-backups`, `D:/soar-tools` (Playwright audit), `D:/soar-secrets/soar_response.env` (partner Wazuh API account, ACL = owner only; owner: kept for the demo, no rotation), `git stash@{0}` |
| Owner authorization | full permission until the owner declares the project done; hard constraint: keep the Ubuntu ↔ partner Wazuh link working |
| Never push | local branch `docs/documentation-consolidation` (tailnet identifiers) |

## 2. Done 2026-11-29 → 2026-11-30 (TESTED locally; see TASKS for evidence)
| ID | What | ADR |
|---|---|---|
| CLI, IAM-DEL-01, RBAC-LP-01, OSG-01, PB-GOV-01, KB-GOV-01, LAB-01, PERF-01, MAINT-01, DEMO-01, DOC-02 | 2026-11-29 feature work | 37–43 |
| W-05, WF-01 | HMAC v2 timestamp-bound webhook signature; escalated case with PENDING approval cannot be closed | 44 |
| EDR-AR-01/02 | active-response contract from the lab's evidence (srcip in `alert.data`, SOAR-side allowlist, SUBMITTED not success, dedup inside 900 s, no API unblock, OS family); 651/652/100150 handled as response telemetry; real curl samples matched | 45 |
| PATCH-01 | `apply_patch.sh` import check isolated (first real run failed on `/data`) | — |
| APR-02 | expired approvals are EXPIRED everywhere (list, KPI, WF-01 guard) | — |
| UI-05, NOTIF-01 | Sign out always visible; working notification bell; fixed workspace label | — |
| I18N-01, TIME-01 | Vietnamese display layer (VI/EN toggle); exact local times; day headings | — |
| LIVE-01, NEW-01 | live-only console by default (`SOAR_CONSOLE_LIVE_ONLY`), simulator refused; BACKLOG vs "new today"; model id hidden | 46 |

## 3. Verification (actual results, 2026-11-30)
| Command | Result |
|---|---|
| `python -m pytest -q -rf -p no:cacheprovider` (strict IAM) on `1721947` | 1662 passed, 0 failed, 34 skipped |
| `D:/soar-tools/browser_audit.py` (isolated demo, fixed accounts) | soc1 7, soc2 9, admin 6 views; 0 JS errors; 0 HTTP 5xx |
| staging host (owner output) | patch `9bf095ce48bf` APPLIED; services active; API READY; queue 0, dead-letter 0; AI NOT_CONFIGURED (no Gemini key on the VM) |
| GitHub Actions | green up to `bf459aa` (later commits not checked) |
| not done | PostgreSQL ephemeral run of APR-02/LIVE-01 count paths; any live active-response call (gateway off, owner decision) |

## 3b. AGENT-01 (2026-12-01) — Agent Core, four role agents (ADR-48)
| Item | Value |
|---|---|
| Code | `soar/agents/` (profiles, tools, analytics, runtime, store), `soc_dashboard/routes/agent_routes.py`, `soc_dashboard/web/soc1-agent.js`, migration `f6b2c8d4e0a1` |
| Tests | `tests/test_agent_core.py`, `tests/test_qa_agent_l1.py`, `tests/test_qa_agent_l2.py`, `tests/test_qa_agent_admin_security.py`, `tests/test_qa_agent_soar_data.py` (independent QA, defects kept as regressions) |
| Failure memory | `docs/quality/FAILURE_KB.md` (70 entries; read the component's entries before changing it) |
| State | committed locally, NOT pushed (mission rule); not deployed; scorecard 81/100 in STATE §2b |
| Open | real Gemini phrasing never evaluated; SOAR Dev workspace not browser-tested (no demo account); Neo4j/Chroma consistency not tested |

## 4. Exact next action
1. Owner: say when to apply `soar-patch-45b20da0781d` (same steps as `deploy/ubuntu/HUONG_DAN_LENH_UBUNTU.md` A2–A4);
   after it, only live alerts are shown (non-live records stay in the database).
2. DECIDED 2026-11-30: controlled execution through Four-Eyes for S4/S7, off by default (ADR-47, wired). Next: set the
   `.env` values on the VM (account, CA, agents, rule ids, never-block list), enable, run the S4 live test plan.
3. Partner: dc01/netsh measured live (lab 98d7245; SOAR side = EDR-AR-03, 100151/100152). The lab snapshot waits for SOAR's
   confirmation. The `soar_response` password is final for the demo (owner decision 2026-12-01).
4. Optional: run the PostgreSQL ephemeral suite (`SOAR_EPHEMERAL_PG_URL`) for the new count paths; TP/FP evaluation on
   the live staging alerts; Gemini key on the VM if AI analysis is wanted in the demo.

Local tools: Playwright in `D:/soar-tools/venv` (system Edge) with `browser_audit.py`; demo server
`bash scripts/demo/run_demo.sh D:/soar-demo` (sets `SOAR_CONSOLE_LIVE_ONLY=false`).
