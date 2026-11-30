# HANDOFF — cross-session / cross-agent continuity

**Project:** SOC-AIsoar-HybridRAG · **Updated:** 2026-11-29 by the lead agent
A handoff is navigation, not proof: re-check git state, the files and the tests before continuing.
Session diaries are not kept here (CLAUDE.md §6); history is in git and [decisions/ADR.md](decisions/ADR.md).

## 1. Context
| Item | Value |
|---|---|
| Branch | `release/2026-11-28-baseline` (single working line; pushed up to `4f52991`; PR open against `main`) |
| Committed | the 2026-11-29 work below is commit `9bf095c`, pushed; patch `D:/soar-release/soar-patch-17219470beed.tar.gz` (+ `apply_patch.sh`, `soar-cli.sh`) ready — owner applies it on the VM (no SSH key on the workstation) |
| Not part of git | `D:/soar-demo` (demo DBs + `credentials.local.json`), `D:/soar-release` (patch archives), `D:/soar-backups` (cleanup + archive backups), `git stash@{0}` "pre-cleanup snapshot 2026-11-29" |
| Never push | local branch `docs/documentation-consolidation` (18 commits with tailnet identifiers) |

## 2. Done on 2026-11-29 (TESTED locally; nothing deployed)
| ID | What | Main files |
|---|---|---|
| CLI-01/02 | operator CLI through the API (console + admin), Ubuntu read-only commands, wrapper, lazy package import | `soar/cli*.py`, `soar/__init__.py`, `deploy/ubuntu/soar-cli.sh`, `deploy/ubuntu/deploy.sh` |
| ROLE-WS-01 | workspaces derived from server roles; no role switching for analysts | `soc_dashboard/web/soc1.html` |
| IAM-DEL-01 | account management for the administrator (create/edit/reset/delete-or-retire/unlock) | `soar/iam/rbac_service.py`, `soc_dashboard/iam_routes.py`, `soc1.html` |
| RBAC-LP-01 | least privilege for L1/L2, exact system-role sync, simulate → `telemetry.replay` | `soar/iam/permission_catalog.py`, `soc_dashboard/server.py` |
| OSG-01 | graph from persisted entities | `soc_dashboard/osg_builder.py` |
| PB-GOV-01 / KB-GOV-01 | registry drives recommendations; real playbook test; knowledge releases indexed | `soar/governance/playbook_registry.py`, `playbook_service.py`, `knowledge_service.py`, `soar/orchestrator.py`, `soar/hybrid_rag.py` |
| DEMO-01 | fixed accounts admin/soc1/soc2 | `scripts/seed_demo_users.py`, `scripts/demo/run_demo.sh` |
| login | "Authentication failed" banner hidden until a failed attempt | `soc_dashboard/web/login.html` |
| DOC-02 | documentation v2; archive and finished review files deleted; DEPLOYMENT/STATE/TASKS/SECURITY rewritten | `docs/**`, ADR-37…41 |
| W-05 / WF-01 (A-09) | HMAC v2 timestamp-bound webhook signature (sender + server, `SOAR_WEBHOOK_HMAC_V2_REQUIRED`); escalated case with PENDING approval cannot be closed (409), pipeline statuses refused (400), task status vocabulary; Nginx login 10/min per IP (ADR-44) | `soc_dashboard/webhook_guard.py`, `soc_dashboard/server.py`, `integrations/wazuh/custom-soar-integration.py`, `deploy/ubuntu/nginx-soar.conf`, `tests/test_w05_hmac_v2_replay.py`, `tests/test_wf01_workflow_guard.py` |

## 3. Verification (actual results, 2026-11-29)
| Command | Result |
|---|---|
| `python -m pytest -q -rf` (strict IAM, `.venv` from `requirements.txt`) | 1591 passed, 0 failed, 34 skipped |
| same with `SOAR_EPHEMERAL_PG_URL` (isolated PostgreSQL 18) | 1618 passed, 0 failed, 7 skipped |
| headless Edge audit with the fixed accounts | 22/22 views, 0 JS errors, 0 HTTP 5xx |
| lab contract probe (13 partner rules through the real orchestrator) | 13/13 as the contract says (was 4/13) |
| `python -m pytest -q -rf` after W-05/WF-01 (strict IAM, `.venv`) | 1606 passed, 0 failed, 34 skipped (230 s) |
| release dry-run from a dangling snapshot commit (no branch/index change) | `build_release.py` all gates pass (1 alembic head `d3f5a7b9c1e2`, 0 CRLF, 0 import problems); `build_patch.py` 544 KiB |
| not done | anything on Ubuntu; live lab alerts under the new contract |

## 4. Exact next action (owner queue, in this order)
1. **Combined audit** (requested 2026-11-29): EDR readiness for the partner's EDR development + hybrid database
   architecture (PostgreSQL / Neo4j / ChromaDB / SQLite: ownership matrix, every SQLite reference and its purpose,
   cross-database flow, consistency/failure risks, tests with evidence, remediation priority, readiness verdict).
   Audit only: no database removed or replaced without the owner's approval.
2. **Role-based AI agent ecosystem** (mission brief of 2026-11-29): shared Agent Core + SOAR Dev / SOC L1 / SOC L2 /
   Admin agents, backend-enforced tool permissions (user ∩ agent), four-eyes, PostgreSQL sessions, hybrid retrieval,
   console integration, tests, Vietnamese docs. Subagents allowed by the owner. Starts with Phase 0 = item 1.
3. Owner decisions pending: commit + push of the 2026-11-29 work; patch on the VM; webhook rate limit; A-04.

Local tools: isolated PostgreSQL 18 for tests (`initdb` in the session scratchpad, port 55432, DB
`soar_perf01_ephemeral` migrated to head); Playwright in `D:/soar-tools/venv` (system Edge) with `browser_audit.py`.
