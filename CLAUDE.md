# CLAUDE.md — entry point for Claude Code and every agent

**Project:** SOC-AIsoar-HybridRAG — advisory-only AI SOAR for SOC L1/L2 (Wazuh ingestion → durable PostgreSQL queue →
rules + Hybrid RAG + Google Gemini → human Four-Eyes approval). Details: [docs/PROJECT.md](docs/PROJECT.md).

## 1. Startup reading order (stop when you have enough)
1. This file.
2. [docs/STATE.md](docs/STATE.md) — current status, branch, verified commit, open defects.
3. Your task in [docs/TASKS.md](docs/TASKS.md).
4. [docs/HANDOFF.md](docs/HANDOFF.md) if you continue someone else's work.
5. Only the specialised document your task needs:
   [architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) ·
   [architecture/DATA_FLOW.md](docs/architecture/DATA_FLOW.md) ·
   [integrations/WAZUH.md](docs/integrations/WAZUH.md) · [security/SECURITY.md](docs/security/SECURITY.md) ·
   [operations/RUNBOOK.md](docs/operations/RUNBOOK.md) · [operations/DEPLOYMENT.md](docs/operations/DEPLOYMENT.md) ·
   [decisions/ADR.md](docs/decisions/ADR.md) ·
   [quality/FAILURE_KB.md](docs/quality/FAILURE_KB.md) (read the entries of the component you change; a recurrence is a REGRESSION).
6. `git branch --show-current`, `git rev-parse --short HEAD`, `git status -s`, then the actual code.

These documents are the whole documentation (ADR-41). Older reports and mission write-ups were removed from the tree on
2026-11-29; read them from git history only when a task names one.

## 2. Authority hierarchy (higher wins; flag conflicts, never overwrite silently)
1. Source code and executable configuration · 2. verified automated test results · 3. production evidence that was
explicitly inspected · 4. `docs/STATE.md` · 5. `docs/PROJECT.md` · 6. specialised docs (`docs/*/`) ·
7. git history and `reports/` · 8. previous agent summaries and chat handoffs.

Status labels — infrastructure: `VERIFIED`, `PARTIALLY VERIFIED`, `NOT VERIFIED`, `BLOCKED BY EXTERNAL INFRASTRUCTURE`;
implementation: `IMPLEMENTED`, `TESTED`, `PARTIALLY IMPLEMENTED`, `NOT IMPLEMENTED`. A passing unit test is not
production evidence; a handoff is navigation, not proof.

## 3. Mandatory rules
- **Source of truth:** the Windows 11 repository. Ubuntu `/opt/soc-aisoar` is production — never edit it directly;
  deployment needs explicit user approval ([operations/DEPLOYMENT.md](docs/operations/DEPLOYMENT.md)).
- **External infrastructure:** never modify the partner's Wazuh/VMware lab, Tailscale ACLs, firewalls or credentials;
  never launch attacks or active response. Record what you need from them as `BLOCKED` in `docs/TASKS.md`.
- **LLM:** Google Gemini only; model IDs only in `soar/gemini_models.py`; no OpenAI/GPT fallback; on 429/503 degrade to
  `AI_DEGRADED` deterministic triage.
- **Advisory only:** recommendations keep `executed: false`; Four-Eyes (`requested_by != approver`) is enforced in the
  backend and the DB. Authorization lives in Python/PostgreSQL, never only in the UI.
- **Provenance:** synthetic/demo data is never labelled live; `live` needs an explicit, authenticated declaration.
- **TLS/secrets:** never disable certificate verification, never print or commit secrets, never write real
  credentials into docs. The repo is public: never commit the Neo4j host or `.env` values, and do not add new
  hostnames/IPs. Tailscale/LAN identifiers are written as placeholders (`<soar-tailnet-ip>`, `<wazuh-tailnet-fqdn>`,
  `<lab-lan-ip-N>`); the real values live only in `.env` and the owner's private inventory, never in git (release 2026-11-28).
- **Git:** no `reset --hard`, `clean -fd`, force push, or blind deletion (look at the target and its backup first).
  Work on `release/2026-11-28-baseline` (the single working line); commit only when the task or the user allows it;
  never push without approval; never commit other people's uncommitted changes as your own work.
- **Databases:** tests are hermetic (`tests/conftest.py` guards — never remove). Scripts that write to a DB must target
  an isolated DB whose name contains `ephemeral`/`_bench` (`scripts/_test_env_guard.py`). Never touch real
  `data/recommendations.db`, `chroma_db/`, Neo4j or production PostgreSQL.
- **Least privilege (ADR-38):** every role gets exactly the permissions its screens/commands use; a new endpoint declares
  its own permission; the console only mirrors what `/api/v1/auth/me` returns.
- **Demo/test accounts:** only the fixed accounts `admin` (SUPER_ADMIN), `soc1` (SOC_ANALYST_L1), `soc2`
  (SENIOR_SOC_ANALYST) in the isolated demo environment (`bash scripts/demo/run_demo.sh`; passwords in the demo folder,
  never in git). Hermetic tests keep their own `tests/iam_test_support.py` identities.
- **Work style:** read and understand the request and the existing code before changing anything; restate multi-part
  requests; Vietnamese for reports to the owner.

## 4. Agents and ownership
A new session is the lead by default. It may delegate a task to the specialist named in `docs/TASKS.md` or do it
itself while following that specialist's file in `.claude/agents/` for scope and required tests. The lead owns architecture consistency, task assignment, shared interface
contracts, conflict resolution, `docs/STATE.md`, `docs/HANDOFF.md`, `docs/TASKS.md` and `docs/decisions/ADR.md`.
Specialists live in `.claude/agents/`; each file lists the paths it owns. Editing another agent's paths, or changing
a shared contract (queue lease API, webhook contract, fingerprint, DB schema, env variable names), requires the lead to
record the agreement in `docs/decisions/ADR.md` first. Subagents never create their own status/plan/handoff files —
they report to the lead and update their task row in `docs/TASKS.md`.

## 5. Testing requirements
- Full suite: `python -m pytest -rs -q` (hermetic). PostgreSQL-specific claims need
  `SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://…/<name>_ephemeral` (isolated cluster; see RUNBOOK).
- Real-infrastructure tests stay opt-in (`SOAR_LIVE_TESTS=1` + `SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY` + per-file gate)
  and are reported as `BLOCKED` when not run. Never present MOCK results as real.
- Docs: `python scripts/documentation/run_all_checks.py`. Secrets: `gitleaks git --staged --redact` before commits.
- Report exact commands and pass/fail/skip counts. Known Windows-only flake: `test_real_wazuh_sender_to_real_http_server_end_to_end` (WinError 10053).

## 6. Handoff protocol (mandatory, token-safe)
**Start:** read §1 items 1–4 → check git state → inspect the real files → re-run the relevant tests.
**During:** update your task row status; record decisions in ADR; keep track of modified files; no diaries in
canonical docs.
**Before stopping or when context is running low:** update `docs/HANDOFF.md` (branch, commit, uncommitted files,
done/not done, test commands + actual results, blockers, exact next action), `docs/TASKS.md` (status + evidence) and
`docs/STATE.md` only if project status changed. Never claim completion without evidence.
**On receiving a handoff:** verify git state and the listed files, re-run tests where relevant, continue from the
recorded next action, fix stale docs you find.

## 7. Legacy references
Code comments cite `AGENTS.md §2.x`; [AGENTS.md](AGENTS.md) maps those anchors to the rules above.
