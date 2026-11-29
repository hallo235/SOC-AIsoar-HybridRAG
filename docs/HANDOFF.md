# HANDOFF — cross-session / cross-agent continuity

**Project:** SOC-AIsoar-HybridRAG · **Updated:** 2026-11-27 by the lead agent (Claude Opus 5.5)
**Handoff status:** D-01 documentation consolidation — DONE pending owner review (TASKS status `REVIEW`); validation in §6;
next agent continues with the "Exact next action" (§7). A handoff is navigation, not proof: re-check git state and files.

## 1. Context
| Item | Value |
|---|---|
| Previous role | lead agent / documentation architect (Mission 4N.41) |
| Current task | D-01 in [TASKS.md](TASKS.md) |
| Branch | `docs/documentation-consolidation` (created from `feature/wazuh-live-integration` @ `274bd76`) |
| Commit | `0c385b7` docs consolidation (+ a follow-up commit that only records this SHA) on top of `274bd76`; `main` = `af33651`; nothing pushed |
| Working tree | ~290 pre-existing uncommitted paths from earlier missions (baseline list in the session scratchpad; regenerate with `git status -s`) plus the items in §3 |

## 2. What was done
1. Inventory of 882 Markdown files. 1,006 files were moved in total (Markdown plus evidence JSON/PNG/TXT next to them):
   89 tracked (moved with `git mv`) + 917 untracked.
2. Archive: every file under `docs/` except `docs/infrastructure/tailscale/` (read by `scripts/tailscale/*` and
   `tests/test_mission4n39_tailscale_package.py`), plus `reports/technical_audit/`, moved to `docs/archive/<original path>`;
   `docs/archive/MANIFEST.csv` maps old → new; tracked files moved with `git mv`. 554 relative links rewritten;
   unresolved links before = after = 124 (all pre-existing, inside archived files).
3. New canonical set: `CLAUDE.md`, `AGENTS.md` (pointer keeping §2.x anchors; old v2.2.0 archived locally, untracked
   because it names infrastructure hosts), `docs/PROJECT.md`, `STATE.md`, `TASKS.md`, this file,
   `docs/architecture/{ARCHITECTURE,DATA_FLOW}.md`, `docs/operations/{RUNBOOK,DEPLOYMENT}.md`,
   `docs/integrations/WAZUH.md`, `docs/security/SECURITY.md`, `docs/decisions/ADR.md` (28 ADRs merged from three series).
4. Agents: `.claude/agents/` — backend-api, db-queue, wazuh-integration, hybrid-rag, ai-analyst, soc-frontend, security,
   qa, reviewer (no agent definitions existed before).
5. Validators (`scripts/documentation/*.py`) point at the new canonical set; the Gemini check no longer treats the folder
   name `reports/gemini-model-migration` as a model ID.
6. Doc-path pointers in code updated (comments/docstrings/`--help` only): `soar/cli.py` epilog → RUNBOOK;
   `tests/test_hybrid_rag_and_grounding.py`, `soar/hybrid_rag.py`, `soc_ui.py`, `tests/conftest.py` → `docs/archive/…`;
   `soar/ai_analyst.py` + `soar/prompts/investigation_v3.py` → the 4N.33 evidence folder (the cited report never existed).

## 3. Files changed but deliberately NOT committed (they carry earlier uncommitted work by others)
`README.md` (doc section and badges rewritten on top of pre-existing edits) · `scripts/documentation/*.py` (untracked) ·
`soar/hybrid_rag.py`, `soar/ai_analyst.py`, `soc_ui.py`, `tests/conftest.py` (pre-existing modifications) ·
`soar/prompts/investigation_v3.py` (untracked) · all untracked files under `docs/archive/` (917 files, incl.
`AGENTS_v2.2.0.md`). Tracked archived docs are committed with their HEAD content; their link rewrites remain unstaged.
Committing these is part of A-01 (owner decision).

## 5. Known problems and warnings
- 124 pre-existing broken links inside `docs/archive/` (historical; not fixed on purpose).
- Old scripts still write into pre-archive paths (TASKS A-11): `scripts/continuous_evaluation.py`,
  `scripts/capture_mission_4n8*_screenshots.py`, `scripts/verify_real_browser_workflow_trace.py`.
- `docs/archive/` is mostly untracked: a fresh clone has the canonical docs but not the archive. Back-up tarball of the
  pre-consolidation tree exists only in the session scratchpad (not durable).
- **Prohibited:** deleting `docs/archive/`, committing `docs/archive/AGENTS_v2.2.0.md`, pushing, deploying, editing
  production or the partner lab, disabling TLS verification, removing `tests/conftest.py` guards.

## 6. Final validation run (2026-11-27, actual results)
| Check | Command | Result |
|---|---|---|
| Doc drift validators | `python scripts/documentation/run_all_checks.py` | 4/4 PASS (links, source refs, Gemini IDs, metadata) |
| Relative links, whole repo (excl. `data/`) | link-resolution script over all `*.md` | 863 files; 124 unresolved = exactly the 124 broken before the move (13 in `reports/academic` build-time figures, 111 in `docs/archive`); 0 in canonical docs |
| Secrets | `gitleaks dir <path>` for every new/changed doc path + grep for the Neo4j host | no leaks |
| Test suite | `python -m pytest -rs -q` (no PostgreSQL URL) | 1188 passed, 1 failed (pre-existing vmrun cp1258 test), 27 skipped |
| Synthetic handoff test | fresh agent with only CLAUDE.md, STATE, HANDOFF, TASKS, WAZUH.md | answered all 8 questions correctly; confidence 4/5; its 12 findings were fixed (empty §6, verified-commit ambiguity, SEC-03 double meaning, W-04→W-01 order, lead vs specialist role, SEC-01 acceptance, file counts, hostname rule) except: commit SHA needs `git log`, scratchpad artefacts are not durable, staging-vs-production identity is an open owner question |

## 7. Exact next action
1. Owner: review branch `docs/documentation-consolidation` (one docs commit) and decide whether to merge it into
   `feature/wazuh-live-integration`.
2. Agent without owner input: **SEC-01** (remove plaintext demo credentials from `soc_dashboard/web/login.html`), owner
   `soc-frontend`; then **AI-01**.
3. Owner + partner: W-01/W-02 (Wazuh push to :443 with token; Indexer D1–D4), then W-04 deployment and W-03 live tests.

## 8. References
[../CLAUDE.md](../CLAUDE.md) · [STATE.md](STATE.md) · [TASKS.md](TASKS.md) · [integrations/WAZUH.md](integrations/WAZUH.md) ·
[operations/DEPLOYMENT.md](operations/DEPLOYMENT.md) · `docs/archive/MANIFEST.csv`

## 9. Session 2026-11-28 — W-06 (uncommitted, awaiting owner diff review)
- **Branch/commit unchanged:** `docs/documentation-consolidation` @ `8eacc1f`; nothing committed, pushed or deployed.
- **Done:** raw Wazuh webhook envelope (ADR-29) and Python-3.10-safe timestamp parsing (ADR-30). New: `soar/ingest_envelope.py`,
  `soar/timestamps.py`, `tests/test_raw_wazuh_webhook_ingestion.py`, `tests/test_raw_wazuh_webhook_pg.py`,
  `tests/test_wazuh_timestamp_parsing.py`. Edited: `soc_dashboard/server.py`, `soc_dashboard/webhook_guard.py`,
  `soar/orchestrator.py`, `soar/ingestion.py`, `soar/schemas.py`, `soar/durable_queue.py`, `soar/persistence/store.py`,
  `soar/wazuh_indexer/puller.py`, `soar/correlation.py`, `soar/canonical_event.py`, two existing tests (contract updates).
  Several of these files already carried uncommitted work from earlier missions.
- **Tests (2026-11-28, pre-commit review):** full suite with isolated PostgreSQL — 1321 passed, 1 failed (vmrun cp1258:
  environment — the test itself decodes real `vmrun list` output with the cp1258 locale; not a regression), 7 skipped.
- **Incident:** an ad-hoc probe run outside pytest wrote demo rows (16 queue, 8 alerts/cases/recommendations, 48 case tasks,
  5 approvals; all `simulation`, none executed) into the developer's LOCAL PostgreSQL from `.env` (loopback, not production).
  Not cleaned up — owner decides. Rule: run probes only through pytest (conftest isolates the DB).
- **Next:** owner reviews diff → commit on a feature branch → deploy per DEPLOYMENT.md; confirm Ubuntu `python3 --version`.

## 10. Session 2026-11-28 — W-07 (uncommitted, awaiting owner approval)
- **M1 fixed:** `soar/ingest_envelope.py:effective_source_mode(..., is_mock=)` — a mock queue record never yields `live`
  (envelope metadata or alert claim); callers `soar/orchestrator.py`, `soc_dashboard/server.py`. Tests:
  `tests/test_w07_envelope_trust_boundary.py` (18). Mutation check against the old logic was blocked by the permission
  classifier — not performed.
- **Python 3.10 (real CPython 3.10.22 via uv, isolated venv in the session scratchpad):** timestamp tests 77/77; PostgreSQL +
  timestamp + W-07 suites 144/144; full suite 1315 passed, 2 failed, 30 skipped (no PG URL). New failure on 3.10 only:
  `test_non_rfc5280_leaf_without_aki_is_rejected` — Python 3.10/OpenSSL 1.1.1 does not enable `VERIFY_X509_STRICT` by
  default (TASKS W-08).
- **Python 3.13 full suite with isolated PostgreSQL:** 1339 passed, 1 failed (vmrun cp1258, environment), 7 skipped.
- **A-01 inventory:** `docs/review/A01_BASELINE_INVENTORY.md`.
- **New risk (code reading, not executed):** orchestrator `seen_alerts` is filled before persistence; a retry in the same
  worker process after a post-ingestion failure returns DUPLICATE and the worker marks the item PROCESSED without a
  recommendation (TASKS Q-01).

## 11. Session 2026-11-28 — Batch 1 of the master directive (uncommitted)
- **Doc paths:** the directive's `docs/engineering/{PROJECT_STATE,ARCHITECTURE_MAP,DECISIONS}.md` and `docs/deployment/*`
  map to the canonical `docs/STATE.md`, `docs/architecture/`, `docs/decisions/ADR.md`, `docs/operations/` (ADR-28); no
  duplicate copies were created.
- **Done:** Q-01 (`soar/orchestrator.py`: memory dedup only a fast path; store decides), W-08
  (`soar/wazuh_indexer/client.py`: explicit `VERIFY_X509_STRICT`/`PARTIAL_CHAIN`), SEC-01 (`soc_dashboard/web/login.html`:
  quick-select removed; pre-edit copy only in the session scratchpad).
- **Tests:** 3.13 + isolated PG full suite 1343 passed / 1 failed (vmrun, environment) / 7 skipped; Python 3.10.22 targeted
  196 passed / 1 failed (AKI test: OpenSSL 1.1.1 in the uv build — environment, see W-08).
- **Next batch (no owner input needed):** AI-01 (live Gemini path through schema validation/budget/cache), W-09 code part
  (sync path: after durable commit answer 202 `QUEUED_FOR_WORKER` instead of 500 — contract change, ADR first),
  SEC-02/03/04, then release-from-commit packaging (`git archive <sha>`) for DEPLOYMENT.md.
- **Blocked on owner:** A-01 baseline commits (nothing is deployable from git before it), commit/push approval, W-01…W-04,
  A-02…A-04, Phase 1 Ubuntu output (Python + OpenSSL version, worker status, queue/DLQ state).

## 12. Overnight sprint 2026-11-28 (all uncommitted; nothing staged/committed/pushed/deployed)
- **Done (with tests):** W-08 + ADR-31 (STRICT set, PARTIAL_CHAIN cleared; 3 intermediate-chain tests); SEC-05 (scripts use
  `scripts/_demo_credentials.py`, archives redacted, hash guard test); SEC-02/03/04 (`iam_guard.py`, `server.py`,
  `tests/test_sec02_04_auth_hardening.py`); Q-01 extra evidence (restart, barrier race, lease expiry); W-09 code + ADR-32
  (`tests/test_w09_sync_processing_failure.py`); AI-01 + ADR-33 (`soar/ai_analyst.py`,
  `tests/test_ai01_direct_client_governance.py`); release builder `scripts/release/build_release.py` (+ tests; gate fails on
  HEAD until A-01).
- **Tests:** Python 3.13.2 + isolated PG: 1391 passed / 1 failed (vmrun, environment) / 7 skipped. Python 3.10.22 (uv,
  OpenSSL 1.1.1w) + isolated PG: 1390 passed / 2 failed (vmrun; AKI test = OpenSSL 1.1.1 limitation) / 7 skipped.
- **Not started this sprint:** frontend workstream (no frontend build tooling exists: static HTML/JS, verified with
  `node --check` only for login.html), Neo4j/vector-store audit, RAG evaluation set, AI-02/03/04, RAG-01, observability
  dashboards, integration health beyond 4N.39/4N.40, `docs/deployment/*` (canonical: `docs/operations/`).
- **Next:** owner review → A-01 baseline commits → `build_release.py <sha>` → Phase 1 Ubuntu baseline → deploy plan.

## 13. Engineering marathon v2 2026-11-28 (all uncommitted; nothing staged/committed/pushed/deployed/migrated in prod)
- **Done (with tests):** AI-02/03/04 + ADR-34 (`soar/model_router.py`, `soar/ai_cache.py`, `soar/ai_analyst.py`,
  `tests/test_ai02_03_04_single_flight_and_degradation.py`); RAG-01 (`soar/hybrid_rag.py`,
  `tests/test_rag01_evidence_category.py`); AI-05 persisted usage — `soar_ai_usage` model + migration `d3f5a7b9c1e2`,
  `soar/ai_usage_store.py`, `GET /api/v1/ai/usage` (`soc_dashboard/routes/ai_routes.py`), circuit-breaker status fix in
  `soar/token_budget.py` (`tests/test_ai_usage_persistence.py`, migration verified on isolated PG 18); PI-01 legacy-prompt
  delimiter sanitising (`tests/test_prompt_delimiter_injection.py`); UI-01/02/03 + *AI Usage & Cost* view + removal of
  fabricated hash/version fallbacks in `soc_dashboard/web/soc1.html`, simulator response flags in `soc_dashboard/server.py`
  (`tests/test_soc1_console_contracts.py`, `node --check`).
- **Changed existing tests (contract change, ADR-34):** head assertions in `tests/test_release_builder.py` and
  `tests/test_mission4n40_pg_checkpoints.py` (`c9e2a4f6b8d1` → `d3f5a7b9c1e2`).
- **Not visually verified:** console changes were checked statically and by `node --check` only (running the app would
  touch the real local data stores).
- **Owner decisions:** `soar_ai_usage` retention (proposed 90 days, operator job); migration `d3f5a7b9c1e2` joins the
  A-01 baseline.
- **Tests (final, isolated PG 18 `soar_4n40_ephemeral`):** Python 3.13.2 — 1433 passed / 1 failed (`vmrun` cp1258, environment) /
  7 skipped. Python 3.10.22 (uv, OpenSSL 1.1.1w) — 1432 passed / 2 failed (`vmrun`; AKI test = OpenSSL 1.1.1 limitation) /
  7 skipped. Docs validators pass; gitleaks on the 21 changed files: no leaks. Two existing assertions updated as
  intended contract changes: `tests/test_gemini_catalog_remediation.py` (degraded placeholder abstains) and
  `tests/test_ai01_direct_client_governance.py` (`SUCCESS` status).
- **Next:** owner review of ADR-34 → A-01 baseline (now incl. `soar/ai_usage_store.py`, migration `d3f5a7b9c1e2`) →
  `build_release.py <sha>` → Phase 1 Ubuntu baseline. Engineering backlog: transparent factorised risk score, correlation
  engine review, RAG evaluation set, browser-level check of the console (isolated data dirs), Neo4j/vector audit.

## 14. Product completion & reliability marathon v3 2026-11-28 (all uncommitted; nothing staged/committed/pushed/deployed/migrated in prod)
- **Branch/HEAD:** `docs/documentation-consolidation` @ `8eacc1f`; 0 staged; Alembic single head `d3f5a7b9c1e2` (no new migration).
- **Independent review of v2 → fixes (with tests):** AI-06 breaker state machine (`soar/token_budget.py`,
  `tests/test_ai06_circuit_breaker.py`); AI-05 follow-up — SQL aggregation, UTC day on PostgreSQL, per-call rows gated by
  `alert.read`, routed-path request id/retries (`soar/ai_usage_store.py`, `soar/ai_analyst.py`,
  `soc_dashboard/routes/ai_routes.py`); SEC-06 cache invalidation needs `system.configure`; PI-02 data-path injection
  hardening (`soar/prompts/templates.py`, `soar/prompts/investigation_v3.py`, forced approval flags in
  `soar/ai_analyst.py`; `tests/test_pi02_injection_data_path.py`); RAG-03 epistemic split (`soar/ai_analyst.py`,
  `soar/analyst_schemas.py`, `soar/orchestrator.py`; `tests/test_rag03_epistemic_split.py`). ADR-35.
- **New capability:** COR-01 incident correlation + attack chain (`soar/incident_correlation.py`,
  `soc_dashboard/routes/incidents.py`, console view in `soc_dashboard/web/soc1.html`; `tests/test_cor01_incident_correlation.py`);
  APR-01 approval decisions final in the database (`soar/approval_store.py`, `soar/persistence/store.py`,
  `soar/recommendation/store.py`, 409 in `soc_dashboard/server.py`; `tests/test_apr01_approval_first_decision_wins.py`). ADR-36.
- **Browser check (first one):** headless Edge via Playwright on a loopback stub API that serves the real `soc1.html`
  with fixture JSON built by the real correlation engine — no project server, no `.env`, no database. Harness and
  screenshots: scratchpad `ui_harness/` (not in the repo). Found and fixed: incidents filter/table layout; `LIVE`
  WebSocket pill renamed `REALTIME` (UI-04). XSS payloads in alert fields stayed inert.
- **Mutation checks:** UTC bucketing, sanitizer NFKC, forced `requires_approval`, RAG-03 split, APR-01 guard — each
  reverted temporarily and the new tests failed; files restored.
- **Ephemeral DB note:** the APR-01 PostgreSQL test leaves synthetic `apr01-*` rows in `soar_4n40_ephemeral` (isolated).
- **Tests (final, isolated PG 18 `soar_4n40_ephemeral`):** Python 3.13.2 — 1509 passed / 1 failed (`vmrun` cp1258,
  environment) / 7 skipped. Python 3.10.22 (OpenSSL 1.1.1w) — 1508 passed / 2 failed (`vmrun`; AKI test = OpenSSL 1.1.1
  limitation) / 7 skipped. Docs validators pass; gitleaks on the 25 changed files: no leaks. No existing assertion was
  changed this session.
- **Owner decisions:** ADR-35/36 review; correlation defaults (30 min window, hub threshold 50); A-01 baseline now also
  includes `soar/incident_correlation.py`, `soc_dashboard/routes/incidents.py` and the new tests.
- **Next:** A-01 baseline → `build_release.py <sha>` → Phase 1 Ubuntu; then run COR-01 on real (live) alerts; per-alert
  factorised risk in the rule engine; RAG evaluation set; per-model breakers if Free-Tier 429s are per model.

## 15. Release baseline 2026-11-28 (local branch ready; push BLOCKED by GitHub permission)
- **Branch** `release/2026-11-28-baseline` = 13 commits on `origin/main` (`81bff7b`), built with a temporary index (real
  index/working tree untouched; the 18 old local commits with tailnet identifiers stay unpushed, nothing rewritten).
  **Tip `771313d08a88ee45e0d6d989901b0e0c2b700ef5`.**
- **Gates on the tip:** gitleaks `origin/main..tip` 0; identifier scan 0 (tailnet IPs/FQDN, lab LAN `<lab-lan-ip-N>`,
  user paths/names, Neo4j host/user, lab VM hostnames → `lab-*`); `build_release.py` PASS →
  `soc-aisoar-771313d08a88.tar.gz` sha256 `d836d2ec351eb0f9eb9da4b2f8c9a8faacb6c8ebfba7f5f010576c5ef80afdea` (scratchpad `release/dist`).
- **Full suite on a checkout of `1aa6cce` (no `.env`, isolated PG 18):** 3.13 — 1507 passed / 3 failed / 7 skipped;
  3.10 — 1506 / 4 / 7. Failures: `vmrun` (env), AKI on 3.10 (OpenSSL 1.1.1), `test_current_head_fails_gate…` (obsolete
  assumption — fixed in `771313d`, 4/4 pass), `test_real_wazuh_sender_to_real_http_server_end_to_end` (Windows loopback
  race under load: WinError 10053 on early 401; passes 4/4 in isolation on both trees) — KNOWN FLAKY, not a release regression.
- **Push:** `git push` → HTTP 403; the only authenticated account (`gh auth status`) has `push: false` on
  `hallo235/SOC-AIsoar-HybridRAG`. Owner action: grant Write, or push from an account with access.
- **Ubuntu:** full command set given to the owner (fresh install + upgrade, preflight, backup, deploy.sh, admin users,
  health, rollback); also `docs/review/RELEASE_PLAN.md` §5–6. NOT VERIFIED on Ubuntu.
- **Update (same day):** first Ubuntu attempt failed before any change — the archive had CRLF in every text file
  (`git archive` applies Git for Windows' system `core.autocrlf=true`) and `.sha256` was CRLF. Fixed in commit 14
  `64cf494f0057b1bb68a72e960ce483cfe42eaa78` (byte-exact LF archive, new `crlf_files` gate, LF `.sha256`,
  `.gitattributes`). New artifact `soc-aisoar-64cf494f0057.tar.gz` sha256
  `0568f93f84f3d62ceb7597a3cef089e3e6807f0af3f201cba1538f9aefa1102d` (387 text files, 0 CR). Ubuntu target verified
  read-only by the owner: 22.04.5, Python 3.10.12, OpenSSL 3.0.2, PG 14, live DB `soar_db` at `a7c3e5d9b1f2`,
  Four-Eyes violations 0; `/opt/soc-aisoar` is a copy, not a git checkout. Phase scripts (backup/env/deploy/verify/
  rollback) handed to the owner from the scratchpad `release/vm/`.
- **Deployed to staging 2026-11-28 (owner ran the phase scripts):** code `64cf494f0057`, migration to `d3f5a7b9c1e2`,
  liveness/readiness OK, HTTPS 303 → login, services active, no errors in the journal. The only failure was
  `deploy.sh`'s single liveness probe 2 s after restart (API needs ~4 s) — fixed to poll up to 90 s (commit 15).
  Left on the VM by design: `/opt/releases/*`, `/opt/soc-aisoar-code-pre-20261128T093738Z.tgz`, `.env.bak.*`, scratch
  DB `soar_restore_check_20261128t093738z` (owner may drop it). Next: A-04 rotation, push permission, W-01/W-02.
- **Pushed 2026-11-28:** `origin/release/2026-11-28-baseline` = `9d5faa4230fc9d2f569a09df7bcf1037b18e42c4` (ls-remote
  verified; gitleaks on `origin/main..tip` clean). `main` is unchanged — merge via PR after review. Work should now
  continue on the release branch (the local `docs/documentation-consolidation` branch keeps the 18 unpushed commits
  that contain tailnet identifiers; never push it).
- **Realtime integration session 2026-11-28 (owner-run commands, read-only diagnosis first):** root causes fixed in order —
  wazuh01 offline (lab powered off) → nginx served the old self-signed cert because `deploy.sh` overwrote the site config
  (restored to the lab-CA leaf; `deploy.sh` now keeps `SOAR_TLS_CERT/KEY`, commits `2abbbb0`/`57a8ec8`) → 401 because the
  webhook key was regenerated at deploy (SOAR now uses the sender's key, fp `6517b3e0ccf1`; the partner also corrected the
  sender's auth headers) → console WebSocket closed for proxied clients (fixed `952a653`, hot-patched on the VM, file sha256
  `d48fb00f…`). Evidence: `soar_ingest_queue` rows PROCESSED with one `rec-<wazuh event id>` each; console 107 alerts, REALTIME.
- **Open:** sender label `simulation` (partner decides); rotate the webhook key (exposed in chat); sender retries on 401
  (should not); webhook rejection reasons are logged at INFO and not visible in journald; console alert-id column
  truncates ids (`rec-1795875339.1`); retry/DLQ and failure-injection tests not run on live infrastructure; the 132 old
  alerts lost on 2026-11-27 (pre-fix) are still in `soar_ingest_queue` and can be replayed with approval.
- **Live label confirmed:** partner sender now sends `{"source":"wazuh","source_mode":"live","alert":{…}}` signed over the
  exact bytes; 15-minute window: queue `live=90`, recommendations `live 90` (plus 106 earlier `simulation`). Header badge
  fixed to read `/api/v1/integrations/health` (commit `db01b9f`, hot-patched `soc1.html` sha256 `07ab1efa…`).
  Next: webhook key rotation (both sides, no key in chat/history); L1 dashboard counters show 0 while the queue has
  hundreds of NEW alerts (display bug); sender should not retry on 401.
- **UI design v2 (2026-11-28, pushed, NOT deployed):** `origin/release/2026-11-28-baseline` = `dfd9b1253e1e` (on top of
  `9198586`: OBS-01 rejection logging, IAM account CLI, code-only patch channel). Console only (`soc_dashboard/web/soc1.html`):
  brief tokens dark+light with WCAG AA test, queue chips + bursts, L1 next-actions/bursts/attackers/latency panels,
  investigation timeline + evidence provenance, approve/reject reason dialog (typed reason is the audit note), approver
  column fix, header fits 1440 px. No backend/schema/webhook/worker/auth/approval-rule change.
  Tests: full suite 1508 passed / 3 failed before fixes → the 3 (advisory label wording ×2, stale TLS-02 assertion) fixed,
  55/55 in those files. Headless Edge screenshots (stub API, synthetic data) in the session scratchpad `ui_harness/out_v2`.
  Patch: `D:/soar-release/soar-patch-dfd9b1253e1e.tar.gz` sha256 `adc9230b915f213d061b396d8594ccbe425a5bd1a9f512b7a65ea9084267b6d7`.
  **Next action (owner):** copy tarball + `.sha256` to the VM, `sudo bash /opt/soc-aisoar/deploy/ubuntu/apply_patch.sh
  /tmp/soar-patch-dfd9b1253e1e.tar.gz`; then account clean-up via `soar/iam/cli.py`. Later: `/dev` page, CI Linux 401s.
- **UI design v3 (2026-11-29, pushed, NOT deployed):** `origin/release/2026-11-28-baseline` = `4dfb1e0` (on `dfd9b12`).
  Frontend only (`soc1.html` + console tests). Colorful enterprise SOC design system (4 colour families, AA test),
  L1 dashboard charts from API data, queue/approval/investigation redesign, removed fabricated UI values (static
  pipeline strip, pre-ticked SOP, default host/attack, admin "HEALTHY"), AI DEGRADED now matches real `ai_mode`
  values, L1 Escalate/Request approval via existing `ESCALATED` status. Full suite 1514 passed / 0 failed.
  Frontend-only patch (local, gitignored): `artifacts/releases/soc-console-visual-redesign.tar.gz`
  sha256 `090911cfd8cc3b00d3e419c2e25088bc8df8586f6e4d5ca9fa78f7100c11e5df`; accepts VM baseline `db01b9f` (07ab1efa…),
  no restart. **Next action (owner):** `bash apply_patch.sh --check` then `sudo bash apply_patch.sh` on the VM.
  Backend follow-ups found: `/api/v1/system/readiness` and `/health` return static values; approval API has no severity.
- **CI green (2026-11-29):** `origin/release/2026-11-28-baseline` = `81dd24d`; GitHub Actions run 46220142253:
  offline-tests success (1514 passed, 34 skipped, Ubuntu) + postgres-integration success. Suite now defaults to
  `SOC_IAM_STRICT=true` (conftest) like CI/production; `login_client()` in `tests/iam_test_support.py` for API tests.
  Fixed: shallow-clone builder test (synthetic commit in a scratch object dir), Windows process paths on Linux
  (`ntpath.basename` in wazuh/endpoint adapters — code change, needs the next code-only patch to reach Ubuntu).
  Known flaky (Windows only): `test_real_wazuh_sender_to_real_http_server_end_to_end` WinError 10053 race.
  Next: step 2 of the audit — GZip middleware, readiness/health truthfulness, approval risk default 50.
- **Audit steps 2–4 (2026-11-29):** `origin/release/2026-11-28-baseline` = `d654c17`, CI run 46221337425 green
  (1520 passed). Truthful `/api/v1/system/readiness` (IAM DB + recommendation store, 503 on failure) and `/health`;
  `SelectiveGZipMiddleware` (never auth/webhook); console fetches only the newest 50 on `new-alert`.
  Not changed on purpose: approval `risk_score` default 50 (only legacy hydration path; orchestrator always passes the
  rule risk; the PG column is NOT NULL, a change would need a migration).
  Code-only patch: `D:/soar-release/soar-patch-d654c171bb44.tar.gz` sha256
  `6fde5d60b6df58e9d6b567344dc78142c15d9258404c84837661af9339f29e12` (+ `D:/soar-release/apply_patch.sh`, not on
  the VM release 64cf494). Supersedes the frontend-only package. **Next action (owner):** copy both + `.sha256` to the VM,
  `sudo bash apply_patch.sh /tmp/soar-patch-d654c171bb44.tar.gz`.
  Worktree for release work: a second git worktree (branch release/2026-11-28-baseline, removed after the 2026-11-29 cleanup;
  clean, suite 1520 passed). This directory stays on docs/documentation-consolidation with the uncommitted history.
- **Towards 9.0 (2026-11-29):** release tip `dc423df`, CI run 46223706082 green (1523 passed). Realtime: ingest events
  (new-alert + analysis-completed) fetch the newest 50; status changes applied from the event payload; approvals
  refresh counters only. `view=summary` slimmed (case_meta/task_progress instead of analyst_review/case_file/...):
  measured 500-row list 6.2 MB -> 1.2 MB raw / 57 KB gzip, newest-50 7 KB gzip; 500-row list still ~800 ms
  (store decodes full JSON rows — next optimisation is column projection in the store). `/health` reports the ingest
  queue (ok/backlog/stalled_suspected). Finding: webhook rate limit is 120/min per client
  (`SOAR_WEBHOOK_RATE_LIMIT`), a single Wazuh manager bursting above it gets 429.
  Patch: `D:/soar-release/soar-patch-dc423df372c2.tar.gz` sha256
  `9185251c6ec6ba6648c3e16e13108a63034af509f03ad10a1058113b99faeabc` (supersedes d654c171bb44) + `apply_patch.sh`.
  Backups of this directory's uncommitted work: `D:/soar-backups/untracked-20261129T041520Z.tar.gz` (328 files) and
  `D:/soar-backups/uncommitted-modified-20261129T041520Z.patch`.
- **Working tree cleanup (2026-11-29):** the repository directory now works directly on `release/2026-11-28-baseline`
  (`dc423df`, `git status` clean); the temporary second worktree was removed. Before switching, every changed file was
  compared with `dc423df`: 426 of 434 were byte-identical, 8 were older copies (5 code/tests superseded, HANDOFF notes
  ported here, TASKS A-01 updated). Kept, nothing deleted: `git stash` entry "pre-cleanup snapshot 2026-11-29",
  local tarball/patch backups outside the repository (untracked files, uncommitted diff, previously-ignored
  `docs/archive/`, `reports/`, `artifacts/`, `scratch/`). Ignored local state (`.env`, `data/*.db`, `chroma_db/`) untouched.
  Restore if ever needed: `git switch docs/documentation-consolidation && git stash pop`.

