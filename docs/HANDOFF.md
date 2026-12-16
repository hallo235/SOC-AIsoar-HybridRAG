# HANDOFF — cross-session / cross-agent continuity

**Project:** SOC-AIsoar-HybridRAG · **Updated:** 2026-12-08 by the lead agent (CLEAN-03 code hygiene)
A handoff is navigation, not proof: re-check git state, the files and the tests before continuing.
Session diaries are not kept here (CLAUDE.md §6); history is in git and [decisions/ADR.md](decisions/ADR.md).

## 0------------. CLEAN-03 code hygiene 2026-12-08 (lead) — read first
- Owner request: remove TheHive, fix every Pylance red underline. Committed 2026-12-16 on `release/2026-11-28-baseline` after the owner asked to push
  (full suite 2206 passed, 63 skipped, 0 failed).
- TheHive layer removed (`soar/orchestrator.py`, `soar/rule_engine.py`, `soar/__init__.py`, `soc_dashboard/server.py`, tests).
- New `pyrightconfig.json` (standard mode; `tests/` relaxes Optional*/argument/operator rules only). New helpers
  `soar/typing_utils.py` (`dict_or`/`list_or`, 86 call sites) and `soar/console_io.py`. SQLAlchemy models use
  `Mapped[...]`/`mapped_column` (DDL identical on PostgreSQL and SQLite, 32 tables; no migration needed).
- Real bugs fixed: F-103 (linux adapter provenance), F-104 (`retrieve_for_alert` with dict alerts never reached live
  Neo4j), F-105 (three scripts). Regression tests in `tests/test_clean03_code_hygiene.py` (5) and
  `tests/test_mission4n16_linux_adapter.py`.
- Evidence: Pyright 0 errors / 440 files; ruff F/E9/PLE clean (79 F811 = pytest fixtures); full suite 2199 passed,
  63 skipped, 0 failed; 96 passed on the 8 test files touched after it; docs checks 4/4.
- Not mine in the working tree (do not commit as CLEAN-03): the SOC1 console web files (`soc1.js`, `soc1-agent.js`, `soc1-i18n.js`, `soc1.html`), FAILURE_KB rows
  F-099…F-102, `docs/FINAL_GRADUATION_REPORT.md`, the docx, the 2 untracked tests (only `str(NODE)` added by me).
- `.gitattributes` keeps the attack samples of `data/Security-Datasets` out of `git archive` (GitHub ZIP, VM release).
- Next: owner decides on merging PR #1 into `main`; deploy needs approval.

## 0-----------. Full release `3245204` on the VM 2026-12-07 (lead) — ADR-70/71 — read first
- Commits (local, branch `release/2026-11-28-baseline`): `51f481a` CLEAN-02 (unused imports, 158 files), `08668f8`
  WARM-01/GEM-CD-01/KB-LAB-01/REPORT-01/SQLI-02, `3245204` AGENT-02 (parallel L2 session, accepted) + AGENT-03 + docs.
  Not committed (not the lead's): `docs/FINAL_GRADUATION_REPORT.md`, `docs/final_submission/*.docx`.
- Tests: full hermetic suite 2177 passed, 63 skipped, 0 failed; `tests/test_agent03_investigation_quality.py` 17 passed,
  rubric 9.85/10 (L1 9.93, L2 9.77, min 9.5; baseline without procedures 5.96); docs checks pass; gitleaks clean ×3.
  Browser (isolated demo 127.0.0.1:8766, soc1/soc2, scratch `ui_agent03.py`): plan section + copyable queries, 0 failures.
- VM (lead over SSH, owner standing authorisation), phase scripts `D:/soar-release/r3245204_*.sh`: phase 1 backup
  `soar_db_backup_20261207_134250Z` (restore check OK: alembic f6b2c8d4e0a1, 1030 recs, 6 users), code snapshot
  `/opt/soc-aisoar-code-pre-20261207T134229Z.tgz`, `.env.bak.20261207T134229Z`; phase 3 `deploy.sh` OK (`langchain-chroma
  1.1.0` installed, TLS path kept, nginx -t OK, HEALTHY); `SOAR_WORKER_PROCESSES=2`. Phase 4: VERSION 3245204, alembic
  f6b2c8d4e0a1, Four-Eyes valid, 4 audit triggers, 2 worker processes, warm-up 5.9 s / 6.3 s (Neo4j OSG + knowledge ok),
  RSS 249 MB per worker, 1.5 GB available, no errors. `soar report pipeline` works on the VM.
- Read-only check on real VM alerts: rules 100101/100103/100120/100201/100301/100304/100305/31151/31152 map to the right
  procedure class with the alert's real IP/host/actor in the queries; S8 alerts report "IP nguồn" as missing.
- Not seen yet: a NEW live alert after the deploy (webhook 202 → PROCESSED on the new code, vector_rag no longer
  DEGRADED, a Gemini 503 cooldown in the log). Rollback: `sudo bash /tmp/rollback_code.sh` on the VM (code/.env/systemd;
  DB unchanged).
- Next: ask the partner for one S1 (or S7/S8) test alert, then `soar report pipeline --since <time>` on the VM; push the
  3 commits after the owner's go.

## 0----------. Code-health audit HEALTH-01 + WS-TOKEN-01 2026-12-07 (lead) — read first
- WS-TOKEN-01 (F-093) committed alone as `de7d875` → patch `D:/soar-release/soar-patch-de7d875d1106.tar.gz`
  (sha256 `51a2955f…833569c`; requirements/migrations identical to installed `79a70f4`, so `apply_patch.sh` accepts it).
- HEALTH-01 is the next commit. It changes `requirements.txt` (`langchain-chroma`), so **every patch built from it or later
  is REFUSED by `apply_patch.sh`** until the VM gets a full release (`deploy.sh` → `pip install -r`). Its `soar/` changes do
  not alter production behaviour (dict path of the playbook engine, typing imports), so the VM loses nothing meanwhile.
- HEALTH-01: reports `docs/audit/FULL_CODE_HEALTH_AUDIT.md` + `docs/audit/CODE_REPAIR_REPORT.md`; fixes in
  `requirements.txt` (`langchain-chroma`, F-094), `soar/playbook_engine.py` (F-095), `base_rag.py`, `api_key=` in
  `app.py`/`graph_rag.py`/`ingest_log_chroma.py`/`scripts/ingest_knowledge.py`, typing imports, 2 test fixes;
  `tests/test_health01_code_health.py` (11, mutation-checked). `.venv` got `langchain-chroma==1.2.0` (only change).
- Tests: system Python and `.venv` both 2117 passed, 63 skipped, 0 failed; docs checks 4/4; gitleaks 20 files clean.
- Demo rehearsal (isolated copy of `D:/soar-demo` on 127.0.0.1:8766, admin/soc1/soc2): API steps B1–B14 34/34 PASS;
  browser multi-tab `D:/soar-tools/qa_ui/ui_multitab.py` 24/24 PASS (its EDR-mode check updated to the ADR-62 preflight
  text). Approvals are matched by `event_id`; approvals expire after 30 min, so an old demo copy has no PENDING case
  until a new alert is simulated.
- Next: owner installs `soar-patch-de7d875d1106` (copy the `.tar.gz`, its `.sha256` and `apply_patch.sh`), then asks the
  partner for one test alert to confirm the webhook path after the update. The VM needs `langchain-chroma` installed (check command in the repair
  report); the broken obsolete `capture_mission_4n8_screenshots.py` was removed; the owner
  should sign out the console session whose token appeared in the journal.

## 0---------. VM install + EDR reconnect 2026-12-07 (lead) — read first
- Owner installed `soar-patch-79a70f461569` (17:14 +07): services active, READY, queue ok, worker `max_processing=300s`.
- `vm_connect_edr.sh` (10:16Z): Wazuh API UP 4.14.11, circuit CLOSED, web01 active, dc01 DISCONNECTED (S7 blocked on the
  lab); `SOAR_EDR_AGENTS=001,002`, 13 rule ids kept; live blocking ON (restored). `.env` backup `.env.bak.20261207T101626Z`.
- Not seen yet: post-restart `is-active` after the live-ON restart; an AR S4 retest end to end on the new code
  (alert → PROCESSED → L2 approve → AR on web01 → 651/652 folded into the case).
- Next: lab reconnects dc01; S4 retest with the lab while watching `journalctl -u soar-api -u soar-worker`.

## 0--------. Queue health + worker processes + investigate reads trace 2026-12-07 (lead) — ADR-69 — read first
- Code: `soar/durable_queue.py` (`assess_queue_health`, `processed_last_window`), `soc_dashboard/routes/ai_routes.py`
  (uses it), `soar/worker.py` (`WorkerSupervisor`, `SOAR_WORKER_PROCESSES`), `soar/agents/tools.py` + `analytics.py`
  (`queue_health` in system.health/pipeline.status, `_trace_scope`), `soar/agents/profiles.py` (investigate + trace tool).
- Tests: `tests/test_qh01_queue_health_and_workers.py`; 2 new in `tests/test_trace01_deep_investigation.py`.
- Not verified: VM; real multi-process run on PostgreSQL (supervisor tested with a fake Popen).
- Pushed `ee575f4..79a70f4` (owner approved). Code-only patch `D:/soar-release/soar-patch-79a70f461569.tar.gz` (sha256
  `f0109bc8…26c6`) supersedes `soar-patch-5245e1ec47d8` (contains it). Next (owner): install it, then re-run
  `D:/soar-release/vm_connect_edr.sh` (keeps the previous live-blocking state and rule scope), then EDR status check.

## 0-------. Deep investigation trace + cleanup 2026-12-07 (lead) — ADR-67 — read first
- Committed and pushed `fa1833a..5245e1e` (owner approved 2026-12-07). Code-only patch
  `D:/soar-release/soar-patch-5245e1ec47d8.tar.gz` (+ `.sha256`; same alembic head `f6b2c8d4e0a1` and requirements).
  VM install by the owner: NOT DONE yet.
- Code: `soar/agents/tools.py` (`t_investigation_trace`, tool `investigation.trace`), `soar/agents/analytics.py` (`_trace_result`),
  `soar/agents/profiles.py` (L2 task `trace`), `soar/agents/runtime.py` (args + `trace` passed to the phrasing prompt),
  `soc_dashboard/web/soc1-agent.js` (`traceHtml`, follow-up 'Truy vết sâu'). Tests: new `tests/test_trace01_deep_investigation.py`;
  `test_inv01…` and `test_sec05…` updated to the new contract / removed file.
- Removed (git rm, still in history): `deploy_to_vm.bat`, 3 root `COPILOT_*` reports, 12 one-off `scripts/*.py` listed in ADR-67.
- Verified: `python -m pytest -rf -q -p no:cacheprovider` → 2075 passed, 63 skipped, 0 failed; `run_all_checks.py` PASS.
- Not verified: real Gemini wording of the trace answer; browser rendering of the trace section; PostgreSQL suite not re-run
  (no DB code touched).
- WQ-01 (ADR-68, same day): VM AR S4 retest — 3 alerts accepted and paired correctly in `soar_ingest_queue`, but QUEUED
  behind one item PROCESSING 11+ min (F-091). `soar/worker.py` now has a processing deadline
  (`SOAR_WORKER_MAX_PROCESSING_SECONDS`, default 300). Tests `tests/test_wq01_worker_processing_deadline.py` 9 passed.
  The hung call is NOT identified: ask the owner for `journalctl -u soar-worker --since "2026-12-07 15:50" --until "16:10"`.
- UI-BURST-01 (F-092): `soc1.js` attack-wave open state kept per member alert; Node test `tests/test_ui_burst01_open_state.py`.
- Next: owner installs `soar-patch-5245e1ec47d8` with `apply_patch.sh`; then readiness, webhook 202, worker log line
  `max_processing=300s`, and re-run the AR S4 test (3 alerts → PROCESSED).

## 0------. SKG-02 install + PERM-01 2026-12-04 (lead) — read first
- Owner installed patch `88dfd22` on the VM (services restarted 18:55:54 +07, BM25 `chunks 894 attack 706`, no `+ssc`
  fallback, `neo4j_tls.py` present). Still needed from the owner: the `APPLIED` line, PATCH.json `short`, readiness,
  a Wazuh webhook 202 after the install (SKG-02 stays REVIEW until then).
- The owner output showed `soar/neo4j_tls.py` as `-rw-rw-rw-` → F-088 / PERM-01: builders now normalise archive modes,
  `apply_patch.sh` runs `strip_write` (go-w) after install and rollback. VM remediation is one command for the owner:
  `sudo chmod -R go-w /opt/soc-aisoar/soar /opt/soc-aisoar/soc_dashboard /opt/soc-aisoar/playbooks /opt/soc-aisoar/PATCH.json`.
- UI-RT-01 (F-089): console now refreshes for worker-written alerts; CLI-LOGIN-01 (F-090). Needs a new code-only patch on the VM.
- Next: get the missing SKG-02 evidence and the PERM-01 check (`find /opt/soc-aisoar/soar /opt/soc-aisoar/soc_dashboard -perm -o+w | wc -l` → 0).

## 0-----. Sanitized VM EDR guide 2026-12-04
- Added `docs/operations/VM_AI_EDR_UPDATE_GUIDE.md` as a historical snapshot; removed private addressing/local paths, removed secret-transfer examples, and added explicit deployment approval warnings. Referenced from `docs/operations/DEPLOYMENT.md`.
- Verification: `python scripts/documentation/run_all_checks.py` PASS (4 checks); `gitleaks git --staged --redact` PASS (0 leaks); `git diff --cached --check` PASS.
- EDR-DOC-01 DONE. Commit `6c29530` pushed to `origin/release/2026-11-28-baseline`; remote ref matched the commit and the worktree was clean.
- Next: none for this documentation task.

## 0-----. ATT&CK SKG + Neo4j TLS 2026-12-04 (lead) — ADR-65 — read first
- Aura now holds MITRE ATT&CK Enterprise v20.1 (STIX): 1,939 nodes / 20,670 rels. Loader `scripts/ingest_attack_stix.py`
  (bundle in `D:/soar-tools/attack-stix/`, backups in `D:/soar-backups/neo4j/`). Re-run is idempotent.
- Code: `soar/knowledge_retriever.py` (exact + parent query, ATT&CK description/mitigations in evidence),
  `soar/neo4j_tls.py` (no `+ssc`; certifi retry, F-084), `soar/entity_extractor.py`, `soar/incident_correlation.py`
  (Stealth / Defense Impairment aliases). Tests: `tests/test_attack_stix_skg.py`; full suite 2050 passed / 63 skipped.
- ADR-66 (same day): BM25 knowledge channel optimised and measured — `scripts/evaluate_knowledge_context.py`
  (before/after in `data/evaluation/knowledge_context_eval_rag_opt01.json`); ATT&CK reference corpus in
  `soar/knowledge_data/` (regenerate with `ingest_attack_stix.py --export-reference`); anchored licensing (F-086).
- Pushed `63b0ee1..88dfd22`. Patch `D:/soar-release/soar-patch-88dfd227b34c.tar.gz` (+ `.sha256`) built from `88dfd22`.
- Next: SKG-02 — the owner copies the patch to the VM and runs `apply_patch.sh` (no `--check` flag exists; steps 1-4 gate before any file changes), using
  the owner-only Word guide `D:/soar-release/CAP_NHAT_88dfd22_LENH_UBUNTU.docx`; verify liveness/readiness, Wazuh push still 202, BM25 attack chunks 706.

## 0----. Graduation release 2026-12-04 (lead) — ADR-64
- Package: `docs/FINAL_GRADUATION_REPORT.md` (13 chapters), `docs/DEFENSE_DEMO_SCRIPT.md`, `docs/DEFENSE_QA.md` (48 Q),
  `docs/FINAL_ACCEPTANCE_MATRIX.md`, `docs/DEPLOYMENT_RUNBOOK.md`, `docs/FINAL_RELEASE_REPORT.md`; four DOCX in
  `docs/final_submission/` (rebuild: `tools/render_mermaid.py` → `tools/build_docx.py` → `tools/update_fields.ps1`).
- Tests on the release HEAD `9ab7d2e`: SQLite 2039 passed / 63 skipped / 0 failed; fresh PostgreSQL 18 2095 passed / 7
  skipped / 0 failed. No code change in the release commit (docs, tools, `.env.example` comment).
- VM state (not changed by the release): patch `e54baff6990a`, async ingestion ON, EDR live response ON with every lab rule.
- Next: owner fills the cover placeholders in the DOCX; partner restores 651/652 delivery and dc01; check the second
  `add` (17:44:43Z) against `journalctl -u soar-api` (`active response … for approval`).

## 0---. Final update 2026-12-03 (lead) — ADR-62 — read first
- Owner rules: no exposed citations (CITE-01), better L2 EDR operation (EDR-L2-01), admin adds/locks/deletes accounts of
  every role (ADM-01). Security defect found and fixed: an admin-set LOCKED account could sign in again (F-079).
- Code: `soar/agents/runtime.py` (`strip_citations`, `public_analysis`, prose knowledge answer), `soar/agents/analytics.py`,
  `soc_dashboard/routes/agent_routes.py` (session history sanitised), `soar/edr/live_bridge.py` (`preflight`,
  `status_summary`), `soc_dashboard/server.py` (`edr_preflight` in the case detail, `GET /api/v1/edr/status`),
  `soar/iam/auth_service.py` + `rbac_service.py` (admin lock), console `soc1.js`/`soc1-agent.js`/`soc1.css`/`soc1.html`/i18n.
- Evidence: tests `test_adm01_admin_manages_every_role.py`, `test_edr_l2_01_preflight_and_status.py`, CITE-01 tests in
  `test_adr61_agent_intent_model.py`; browser (isolated :8766 demo copies) ADR-62 86/86, ADR-61 64/64, ASK 10/10,
  INV-01 19/19. Pre-existing order-dependent test: `test_iam_api_guards.py::test_audit_log_view_guard` fails when run
  right after `test_iam_del01…` (key name `must_change_password` in audit metadata), also on the unchanged code.
- Release: code-only patch built from the ADR-62 commit (same alembic head, same requirements) — includes ADR-60/61 and
  INV-01; then `vm_connect_edr.sh`. No .env/TLS/nginx/Tailscale/webhook change.
- VM 2026-12-03: patch dd3df72 installed; `vm_connect_edr.sh` reached the manager (TLS pin + login OK, API 4.14.11) but
  `GET /agents?select=…` → 400 (F-081, fixed in the follow-up commit; .env restored by the script). First attempt timed
  out once (Tailscale path idle), second was fine.
- VM 2026-12-03 16:33Z: patch 896704209c85 applied (gates OK, READY); `vm_connect_edr.sh` → HEALTH UP (API 4.14.11,
  pinned CA), agents 001 web01 **active**, 002 dc01 **disconnected**; SOAR_EDR_AGENTS=001,002, rules 100120/100301;
  live blocking OFF (owner pressed Enter). EDR connection: VERIFIED (read path). Live block: NOT VERIFIED.
- 2026-12-03 17:28:40Z rehearsal D (owner + lab): live blocking ON, scope widened (ADR-63); soc_l1 escalated an S2
  (100103) case, soc2 approved → Wazuh AR firewall-drop on web01: iptables DROP for kali, kali lost connectivity
  (curl timeout 17:29:22Z, lab-verified). Live block: VERIFIED. Auto-unblock (652) expected ~17:43:40Z — pending.
- Lab 2026-12-04: auto-delete 17:43:41Z did not clear iptables and a second 'add' appeared 17:44:43Z (SOAR only sends
  on an L2 approval; a later approval after the 900 s window is a new block); built-in 651/652 not firing in the lab
  since 02/12 (partner investigating); partner removed the block via API, web01 clean. Owner: live blocking stays ON,
  async ingestion to be enabled (499s). `D:/soar-release/vm_connect_edr.sh` now keeps a previous ON state and an
  owner-widened rule scope.
- VM 2026-12-03 19:43Z: patch e54baff6990a applied (gates OK, READY, queue empty); `SOAR_ASYNC_INGESTION=true`
  (backup `.env.bak.async`), `SOAR_EDR_LIVE_RESPONSE_ENABLED=true` kept. Lab correction: 651/652 did fire
  (17:28:41Z/17:59:46Z) but were stuck in integratord behind the 616-alert burst (~12.5 s/alert with sync ingestion)
  and lost on a manager restart — not a SOAR defect. Retries are deduplicated by the queue fingerprint (UNIQUE).
- Next: lab sends alerts → nginx shows 202 (no 499); confirm 651/652 reach the case's EDR execution; partner reconnects the dc01 Wazuh agent (S7); opens a case as L2 → "Trạng thái EDR" →
  "Kiểm tra kết nối Wazuh" (read-only) and sends the output; S4 rehearsal with the lab when the partner is ready.

## 0--. Agent intent from data 2026-12-03 (lead) — read first
- ADR-61: `soar/agents/intent.py` (learned intent model), runtime Gemini template choice when unsure, L1/L2 `knowledge`
  task (Hybrid RAG + MITRE, live Neo4j only when the live graph is enabled), console shows sources and how the question
  was understood. Examples added 2026-12-02 removed (owner: no sample questions).
- Evidence: full suite (SQLite) 2022 passed / 63 skipped; `tests/test_adr61_agent_intent_model.py` mutation 3/3; browser
  ADR-61 64/64, assistant + INV-01 guards pass (isolated :8766 demo copies).
- Next: build the patch for this commit and apply on the VM after 252d789 (code-only, same alembic head).

## 0-. EDR connection 2026-12-02 night (lead) — read first
- Lab root CA confirmed out of band (file SHA-256 `c0ad3448…`, cert fingerprint `1C:48:…:B9:65`), installed on the VM as
  `/etc/soc-aisoar/wazuh-api-root-ca.pem`; `openssl` verifies the 55000 chain, SOAR's strict profile refused it (no Key
  Usage) → owner chose the pinned exception (ADR-60). Commit `252d789` also adds INV-01 (L2 'Điều tra thêm').
- Patch `D:/soar-release/soar-patch-252d7896588c.tar.gz` + `D:/soar-release/vm_connect_edr.sh` (sets URL/CA/pin, real API
  call, derives web01/dc01 agent ids, restores `.env` on failure; live blocking only with typed BAT EDR). NOT yet applied.
- Next: owner applies the patch, runs `vm_connect_edr.sh`, sends output; then S4 rehearsal with the lab.

## 0. Owner VM fixes 2026-12-02 evening (lead) — read first
- Commit `b65c262` (ADR-59, FAILURE_KB F-071..F-075): escalation opens the L2 window from the human request, expired
  proposals re-issued (L1 'Gửi lại yêu cầu cho L2'), L2 bell = work still owed, approvals list order/times/Decision column
  at 1366 px, agent understands unaccented questions, queue filter counts, header clock local time.
- INSTALLED on the VM 2026-12-02 13:45 UTC by the owner (VERIFIED from output): `PATCH b65c2629c626 APPLIED`, head
  `f6b2c8d4e0a1`, READY, queue 0 / dead-letter 0; code backup `/opt/soc-aisoar-code-prepatch-20261202T134453Z.tgz`.
- EDR scope written by `D:/soar-release/vm_set_edr_scope.sh` (lab-verified IPs; never-block 8 lab IPs + SOAR VM,
  internal 2 attacker-free zones, rules 100120/100301): SOAR's own checks PASS (kali01 blockable, infrastructure
  protected); `.env` backup `.env.bak.20261202T134508Z`; EDR live response still OFF.
- Evidence: full suite on ephemeral PostgreSQL 18 2041 passed / 7 skipped; browser `ui_owner_0212.py` 23/23, Sign out 38,
  multi-tab 24, assistant 10 (scripts in the session scratchpad; guards in `D:/soar-tools/qa_ui`).
- Not pushed (push refused by the auto-mode classifier; owner pushes). EDR still OFF: wazuh01 offline on the tailnet and
  no Manager API CA on the VM (partner).

## 0a. Final VM update 2026-12-02 (lead) — read first
- Gemini key rotated (GEM-03) in the local `.env` and `D:/soar-secrets/vm_ai_edr_keys.env`; old copies in `D:/soar-backups/keys/`.
- Final release = code-only patch `D:/soar-release/soar-patch-c327004fa058.tar.gz` (verified identical to `c327004`,
  same alembic head and requirements as the VM) + `vm_ai_edr_setup.sh`. Owner guide with incident playbook (UI / backend /
  business / EDR states): `D:/soar-release/CAP_NHAT_CUOI_c327004_EDR_HUONG_DAN.md` (outside git: contains the lab LAN IP).
- Evidence: STATE §3 rows of 2026-12-02. Not done: VM install, first live active-response call (needs the lab, guide part D).
- Next action: owner runs guide parts A→D on the VM and sends the outputs of B and C.

## 0. Final gate 2026-12-01 (lead)
- Report: [audit/FINAL_GRADUATION_READINESS_REPORT.md](audit/FINAL_GRADUATION_READINESS_REPORT.md); verdict
  `READY_FOR_ISOLATED_WAZUH_INTEGRATION` (live Wazuh BLOCKED, Gemini live / real AR NOT_TESTED).
- Committed and pushed as `3ada072` (2026-12-01): G-1 grounding guard (ADR-52, `soar/grounding_guard.py`), G-3 L2 continuation +
  investigation report (ADR-53), TST-01 fixture, QA-03 extra cases, PG/EDR/E2E tests. Nothing committed/pushed/deployed.
- Round 2 (same day): G-2 (ADR-54), HF-05 (ADR-55), G-4 (ADR-56, live Gemini on synthetic scenarios), browser flow 49 checks PASS, 2 UI fixes, guard precision fix (ADR-52 amendment).
- Tests: full hermetic `1917 passed, 71 skipped, 0 failed`; PG suites `111 passed` on a fresh ephemeral DB; PG-gated suites on ephemeral PG 18.6 `110 passed`
  (cluster stopped and deleted afterwards).
- Done 2026-12-01 13:11 UTC (owner, phase scripts): release `3ada072` installed and verified (see STATE). Post-install VERIFIED: roles kept (soc_l2 SENIOR_SOC_ANALYST, soar_admin SOAR_ADMINISTRATOR), live Wazuh alerts at 20:16 (+07) → 202 → PROCESSED → recommendations. Remaining: UI test with `soc_l1`/`soc_l2`; optional `dropdb soar_restore_check_20261201t131007z`; nginx warns about a duplicate `server_name _` on :80 (harmless).
  browser run of the new minimal G-3 UI remain open. Local `.env` retired `GEMINI_MODEL` was blanked (default applies).

## 1. Context
| Item | Value |
|---|---|
| Branch | `release/2026-11-28-baseline` (single working line; worktree contains uncommitted changes at HEAD `52476f8`; PR #1 open against `main`, not merged) |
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

## 3c. HF-01/03/04 — persisted L1 review and server-built handoff (ADR-49)
| Item | Value |
|---|---|
| Code | `soar/recommendation/store.py`, `soar/persistence/store.py`, `soc_dashboard/routes/agent_routes.py`, L1 panel JS/CSS |
| Contract | one immutable `ACCEPTED` / `MODIFIED` / `REJECTED` review in existing recommendation JSON; server identity; original AI message reference + SHA-256; handoff rebuilt from persisted alert, recommendation, case, analysis and review |
| Verification | focused suite: 178 passed, 1 skipped (isolated PostgreSQL URL unset); JavaScript syntax and Python syntax checks pass; no browser, Gemini, live RAG or PostgreSQL integration claim |
| State | implementation and report uncommitted on `release/2026-11-28-baseline`, HEAD `52476f8`; no migration, deployment, production changes, commit or push |
| Next | owner review; configure an isolated PostgreSQL database and run the skipped PG coverage before release consideration. Do not deploy or run production migrations under this task. |

## 3d. Overnight quality/security/evaluation pass (2026-12-01)
| Item | Value |
|---|---|
| Reports | `docs/audit/OVERNIGHT_SYSTEM_QUALITY_ASSESSMENT.md`, `DEFENSE_TECHNICAL_QA.md` (40 grounded Q&A), `OVERNIGHT_ENGINEERING_REPORT.md`, `NEXT_SESSION_HANDOFF.md` |
| Changes | SQLite L1 triage audit event; handoff success audit and state mutation now share one transaction and roll back together; offline retrieval metric bounds and Recall@1 gate; approval `IN_REVIEW` promotes persisted OPEN/NEW case to IN_PROGRESS in both stores; focused regressions |
| Verification | after handoff atomicity fix, handoff-only tests across agent/security/data files: 11 passed, 5 PostgreSQL skipped, 104 deselected; agent/L1/security/data regression files: 126 passed, 18 skipped; filtered full suite: 1836 passed, 61 skipped, 1 deselected; earlier unfiltered run had known Windows `WinError 10053`; PostgreSQL remains NOT VERIFIED (`SOAR_EPHEMERAL_PG_URL` unset) |
| Offline evaluation | deterministic `AIAnalyst(enable_live=False)`, 80 samples, PASS; Recall@1 0.9605, gate 0.60; not Gemini quality evidence |
| Open security items at that assessment | handoff state and success audit were atomic; SQLite L1 review still lacked retry repair at that time. See the later reliability gate below. |
| State | all changes remain uncommitted at HEAD `52476f8`; no live/production/partner access, deployment, migration, commit or push |
| Next | see the reliability gate and current release blockers below |

## 3e. Reliability and release gate (2026-12-01)
| Item | Value |
|---|---|
| Report | `docs/audit/RELIABILITY_RELEASE_GATE.md` |
| Audit decision | PostgreSQL review, SOAR audit and IAM audit share one transaction. SQLite review and IAM audit remain separate commits, with a durable SQLite outbox and Starlette lifespan retry worker; the API errors while its required audit event is pending. |
| Correlation | Related handoff alert references require same source mode, bounded time, incident correlation and at least two shared entity types; source-IP-only matches are excluded. |
| Verification | Full hermetic suite: 1838 passed, 63 skipped, 1 deselected. Isolated PostgreSQL workflow/audit suites: 52 passed. Failure injection verified background-worker recovery without a client retry. |
| Limits | A prolonged IAM audit-store outage can accumulate pending outbox rows; browser flow, live Wazuh, Gemini quality, live ChromaDB/Neo4j and runtime/source revision consistency remain NOT VERIFIED. |
| State | Existing work preserved; all changes uncommitted at HEAD `52476f8`; no production/partner access, deployment, migration, commit or push. |

## 4. Exact next action
1. Owner: review `docs/audit/RELIABILITY_RELEASE_GATE.md`; decide whether retry-required SQLite audit recovery is acceptable for release.
2. Verify the current L1 review → persisted handoff → L2 inbox browser flow in isolated staging.
3. Arrange separately authorized Wazuh replay, Gemini evaluation and live RAG checks; no such checks were run here.
4. Review HF-01/03/04 implementation; no deployment is authorized by this handoff.
4. Owner: say when to apply `soar-patch-45b20da0781d` (same steps as `deploy/ubuntu/HUONG_DAN_LENH_UBUNTU.md` A2–A4);
   after it, only live alerts are shown (non-live records stay in the database).
5. DECIDED 2026-11-30: controlled execution through Four-Eyes for S4/S7, off by default (ADR-47, wired). Next: set the
   `.env` values on the VM (account, CA, agents, rule ids, never-block list), enable, run the S4 live test plan.
6. Partner: dc01/netsh measured live (lab 98d7245; SOAR side = EDR-AR-03, 100151/100152). The lab snapshot waits for SOAR's
   confirmation. The `soar_response` password is final for the demo (owner decision 2026-12-01).
7. Optional: TP/FP evaluation on
   the live staging alerts; Gemini key on the VM if AI analysis is wanted in the demo.

Local tools: Playwright in `D:/soar-tools/venv` (system Edge) with `browser_audit.py`; demo server
`bash scripts/demo/run_demo.sh D:/soar-demo` (sets `SOAR_CONSOLE_LIVE_ONLY=false`).
