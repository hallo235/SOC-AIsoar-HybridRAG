    # Independent QA — HF-01 / HF-03 / HF-04

    ## Audit basis

    - Branch: `release/2026-11-28-baseline`
    - HEAD: `52476f8`
    - Implementation and prior report were uncommitted at audit start.
    - The report and actual working-tree diff were read before conclusions. The pre-existing untracked `docs/audit/` directory was preserved.
    - The initial audit was read-only. After the findings, the user explicitly authorized fixing the two P2 findings; only those source changes and focused regression tests were then made. No deployment, migration, commit, push or external infrastructure access occurred.

    ## Findings

    | # | Severity | File | Lines | Vulnerability | Confidence |
    |---|----------|------|-------|---------------|------------|
    | 1 | 🟡 MEDIUM | [agent_routes.py](soc_dashboard/routes/agent_routes.py) | 175-189 (finding); 176-214 (fix) | FIXED: source-IP-only references now pass the canonical correlation, provenance, time-window and hub checks. | 9/10 |
    | 2 | 🟡 MEDIUM | [recommendation/store.py](soar/recommendation/store.py); [persistence/store.py](soar/persistence/store.py) | 621-623; 868-872 | FIXED: stale `update_review` case files no longer replace the locked persisted case. | 10/10 |
    | 3 | ⚪ LOW | [agent_routes.py](soc_dashboard/routes/agent_routes.py) | 349-355 (finding); 377-381 (current) | A very large JSON integer for modified confidence raises `OverflowError` in `math.isfinite`, returning a 500 instead of the intended 400. | 9/10 |

    The three findings were confirmed during the initial audit. QA-01 and QA-02 were fixed in an explicitly authorized follow-up; QA-03 remains open. These are correctness/data-integrity/input-handling defects, not evidence of an unauthenticated exploit. The invoked security-review agent reported no security vulnerabilities in the reviewed changes.

    ### QA-01 — Source-IP-only related-alert acceptance

    - **Severity:** P2 / 🟡 MEDIUM; **confidence:** 9/10; **status:** fixed and regression-tested.
    - **Location:** `soc_dashboard/routes/agent_routes.py`, `_handoff_payload`, lines 175-189.
    - **Evidence:** Handoff processing iterates IDs from the saved draft, re-reads each recommendation, extracts its source IP, then adds the alert when `related_entities.entities.get("src_ip") == source_ip`. It does not check source mode, a timestamp window, host/rule/context, duplicate/hub status, or a persisted correlation edge. The related-alert tool uses a time window and respects `live_only` through `_recent`; the separate `incident_correlation` implementation documents source-mode separation and hub suppression. Those safeguards are not repeated at handoff construction.
    - **Reproduction:** Prepare a handoff for alert A and provide a saved draft reference to alert B with the same shared/NAT source IP but a different, unrelated event. The handoff helper includes B solely because the source IP matches. With non-live-only operation, the helper also has no independent source-mode guard.
    - **Impact:** The handoff may present unrelated alerts as related, and can undermine provenance separation when its saved references contain records from differing source modes. This is misleading case context, not an execution path.
    - **Correction:** Handoff construction now derives references from the shared `correlate_alerts` policy, restricts candidates to the alert's source mode and 24-hour window, applies hub suppression, and retains only saved draft IDs in the same correlation group. New test coverage rejects a same-IP synthetic alert and suppresses a shared-IP hub.

    ### QA-02 — Stale case-file overwrite in `update_review`

    - **Severity:** P2 / 🟡 MEDIUM; **confidence:** 10/10; **status:** fixed and regression-tested in SQLite; PostgreSQL test added but not run.
    - **Location:** SQLite `RecommendationStore.update_review` in `soar/recommendation/store.py`, lines 621-623 and subsequent JSON write; PostgreSQL `PostgresRecommendationStore.update_review` in `soar/persistence/store.py`, lines 868-872.
    - **Evidence:** Both functions preserve the current `case_file` only when the incoming review has no truthy `case_file`. If a stale review snapshot includes an older case file, the whole incoming review is saved; PostgreSQL assigns it to `row.analyst_review_json`, and SQLite serializes it to the recommendation row. The row lock serializes writes but does not merge a stale nested object.
    - **Reproduction:** In a temporary SQLite database: persist an L1 review; fetch and retain its review snapshot; add a case note through `update_status`; then call `update_review` with the retained snapshot. Observed note count changed from 1 to 0. The isolated repro database was removed afterward.
    - **Impact:** Concurrent or delayed approval/response updates can silently erase newer case notes/tasks. The triage decision itself is preserved separately, but the case investigation record is not.
    - **Correction:** Both store implementations now preserve the case file read under the write lock whenever `update_review` receives a case file. The SQLite regression now uses a stale snapshot that already contains a case file; equivalent opt-in PostgreSQL regression coverage was added.

    ### QA-03 — Oversized integer confidence causes 500

    - **Severity:** P3 / ⚪ LOW; **confidence:** 9/10; **status:** confirmed input-handling defect.
    - **Location:** `soc_dashboard/routes/agent_routes.py`, `triage_review`, lines 349-355 in the audited implementation; current lines 377-381.
    - **Evidence:** The route checks `isinstance(confidence, (int, float))`, then calls `math.isfinite(confidence)` before checking the `[0, 1]` range. Python raises `OverflowError: int too large to convert to float` for a 401-digit integer (`10**400`), rather than returning `False`. The exception is not translated to HTTP 400.
    - **Reproduction:** Submit `decision="MODIFIED"` with a valid classification/severity and `confidence=10**400`. `math.isfinite(10**400)` raises `OverflowError`; this occurs before persistence.
    - **Impact:** An authenticated L1 can trigger an internal-server-error response with malformed input. No review is persisted and this does not bypass the confidence bound.
    - **Recommended correction:** Convert/validate within an `OverflowError` guard or reject out-of-range integers before finite-float validation; ensure all invalid values return the documented 400 response.

    ## Review checklist

    - **HF-01 relationship checks:** Review/handoff code binds the user-owned session and assistant message to the session alert, analysis alert, task alert and canonical recommendation. Case JSON must use `CASE-{alert_id}` and carry the same `alert_id`; PostgreSQL review creation checks any existing `SoarCase.alert_id`. Cross-alert review writes are rejected. Related handoff references now use the shared correlation rules.
    - **HF-03 identity and decisions:** The endpoint requires authenticated L1 entitlement and `alert.update`; session retrieval is user-scoped. It allow-lists request fields, rejects client identity/role/provenance fields, validates decision/revision values and note, hashes the original analysis, and does not mutate the assistant analysis. Same requests are idempotent; different decisions conflict. SQLite uses `BEGIN IMMEDIATE`; PostgreSQL locks the recommendation row with `FOR UPDATE`. Tested L2/anonymous rejection and conflicting concurrent store writes passed.
    - **HF-04 payload:** Escalation payload is rebuilt from the stored recommendation, alert, saved analysis and review; browser-provided payload is ignored. FACT entries require successful tool-call references; FACT/HYPOTHESIS/GAP are separated. MITRE and indicators come from persisted alert data; advisory recommendations are included only with `executed is False`, and the payload sets `executed: false`.
    - **Handoff integrity:** Existing uniqueness on `message_id` prevents duplicate persisted handoffs; repeat API requests are rejected as already sent. Role checks and target-profile authorization remain. Four-Eyes is enforced in API/store and by `ck_soar_agent_handoffs_four_eyes`; terminal state requires a decider; the database uniqueness/check constraints remain present.
    - **Approval/state transitions:** Existing approval first-decision-wins guards and `executed=false` behavior remain. Focused workflow and approval regressions pass. Stale case-file preservation is covered in SQLite and has opt-in PostgreSQL regression coverage.
    - **UI/API compatibility:** L1 review renders escaped values and calls the new endpoint; the existing handoff API continues using session/message IDs. JavaScript syntax check passes.
    - **Agent findings:** No P0/P1 exploitable security vulnerability was identified by the security-review agent. The three findings above are correctness/integrity issues.

    ## Git status and diff summary

    - Branch `release/2026-11-28-baseline`, HEAD `52476f8`.
    - At audit start: 12 modified tracked files, plus untracked `COPILOT_HF01_HF03_HF04_IMPLEMENTATION_REPORT.md` and the pre-existing untracked `docs/audit/` directory.
    - After the authorized fixes: 13 modified tracked files. `git diff --stat`: 13 files changed, 892 insertions, 27 deletions. The implementation report and this QA report are untracked and excluded from that statistic.
    - Branch and HEAD remain `release/2026-11-28-baseline` and `52476f8`. `git diff --check` passed. No other implementation files were changed during the follow-up.

    ## Tests and checks executed

    ```text
    python -m pytest -q -p no:cacheprovider -rs tests/test_agent_core.py tests/test_qa_agent_l1.py tests/test_qa_agent_admin_security.py tests/test_soc_l1_workflow.py tests/test_wf01_workflow_guard.py tests/test_apr01_approval_first_decision_wins.py tests/test_qa_agent_l2.py
    ```

    Result after fixes: **179 passed, 1 skipped, 0 failed**. The test harness reported zero live/real-data access attempts and no change to `data/recommendations.db` or `chroma_db/`.

    - `tests/test_apr01_approval_first_decision_wins.py:104` skipped its PostgreSQL test because `SOAR_EPHEMERAL_PG_URL` is unset.
    - `node --check soc_dashboard\web\soc1-agent.js` — passed.
    - Pylance syntax checks for the two stores and agent routes — no syntax errors.
    - `python scripts/documentation/run_all_checks.py` — all four documentation checks passed.
    - `git diff --check` — passed.
    - `math.isfinite(10**400)` probe — confirmed `OverflowError`.
    - Temporary SQLite stale-case repro — observed notes `1` before and `0` after a stale `update_review`. The script's temporary-directory cleanup first encountered Windows `WinError 32` while SQLite still held the file; after the Python process ended, the exact temporary database and directory were removed. No repository or operational database was touched.

    ## PostgreSQL status

    **NOT VERIFIED.** `SOAR_EPHEMERAL_PG_URL` was unset; the PostgreSQL-specific test was skipped. No PostgreSQL database was accessed. Before release, run isolated PostgreSQL coverage for triage review creation/idempotency/conflict, concurrent writes, `SoarCase` relationship validation, stale case-file updates, handoff uniqueness/Four-Eyes constraints, and approval invariants.

    ## Remaining release blockers

    1. Correct QA-03 so oversized integer input returns a validation response, not HTTP 500.
    2. Run PostgreSQL-specific tests, including the new stale-case regression, on a designated isolated ephemeral database.
    3. Browser and live integration checks remain unverified; Gemini/RAG live quality is outside this audit.

    ## Final verdict

    **PASS_WITH_CONDITIONS** — both P2 findings were fixed and their focused SQLite/hermetic regressions pass. QA-03 remains a low-severity validation defect, and PostgreSQL plus live/browser integration remain unverified. Do not treat this as PostgreSQL or production verification.

## Subsequent disposition (2026-12-01)

This section records work performed after the read-only audit and preserves the original findings as an audit snapshot:

- QA-03 was fixed in `soc_dashboard/routes/agent_routes.py`; the regression tests cover huge integer, NaN, positive/negative infinity, out-of-range values and boundaries. The separate [COPILOT_QA03_FIX_REPORT.md](./COPILOT_QA03_FIX_REPORT.md) records its focused results.
- Independent security Finding 1 was selected for remediation and now emits an IAM audit record for a successful SQLite L1 triage review. Audit persistence is a separate transaction from the recommendation write; the retry-after-audit-failure case remains a follow-up risk.
- The handoff audit-suppression finding was subsequently fixed, then strengthened: successful handoff state and success-audit writes now share one `AgentStore` transaction. Failure injection verifies HTTP 500 with no created handoff or accepted decision when audit persistence raises. The remaining cross-store risk is limited to SQLite-backed L1 review versus the separate IAM audit transaction.
- Later focused approval tests exposed a case transition defect; `OPEN`/`NEW` cases now become `IN_PROGRESS` on `IN_REVIEW` in both recommendation stores, while persisted case details are retained.
- The full run excluding the known Windows real-Wazuh-sender flake after the handoff atomicity fix: **1836 passed, 61 skipped, 1 deselected**. An earlier unfiltered run before the audit-helper fix had one known Windows `WinError 10053` failure. PostgreSQL-specific tests remain skipped because no PostgreSQL URL was configured.
- These updates do not establish PostgreSQL, browser, Gemini, live RAG, live Wazuh or production verification. No deployment, migration, production/partner access, commit or push occurred.
