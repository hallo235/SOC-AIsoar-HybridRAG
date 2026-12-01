# Claude Engineering Handoff

**Project:** SOC-AIsoar-HybridRAG
**Audited HEAD:** `52476f8`
**Branch:** `release/2026-11-28-baseline`
**Document purpose:** Next implementation handoff for Claude
**Scope:** Read-only investigation and planning. No application code, migration, deployment or partner infrastructure was changed.

## 1. Project snapshot

The repository contains a working Starlette SOC console, PostgreSQL operational queue/store, Rule/Playbook pipeline, Agent Core for four roles, Hybrid RAG implementation, Four-Eyes approval and a governed EDR bridge.

Verified from source and tests:

- Wazuh webhook and Indexer pull code exists.
- The webhook push path has historical live staging evidence.
- PostgreSQL queue, lease/fencing, retry/DLQ and idempotency code exists.
- The Agent Core has server-derived roles, read-only tools and persisted sessions/messages/tool calls/handoffs.
- The L1 profile produces FACT/HYPOTHESIS/GAP findings, bounded confidence and an escalation draft.
- The L2 profile produces timeline, correlated entities, risk, hunt hypotheses and response recommendations.
- Approval/Four-Eyes is enforced in API, application store and database.
- Gemini is exclusive for runtime inference; OpenAI is refused/disabled.
- Agent tools are read-only and cannot execute containment or change IAM/playbooks.

Not verified:

- current Ubuntu runtime commit/migration state;
- live Wazuh pull;
- live Gemini answer quality;
- live Neo4j/Chroma synchronization;
- live end-to-end L1→L2→approval;
- live EDR execution.

## 2. Verified test evidence

### Full hermetic suite

Command from the current working session:

```text
python -m pytest -q -rs -p no:cacheprovider
```

Result:

```text
1814 passed, 61 skipped, 0 failed
```

Scope: hermetic suite. Skips include live services and PostgreSQL-specific tests without an isolated database.

### Workflow Agent suite

```text
python -m pytest -q -p no:cacheprovider -rs \
  tests/test_agent_core.py \
  tests/test_qa_agent_l1.py \
  tests/test_qa_agent_l2.py \
  tests/test_qa_agent_admin_security.py \
  tests/test_soc_l1_workflow.py \
  tests/test_wf01_workflow_guard.py \
  tests/test_apr01_approval_first_decision_wins.py
```

Result: `170 passed, 1 skipped`.

The skip requires `SOAR_EPHEMERAL_PG_URL`.

### RAG, Gemini guards, approval and EDR suite

```text
python -m pytest -q -p no:cacheprovider -rs \
  tests/test_hybrid_rag_and_grounding.py \
  tests/test_hybrid_rag_enrichment.py \
  tests/test_rag01_evidence_category.py \
  tests/test_rag03_epistemic_split.py \
  tests/test_ai01_direct_client_governance.py \
  tests/test_ai02_03_04_single_flight_and_degradation.py \
  tests/test_ai06_circuit_breaker.py \
  tests/test_mission4n32_four_eyes_e2e.py \
  tests/test_apr01_approval_first_decision_wins.py \
  tests/test_apr02_expired_approvals.py \
  tests/test_edr_live01_bridge.py
```

Result: `134 passed, 1 skipped`.

The single skipped test is isolated-PostgreSQL approval first-decision-wins coverage.

## 3. Confirmed findings

### P0 findings

No new P0 code or security defect is confirmed by this handoff. Existing approval, session ownership and advisory-only invariants have passing regression tests.

### P1 findings

| ID | Priority | Finding | Impact | Evidence | Recommended fix | Regression test |
|---|---|---|---|---|---|---|
| FND-01 | P1 | No dedicated L1 AI triage review contract | L1 can see status/notes generically, but cannot explicitly accept, edit or reject a structured AI result as a persisted human decision | `DashboardService.update_recommendation_status` only updates generic status/verdict/notes: `soc_dashboard/server.py:1125`; no `triage_review` schema/API or L1 UI control | Add a dedicated review endpoint/body and persist it in `analyst_review.ai_triage_review`; do not overload status | API test for accepted/modified/rejected triage, identity and timestamp |
| FND-02 | P1 | L1 handoff payload omits required workflow evidence | L2 receives limited facts/hypotheses/gaps/questions, not a complete server-owned case package | `analyze_l1` payload: `soar/agents/analytics.py:218-226`; route stores client-supplied sender note plus server draft only: `soc_dashboard/routes/agent_routes.py:120-147` | Extend server-built package with case ID, evidence refs, indicators, MITRE, false-positive assessment, unresolved questions and analyst review | S11 handoff test plus payload schema assertions |
| FND-03 | P1 | Handoff state is disconnected from recommendation/case state | Accepting or returning a handoff cannot advance or return the recommendation/case workflow | `decide_handoff` only updates `soar_agent_handoffs`: `soar/agents/store.py:147-175`; test explicitly verifies no recommendation mutation: `tests/test_qa_agent_admin_security.py:625-632` | Add an explicit handoff/case link and atomic continuation transition; do not reuse approval state | Store/API tests for accept/return and case state |
| FND-04 | P1 | No persisted L2 investigation report | L2 can chat and receive analysis, but no dedicated report record ties finding, evidence, timeline, impact and conclusion to handoff/case | `analyze_l2` returns JSON only: `soar/agents/analytics.py:273-382`; store persists only messages/tool calls: `soar/agents/store.py` | Add a persisted investigation record or a bounded report object in the recommendation/agent store | Create/continue/close report tests |
| FND-05 | P1 | Agent RAG tool does not run all three retrieval paths consistently | `knowledge.search` executes governed BM25 and BM25-over-local-Chroma chunks; Neo4j and live vector embedding are not invoked | `t_knowledge_search`: `soar/agents/tools.py:305-338`; live graph is separate pipeline state, not in this tool | Add one existing HybridRAG entry point or a tool implementation that reports BM25/vector/graph status independently | Monkeypatched BM25/vector/graph test and provenance assertion |
| FND-06 | P1 | New Agent Core migration is not deployed in the existing Ubuntu runtime | Agent sessions/handoff endpoints cannot be assumed operational on deployed staging | migration `f6b2c8d4e0a1`; `docs/STATE.md` says Agent Core committed, not pushed/deployed | Full migration/release after isolated PostgreSQL validation; do not code-only patch | upgrade/rollback/upgrade and HTTP smoke on isolated PG |

### P2 findings

| ID | Priority | Finding | Impact | Evidence | Recommended fix | Regression test |
|---|---|---|---|---|---|---|
| FND-07 | P2 | Triage summary contract is fragmented | Gemini and UI receive separate answer/analysis/uncertainty fields instead of one stable triage result | `analyze_l1` lacks dedicated `summary`, `observed_facts`, `indicators`, `evidence[]`, `false_positive_assessment`: `soar/agents/analytics.py:205-227` | Add a versioned triage contract derived from existing analytics; keep compatibility fields | Schema validation and API shape tests |
| FND-08 | P2 | L2 context is alert-based, not handoff-based | Accepting a handoff does not provide a server-issued case continuation token/context | Agent chat accepts only `alert_id`/`view`: `soc_dashboard/routes/agent_routes.py:88-100`; store session has `context_alert_id` | Add handoff/case IDs to Agent chat context and validate server-side | Handoff continuation API tests |
| FND-09 | P2 | Process-image correlation is unsupported | L2 cannot correlate only by process and can miss process-based scope | `ENTITY_TYPES` is limited to source IP/user/host: `tests/test_qa_agent_l2.py: process correlation limitation` | Add normalized process entity support only after data model/ingestion validation | process correlation fixture test |
| FND-10 | P2 | RAG live synchronization and stale-document handling are unverified | The repository cannot prove cross-store consistency or freshness | live Neo4j/Chroma health: `docs/STATE.md`; no reconciliation test in hermetic suite | Add release/reconciliation status and role filtering; do not infer synchronization | mock/isolated integration and status tests |
| FND-11 | P2 | Legacy and duplicate in-repository provider abstractions exist | They increase maintenance and could confuse provider audits, even though runtime refuses OpenAI | `soar/llm_providers/openai_provider.py` is archived; model router refuses OpenAI | Leave provider code unless a release cleanup is explicitly approved; update docs only if needed | no urgent code change |

### P3 findings

| ID | Priority | Finding | Impact | Evidence | Recommended fix |
|---|---|---|---|---|---|
| FND-12 | P3 | Handoff UI is a panel, not a dedicated case continuation workspace | It is usable for accept/return but does not show a guided L2 investigation task list | `soc_dashboard/web/soc1-agent.js:259-293` | Improve after the workflow record exists |
| FND-13 | P3 | Asset criticality is environment-assisted, not an asset inventory | L2 impact remains less reliable for unknown assets | `analyze_l2` reads `SOAR_ASSET_CRITICALITY`: `soar/agents/analytics.py:333-346` | Integrate a future EDR/asset inventory model |

## 4. Unverified assumptions

- Historical Wazuh push success is not live proof of the current AGENT-01 source/runtime.
- Live Gemini output quality has not been evaluated.
- Live Neo4j and Chroma contents are not verified.
- Live Ubuntu migration state is not verified.
- EDR live response is not verified and is disabled.
- Isolated PostgreSQL real runs exist historically but no PostgreSQL Agent Core handoff suite was run in this task.

## 5. Existing code that must be reused

Do not replace or fork these components:

- `soar/orchestrator.py`
- `soar/durable_queue.py`
- `soar/worker.py`
- `soar/recommendation/store.py`
- `soar/approval_store.py`
- `soar/agents/runtime.py`
- `soar/agents/profiles.py`
- `soar/agents/tools.py`
- `soar/agents/store.py`
- `soar/agents/analytics.py`
- `soar/hybrid_rag.py`
- `soc_dashboard/routes/agent_routes.py`
- `soc_dashboard/web/soc1-agent.js`
- existing recommendation/agent migration and DB constraints

## 6. Implementation backlog

### Phase 1 - Critical correctness and security

**HF-01 - Lock the workflow contract before implementation**

- Objective: Define the authoritative alert/case/handoff/investigation relationship.
- Files: `soar/agents/store.py`, `soc_dashboard/routes/agent_routes.py`, `soar/recommendation/store.py`, `soar/persistence/models.py`
- Guidance: Reuse existing recommendation and handoff tables. Avoid a second workflow database.
- Acceptance: One handoff can resolve to exactly one recommendation/case and alert.

**HF-02 - Deploy and verify Agent migration in isolated PostgreSQL**

- Objective: Add no migration until isolated PostgreSQL test evidence exists.
- Files: `migrations/versions/f6b2c8d4e0a1_add_soar_agent_core.py`
- Acceptance: upgrade/rollback/upgrade and handoff/FK/check constraint tests pass.

### Phase 2 - SOC L1 triage completion

**HF-03 - Add L1 triage review**

- Objective: Persist accept/edit/reject and revised values.
- Files:
  - `soc_dashboard/routes/agent_routes.py`
  - `soc_dashboard/server.py`
  - `soar/agents/runtime.py`
  - `soar/recommendation/store.py`
  - `soc_dashboard/web/soc1-agent.js`
- Required behavior:
  - identity from session;
  - original AI result reference;
  - accepted/modified/rejected;
  - review note;
  - timestamp;
  - revised fields optional and bounded.
- Existing tests to extend: `test_agent_core.py`, `test_qa_agent_l1.py`, `test_soc_l1_workflow.py`.
- Acceptance: the API rejects spoofed reviewer identity and preserves the original AI result.

### Phase 3 - Persistent L1→L2 handoff

**HF-04 - Complete server-built handoff**

- Objective: Add case/evidence/indicator/MITRE/analyst-review context.
- Files:
  - `soar/agents/analytics.py`
  - `soar/agents/store.py`
  - `soc_dashboard/routes/agent_routes.py`
- Acceptance: client cannot alter privileged fields or omit server-known alert/case fields.

**HF-05 - Link handoff to case workflow**

- Objective: SYNCHRONIZE handoff and case state safely.
- Dependencies: HF-01, HF-04.
- Guidance: Define explicit transitions `OPEN`, `ACCEPTED`, `RETURNED`, plus case `ESCALATED`, `IN_REVIEW`, `CLOSED`.
- Acceptance: accept/return is authorized, audited and reflected in both views.

### Phase 4 - SOC L2 investigation

**HF-06 - Persist L2 investigation report**

- Objective: Save structured facts/hypotheses/timeline/risk/impact/report/recommendation.
- Files:
  - `soar/agents/analytics.py`
  - `soar/agents/store.py`
  - `soc_dashboard/routes/agent_routes.py`
- Acceptance: report can be reopened and tied to handoff/case/alert.

**HF-07 - Add handoff continuation context**

- Objective: L2 chat starts with accepted handoff context, not only an alert ID.
- Files:
  - `soc_dashboard/routes/agent_routes.py`
  - `soar/agents/runtime.py`
  - `soc_dashboard/web/soc1-agent.js`
- Acceptance: accepting a handoff produces the server context accepted by L2 chat.

### Phase 5 - Approval and audit

**HF-08 - Extend workflow integration**

- Objective: Bind human review, handoff and response approval to recommendation/case/audit.
- Files:
  - `soc_dashboard/server.py`
  - `soar/recommendation/store.py`
  - `soar/approval_store.py`
  - `soar/persistence/models.py`
- Acceptance: existing Four-Eyes/first-decision-wins tests remain green.

### Phase 6 - Hybrid RAG and Gemini

**HF-09 - Add complete RAG status to Agent tools**

- Objective: Report BM25, live/lexical Chroma and Neo4j status without claim of live synchronization.
- Files:
  - `soar/agents/tools.py`
  - `soar/hybrid_rag.py`
- Existing tests: `test_hybrid_rag_and_grounding.py`, `test_rag01_evidence_category.py`, `test_rag03_epistemic_split.py`.

**HF-10 - Add controlled Gemini evaluation**

- Objective: Controlled eval for grounding/hallucination/abstention/MITRE.
- Files:
  - `scripts/evaluate_ai_analyst_12_cases.py`
  - `scripts/evaluate_grounded_rag.py`
  - `tests/test_agent_core.py`
- Do not claim live quality from mocks.

### Phase 7 - UI integration

**HF-11 - Add task-oriented L1/L2 controls**

- Objective: Triage review, handoff completion and L2 report UI.
- Files:
  - `soc_dashboard/web/soc1-agent.js`
  - `soc_dashboard/web/soc1.js`
- Preserve the existing side-panel and role workspace design.

### Phase 8 - Regression, performance and release

**HF-12 - Regression and release gate**

- Minimum test commands:
  - workflow Agent suite;
  - RAG/approval suite;
  - isolated PostgreSQL Agent/RAG suite;
  - browser audit with fixed accounts.
- Do not deploy or run migrations without explicit authorization.

## 7. Smallest coherent implementation batch

Start with:

1. `HF-01` workflow contract.
2. `HF-03` L1 triage review.
3. `HF-04` complete handoff package.

This batch is coherent because it adds the missing human decision and server-built escalation context before adding L2 report and state synchronization.

Do not start with UI redesign, live Gemini tuning or EDR integration.

## 8. Defect counts

| Priority | Count |
|---|---:|
| P0 | 0 |
| P1 | 6 |
| P2 | 5 |
| P3 | 2 |

The P1 Agent migration item is a deployment blocker, not a code defect.

## 9. Must not change

- no production migration/deployment;
- no `.env` or credential modification;
- no Wazuh or partner infrastructure change;
- no active response execution;
- no playbook activation;
- no OpenAI fallback implementation;
- no replacement of PostgreSQL with SQLite;
- no new retrieval database or duplicate RAG pipeline;
- no force push or commit.

## 10. Recommended Claude completion report

Return:

- exact files changed;
- exact tests run and counts;
- migration status, if one was added;
- any skipped live/PG tests;
- acceptance evidence for triage review/handoff/report;
- explicit confirmation of no live response or external infrastructure mutation.
