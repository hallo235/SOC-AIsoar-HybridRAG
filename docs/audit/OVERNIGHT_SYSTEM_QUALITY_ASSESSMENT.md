# Overnight System Quality Assessment

**Project:** SOC-AIsoar-HybridRAG  
**Assessment date:** 2026-12-01  
**Branch / HEAD:** `release/2026-11-28-baseline` / `52476f8`  
**Assessment type:** source and hermetic-test assessment; no production or partner access

## Executive verdict

**PASS_WITH_CONDITIONS for the current source snapshot; NOT GRADUATION-READY for a live end-to-end demonstration.**

The local implementation has a coherent advisory workflow, and the changed L1 review, server-built handoff, deterministic evaluation, and approval/case transition have focused regression coverage. However, the current Windows worktree is uncommitted, PostgreSQL coverage was skipped because `SOAR_EPHEMERAL_PG_URL` was unset, and there is no fresh live verification of Wazuh, Gemini, Neo4j, ChromaDB, or the Ubuntu runtime. One confirmed audit-reliability finding remains open.

This assessment does not authorize or perform a deployment, migration, production database operation, partner change, active response, commit, or push.

## Evidence labels

- **IMPLEMENTED:** source code contains the behavior.
- **TESTED:** a hermetic test ran successfully against the code.
- **INTEGRATION-TESTED:** a configured isolated service/database was exercised.
- **LIVE-VERIFIED:** current real infrastructure evidence was inspected during this assessment.
- **NOT VERIFIED:** no current evidence was collected. Historical evidence is identified as historical, not current.

## Current architecture

```text
Wazuh push / optional Indexer pull
  → webhook validation
  → durable PostgreSQL queue / worker
  → normalization, rules and orchestration
  → persisted alert + recommendation + case + optional approval
  → role-bound SOC L1 Agent Core and read-only tools
  → persisted L1 ACCEPTED / MODIFIED / REJECTED review
  → server-validated L1 → L2 handoff
  → SOC L2 investigation / correlation / advisory response plan
  → authorized human Four-Eyes approval
  → audit and case workflow
```

PostgreSQL remains the operational source of truth. Existing recommendation, approval, AgentStore, Agent Core and RBAC components are reused. The HF-01/03/04 implementation adds no schema migration or second workflow engine. Runtime inference is Gemini-only; deterministic analysis remains available when AI is degraded. Agent recommendations remain advisory (`executed: false`).

## Workflow gap matrix

| Workflow stage | Source status | Test status | Current live status | Remaining gap |
|---|---|---|---|---|
| Wazuh ingestion and durable queue | IMPLEMENTED | TESTED | NOT VERIFIED in this assessment; historical owner evidence exists | Re-run controlled end-to-end against the current deployed revision |
| Persisted alert/recommendation/case | IMPLEMENTED | TESTED | NOT VERIFIED | PostgreSQL integration not run here |
| L1 Agent triage and structured findings | IMPLEMENTED; deterministic analytics separate facts, hypotheses and gaps | TESTED | NOT VERIFIED | Live Gemini phrasing/quality is not established by mocks |
| L1 human review | IMPLEMENTED; persisted separately from original AI result | TESTED | NOT VERIFIED | PostgreSQL/browser integration not run |
| L1 → L2 handoff | IMPLEMENTED; server rebuilds trusted context and validates alert/case links | TESTED | NOT VERIFIED | PostgreSQL constraints and live analyst workflow not rechecked |
| L2 inbox and investigation | IMPLEMENTED; alert correlation, timeline, read-only investigation and response recommendations | TESTED | NOT VERIFIED | No dedicated persisted L2 investigation report or handoff continuation workflow (HF-06/HF-07) |
| Approval / Four-Eyes | IMPLEMENTED in API, store and DB constraints | TESTED hermetically | NOT VERIFIED | PostgreSQL-specific tests skipped |
| Audit | IMPLEMENTED for L1 review and handoff; audit exceptions now propagate instead of being suppressed | TESTED in SQLite and API failure regressions | NOT VERIFIED | Primary workflow writes and audit writes are separate transactions; failure/retry policy still needs a decision |
| Hybrid RAG | IMPLEMENTED with BM25, Chroma lexical/optional semantic retrieval and Neo4j/static graph path | TESTED offline/mocked | NOT VERIFIED for live stores | No live content, synchronization, freshness or role-filter verification |

### Contract and state notes

- L1 decisions are `ACCEPTED`, `MODIFIED`, or `REJECTED`; reviewer identity comes from the authenticated server context.
- Original AI analysis is preserved. The review references its originating session/message and digest.
- Review persistence uses the existing recommendation review JSON; no new table was added.
- Handoff fields are reconstructed server-side from persisted recommendation, alert, saved analysis/tool results, case, and review. FACT/HYPOTHESIS/GAP separation is maintained.
- A handoff is unique per assistant message. Handoff creator/recipient role checks and Four-Eyes rules remain.
- The recent approval regression revealed that a persisted `OPEN`/`NEW` case could remain stale when its recommendation moved to `IN_REVIEW`. Both stores now promote that persisted case to `IN_PROGRESS` while preserving current case data; the two previously failing hermetic tests pass.

## Offline quality evaluation

Command:

```text
python -c "from pathlib import Path; import json; from scripts.continuous_evaluation import run_continuous_evaluation; r,p=run_continuous_evaluation(Path('data/evaluation/independent_dataset_v1.jsonl')); print(json.dumps({'passed':p,'sample_count':r.get('dataset',{}).get('total_samples',r.get('total_samples')),'metrics':r.get('metrics'),'gates':r.get('regression_gates')}, sort_keys=True))"
```

Result: **PASS, 80 samples**, using `AIAnalyst(enable_live=False)` and offline retrieval. This is deterministic/offline evidence, **not Gemini quality evidence**.

| Metric | Result | Interpretation |
|---|---:|---|
| Recall@1 / @3 / @5 | 0.9605 / 1.0 / 1.0 | Unique technique-ID retrieval ranking |
| Precision@1 / @3 / @5 | 1.0 / 0.3596 / 0.2158 | Bounded to `[0,1]`; precision denominator is K |
| MRR / NDCG@3 / @5 | 1.0 / 1.0 / 1.0 | On the offline dataset and current deterministic retriever |
| Brier / ECE | 0.1169 / 0.1231 | Only 13 committed predictions; abstentions excluded |
| Abstentions | 53 | Recorded separately from calibration |
| P50 / P95 latency | 9.98 / 10.76 ms | Local deterministic run; not live model latency |
| Auto-executions | 0 | Safety gate passed |
| Provenance compliance | 1.0 | Dataset-level label check |

The retrieval evaluator now deduplicates technique IDs, uses bounded ranking metrics, and declares the ranking unit. The continuous evaluator now enforces its previously declared Recall@1 minimum (`0.60`). Historical checked-in evaluation JSON reports were **not regenerated** and contain earlier mathematically invalid values; they must not be used as current metric evidence.

## Security review findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | [soar/recommendation/store.py](../../soar/recommendation/store.py) | 463-488 | FIXED: successful SQLite L1 triage review now emits an IAM audit record; the recommendation and IAM audit stores do not share an atomic transaction. | 9/10 |
| 2 | 🟡 MEDIUM | [soc_dashboard/routes/agent_routes.py](../../soc_dashboard/routes/agent_routes.py) | 503-511 | FIXED: `_audit()` no longer suppresses persistence exceptions; handoff create/decision requests return an error rather than success when audit writing fails. | 9/10 |
| 3 | 🟡 MEDIUM | [soar/recommendation/store.py](../../soar/recommendation/store.py) | 425-485 | OPEN RISK: SQLite-backed L1 review state commits before its separate IAM audit transaction. Audit failure can leave a persisted review without its audit record; the cross-database retry gap needs an outbox or shared transaction design. | 8/10 |
| 4 | 🟡 MEDIUM | [soar/agents/store.py](../../soar/agents/store.py) | 142-228 | FIXED: handoff create/decision and success audit now use one SQLAlchemy transaction. Failure injection verifies audit-write failure rolls back the handoff mutation. | 9/10 |

The original missing L1-review audit event and handoff audit exception suppression are fixed with focused tests. Handoff state and its success audit now commit atomically. The remaining risk is SQLite-backed L1 review state versus its separate IAM audit transaction; no outbox, second database or schema change was introduced.

## Regression and reliability findings

| Finding | Status | Evidence |
|---|---|---|
| QA-03: huge integer confidence could raise `OverflowError` and return HTTP 500 | FIXED | API validation regression covers `10**400`, NaN, infinities, out-of-range values and boundaries |
| Handoff audit write failure could be hidden by a success response | FIXED | API regressions cover create and decision; both return HTTP 500 when audit persistence raises |
| Handoff state could commit without its success audit | FIXED | Both writes now share a transaction; failure-injection tests verify no state or success audit is committed |
| SQLite L1 review and IAM audit are not atomic | OPEN RISK | They use separate database transactions; no outbox/retry repair behavior is implemented |
| Incorrect offline retrieval precision/NDCG could exceed 1.0 | FIXED | Evaluation functions rank unique relevant IDs; focused tests bound metrics |
| Declared Recall@1 threshold was absent from gate results | FIXED | New no-evidence regression confirms the gate fails below 0.60 |
| Approval `IN_REVIEW` did not promote an OPEN case | FIXED in both stores | Two previously failing hermetic approval/workflow tests now pass; opt-in PostgreSQL regression added |
| Primary workflow/audit transaction is not atomic; idempotent retry may not repair missing audit | OPEN RISK | Transaction boundary is source-confirmed; retry-repair path not tested |

## RAG and AI verification

- Agent `knowledge.search` runs BM25 over governed local content and lexical BM25 over ChromaDB chunks; it explicitly reports no live embedding for the latter.
- The Agent Core status tool reports whether Neo4j is configured/enabled but does **not** probe Neo4j.
- The pipeline has optional semantic Chroma and Neo4j paths, plus local BM25 and static graph mapping. Their existence is not proof of current live availability, freshness, cross-store synchronization, or authorization filtering.
- Offline evaluation uses deterministic Agent Core behavior. It does not evaluate Gemini-generated wording, live prompt-injection resilience, live provider latency, token costs, or model abstention.
- No live Gemini, ChromaDB, Neo4j, Wazuh Indexer, production or partner infrastructure was accessed.

## Tests and verification

The full hermetic suite excluding the known Windows network flake was rerun after the handoff atomicity fix and finished **1836 passed, 61 skipped, 1 deselected**. An earlier unfiltered run, before the final audit-helper change, had **1833 passed, 61 skipped, 1 failed**; the failure was `test_real_wazuh_sender_to_real_http_server_end_to_end` with the documented `WinError 10053` connection-abort flake. Focused evidence:

| Command | Result |
|---|---|
| `python -m pytest -q tests/test_agent_core.py -k 'triage_review'` | 17 passed, 22 deselected |
| `python -m pytest -q tests/test_agent_core.py tests/test_qa_agent_l1.py tests/test_qa_agent_admin_security.py` before handoff audit fix | 112 passed |
| `python -m pytest -q tests/test_qa_agent_admin_security.py -k handoff_audit_failure_never_returns_success` | 2 passed, 49 deselected |
| `python -m pytest -q tests/test_agent_core.py tests/test_qa_agent_l1.py tests/test_qa_agent_admin_security.py` after audit fix | 114 passed |
| `python -m pytest -q tests/test_qa_agent_admin_security.py tests/test_agent_core.py tests/test_qa_agent_soar_data.py -k handoff` after atomicity fix | 11 passed, 5 skipped, 104 deselected; skipped tests require PostgreSQL |
| `python -m pytest -q tests/test_qa_agent_admin_security.py tests/test_agent_core.py tests/test_qa_agent_l1.py tests/test_qa_agent_soar_data.py` after atomicity fix | 126 passed, 18 skipped |
| `python -m pytest -q tests/test_mission4n26_evaluation_and_calibration.py tests/test_hybrid_rag_and_grounding.py` | 44 passed |
| `python -m pytest -q tests/test_phase2_knowledge_and_playbooks.py::test_api_approval_decision_does_not_execute_or_resolve_incident tests/test_mission3_live_staging_integration.py::test_full_13_step_pipeline_end_to_end tests/test_agent_core.py::test_stale_recommendation_updates_preserve_persisted_triage_review_and_case_link tests/test_apr01_approval_first_decision_wins.py` | 7 passed, 1 skipped |
| `python -m pytest -rs -q -k "not test_real_wazuh_sender_to_real_http_server_end_to_end"` after audit fix | **1835 passed, 61 skipped, 1 deselected** |
| `python -m pytest -rs -q -k "not test_real_wazuh_sender_to_real_http_server_end_to_end"` after handoff atomicity fix | **1836 passed, 61 skipped, 1 deselected** |

The PostgreSQL test skip requires a configured, explicitly isolated database. The full test harness reported zero live/real-data access attempts and no operational database/vector-store changes. The final filtered run passed; only the earlier unfiltered run failed on the documented Windows network flake.

## Graduation blockers and recommended next actions

1. Decide whether the remaining SQLite-backed L1 review/IAM audit gap warrants a supported shared transaction or outbox; handoff state and success audit now commit atomically.
2. Run the new and existing PostgreSQL workflow tests only against an isolated database whose name contains `ephemeral` or `_bench`; `SOAR_EPHEMERAL_PG_URL` was not configured here.
3. Perform a browser validation of L1 review and L2 handoff on an isolated/demo instance.
4. Arrange an approved, controlled Wazuh end-to-end replay against the current deployed revision; do not infer deployment from repository HEAD.
5. Evaluate Gemini separately with a controlled approved dataset and report model version, prompt version, token usage, latency, failures, factuality, unsupported claims and abstention.
6. Verify live Chroma/Neo4j availability, provenance/freshness, role filtering and synchronization independently.
7. Keep HF-06 investigation-report persistence and HF-07 handoff continuation out of this batch; they remain future work.

## Graduation demo scenario

Use an isolated demo environment and a synthetic/approved replay alert. Show the data provenance badge; inspect raw and normalized context; request deterministic or Gemini triage with the mode labeled; inspect facts, hypotheses, gaps and evidence references; submit an L1 review; create the server-built handoff; accept/return it as a different authorized L2 user; inspect the case state and saved context; make an advisory response recommendation; have a different authorized user make the approval decision; show `executed: false` and audit evidence. Do not execute containment or describe synthetic data as live.

## Scope boundary

No Ubuntu service was restarted or modified. No production migration/database was accessed or changed. No partner Wazuh, VM, Tailscale, TLS, firewall or credential was touched. No active response was executed. No commit or push was made.
