# Technical Defense Q&A — SOC-AIsoar-HybridRAG

**Evidence snapshot:** branch `release/2026-11-28-baseline`, HEAD `52476f8`, local uncommitted source  
**Use:** technical defense preparation; answers describe inspected source and executed tests, not production claims

## Architecture and workflow

### 1. What is the operational source of truth?

PostgreSQL is the operational source of truth for IAM, alerts, recommendations, cases, approvals, queue state, audit and Agent Core records. SQLite paths are for hermetic testing/local compatibility, not a production fallback. See [ADR-01](../decisions/ADR.md) and [CLAUDE.md](../../CLAUDE.md).

### 2. How does an alert enter the workflow?

The Wazuh webhook is validated, durably queued, then processed by the worker/orchestrator into normalized alert and recommendation data. The implementation is in [server.py](../../soc_dashboard/server.py), [webhook_guard.py](../../soc_dashboard/webhook_guard.py), [durable_queue.py](../../soar/durable_queue.py), and [worker.py](../../soar/worker.py). This assessment did not replay a real Wazuh alert.

### 3. Does repository HEAD prove what is running on Ubuntu?

No. The local branch and current Ubuntu runtime are separate. Repository code, tests, and an implementation report do not prove that the current Agent Core or its schema is deployed. Current deployment state was not inspected.

### 4. What is the role of the Agent Core?

It provides role-bound L1, L2, Admin and SOAR Developer profiles over a shared runtime/store, with server-side permissions and bounded tools. See [profiles.py](../../soar/agents/profiles.py), [runtime.py](../../soar/agents/runtime.py), and [tools.py](../../soar/agents/tools.py).

### 5. Are L1/L2 findings just free-form model prose?

No. [analytics.py](../../soar/agents/analytics.py) deterministically builds structured results; findings are FACT, HYPOTHESIS or GAP and carry tool-call references. Optional AI wording is separate and cannot be treated as an analyst decision.

## L1 review and L1 → L2 handoff

### 6. How is an L1 human decision represented?

`POST /api/v1/agent/triage-review` accepts `ACCEPTED`, `MODIFIED` or `REJECTED` and persists the review in existing recommendation review JSON. It is separate from the saved AI result. See [agent_routes.py](../../soc_dashboard/routes/agent_routes.py) and [store.py](../../soar/recommendation/store.py).

### 7. How are modified confidence values bounded?

The route requires a numeric, finite value within `[0, 1]`, rejects booleans and safely rejects huge integers. Regression coverage includes `10**400`, NaN, both infinities, out-of-range values and the valid boundaries. See [test_agent_core.py](../../tests/test_agent_core.py).

### 8. Can the browser choose the analyst identity or role?

No. The route derives the authenticated identity/profile from server context and allow-lists request fields. Client-supplied identity/role metadata is rejected. RBAC tests exercise spoofed identity, unauthorized L2 and anonymous requests.

### 9. Does a review overwrite the original AI analysis?

No. The analyst review is persisted as a separate object, references the original session/message and stores a digest. The assistant message's original analysis is asserted unchanged by [test_agent_core.py](../../tests/test_agent_core.py).

### 10. What makes a repeated review request safe?

The same decision is treated idempotently; a different second decision conflicts. SQLite serializes with `BEGIN IMMEDIATE`, and PostgreSQL locks the recommendation row. The focused hermetic tests cover duplicate and concurrent conflicting requests; PostgreSQL execution was skipped here.

### 11. How is a handoff bound to the correct alert and case?

The server checks session ownership, L1 profile, assistant message role, analysis/task/session alert IDs, canonical recommendation ownership and the expected case/alert relationship before constructing the handoff. Cross-alert review references are rejected.

### 12. Can the client supply privileged handoff evidence?

The handoff payload is rebuilt server-side from persisted recommendation/alert, saved agent analysis/tool calls, case and review. Browser-provided evidence/provenance/identity fields do not become authoritative payload fields.

### 13. How are handoff facts distinguished from hypotheses and gaps?

The payload has separate `observed_facts`, `hypotheses`, and `unknowns`/`gaps`. A FACT must reference successful persisted tool calls; malformed finding kinds or missing/failed references are rejected.

### 14. How are evidence provenance and indicators handled?

Evidence references retain saved origin/category/provenance metadata. Indicators are derived from the persisted alert entities. The code does not mint indicators from a client-supplied handoff body.

### 15. When is MITRE ATT&CK included?

The handoff maps only technique/tactic fields extracted from persisted alert rule metadata. It returns no mapping when those persisted fields are absent. It does not claim that lexical knowledge hits prove an alert technique.

### 16. Is a matching source IP alone enough to include a related alert?

No. Current handoff construction restricts candidates to the same source mode and a 24-hour window, then uses shared incident-correlation policy, including hub suppression, and includes only requested IDs in the resulting correlation group. See [agent_routes.py](../../soc_dashboard/routes/agent_routes.py) and [incident_correlation.py](../../soar/incident_correlation.py).

### 17. Can a handoff retry create duplicates?

The AgentStore/database has a unique handoff-per-message constraint. Duplicate creation is translated to a conflict rather than creating a second handoff. See [agents/store.py](../../soar/agents/store.py) and the regression cases in [test_agent_core.py](../../tests/test_agent_core.py).

### 18. Who can decide a handoff?

The receiver must be in an authorized target profile, and the creator cannot decide their own handoff. The store uses compare-and-set on `OPEN`, so the first decision wins across backends. Database Four-Eyes constraints remain in place.

## Approval, audit, and advisory-only safety

### 19. Can the agent approve its own recommendation?

No. Approval is a human API/store workflow; the requester and approver must differ. Four-Eyes checks exist in application/API logic and the PostgreSQL constraint `ck_soar_approvals_four_eyes`. See [approval_store.py](../../soar/approval_store.py) and [SECURITY.md](../security/SECURITY.md).

### 20. Does an approval automatically mean an action executed?

No. An approval decision and execution are distinct. Advisory recommendations retain `executed: false`; agent tools are read-only and have no containment execution tool.

### 21. What did the approval-to-case regression expose?

An approval transition could set recommendation status to `IN_REVIEW` while the persisted case stayed `OPEN`, because the store rehydrated its locked case snapshot. Both SQLite and PostgreSQL paths now promote `OPEN`/`NEW` to `IN_PROGRESS` for that transition while preserving the persisted case details. The prior two failing hermetic tests now pass.

### 22. Is every audit write failure surfaced?

For handoff create/decision, the success audit is written in the same store transaction as the mutation. API regressions verify audit failure returns 500 and rolls back the handoff state. Denial audit errors also propagate. SQLite L1-review persistence still uses a separate IAM audit transaction.

### 23. Are primary workflow state and audit records atomic?

Handoff creation and decision are atomic with their success audit in `AgentStore`: either both commit or neither does. SQLite-backed L1 triage review and its IAM audit remain separate transactions, so an audit failure can leave the review persisted without an audit record. No cross-store outbox or migration was added.

## AI, evaluation, and retrieval

### 24. Which runtime LLM provider is permitted?

Google Gemini only. Model IDs are centralized in [gemini_models.py](../../soar/gemini_models.py); there is no OpenAI runtime fallback. Provider degradation follows the documented `AI_DEGRADED` behavior.

### 25. Does the offline evaluation prove Gemini quality?

No. It constructs `AIAnalyst(enable_live=False)`. The results characterize deterministic offline behavior and retrieval on the selected dataset, not Gemini wording, latency, token cost, or live quality.

### 26. What dataset was evaluated?

`data/evaluation/independent_dataset_v1.jsonl`, 80 samples, with dataset provenance labels checked by the evaluator. Dataset partition integrity tests are in [test_mission4n26_evaluation_and_calibration.py](../../tests/test_mission4n26_evaluation_and_calibration.py).

### 27. What was the offline Recall@1 result and gate?

Recall@1 was `0.9605`; the declared minimum is `0.60`, and the gate passed. A regression with no retrieved techniques confirms the gate fails below threshold.

### 28. Why were ranking metrics changed?

The old extraction could count multiple techniques from a single evidence result inconsistently and produced impossible values above 1. The updated evaluators rank unique technique IDs and use bounded precision/recall/NDCG calculations. Historical JSON reports were not rewritten.

### 29. How should the calibration metrics be interpreted?

Brier was `0.1169` and ECE `0.1231`, but only 13 committed predictions were calibrated; 53 abstentions were excluded and separately counted. This is limited offline evidence, not sufficient to claim broad or live calibration.

### 30. What does BM25 do?

The governed local corpus uses BM25 lexical retrieval. The Agent Core also applies lexical BM25 to locally read ChromaDB chunks. See [hybrid_rag.py](../../soar/hybrid_rag.py) and [tools.py](../../soar/agents/tools.py).

### 31. Does Agent `knowledge.search` perform live Chroma embeddings?

No. In that tool, Chroma chunks are read locally and ranked lexically; the result explicitly says “no live embedding.” The separate pipeline has an optional semantic Chroma path, which was not live-verified here.

### 32. Does Agent `knowledge.status` prove Neo4j is healthy?

No. It reports configuration/enabled flags and explicitly does not probe Neo4j. The pipeline has a separate optional live graph path. No live Neo4j query was run.

### 33. Is cross-store synchronization between BM25, Chroma and Neo4j guaranteed?

No such guarantee was established by this assessment. The components have distinct ingestion/retrieval paths. Live freshness, reconciliation, role filtering and synchronization remain unverified.

### 34. What do the offline ranking results say?

On the 80-sample deterministic run: Recall@1/3/5 was `0.9605/1.0/1.0`; Precision@1/3/5 was `1.0/0.3596/0.2158`; MRR and NDCG@3/@5 were `1.0`. These values apply only to that evaluator, dataset and offline retriever.

## Verification and release boundaries

### 35. Was PostgreSQL integration verified in this assessment?

No. `SOAR_EPHEMERAL_PG_URL` was unset; the PostgreSQL test was skipped. No production database was accessed. PostgreSQL-specific claims must wait for isolated ephemeral-database execution.

### 36. Was the browser workflow visually verified?

No new browser run was performed for this assessment. Existing browser reports are historical and do not prove the current uncommitted local snapshot.

### 37. Was the live Wazuh path tested?

No. Historical owner evidence of Wazuh push is not a current test of this repository snapshot or deployed runtime. Current end-to-end live status is NOT VERIFIED.

### 38. Was a live Gemini call made or a secret exposed?

No. The offline evaluator used deterministic mode; no API key was printed or inspected.

### 39. Were deployments, migrations, commits or partner changes made?

No. No Ubuntu access/restart, production migration/database change, Wazuh/Tailscale/TLS/firewall/credential change, active response, commit or push occurred.

### 40. What remains before graduation?

Define the retry/atomicity policy for workflow state and audit, run isolated PostgreSQL coverage, verify L1/L2 browser behavior, demonstrate a controlled alert on the current deployment, and assess Gemini/live RAG separately. Keep HF-06 investigation-report persistence and HF-07 handoff continuation out of this completed batch.
