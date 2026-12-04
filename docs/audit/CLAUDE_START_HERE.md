# CLAUDE_START_HERE

**Audited HEAD:** `52476f8`
**Branch:** `release/2026-11-28-baseline`

## Project snapshot

SOC-AIsoar-HybridRAG is a Starlette advisory SOC platform with PostgreSQL queue/store, Wazuh ingress, Rule/Playbook pipeline, Gemini-only AI, Hybrid RAG, role agents and Four-Eyes approval.

The existing Agent Core is committed locally but is not proven deployed to Ubuntu. The deployed runtime and repository/Agent Core commit are separate.

## What to trust

Verified by source and local tests:

- L1/L2/Admin/SOAR_DEV role profiles and tool permissions.
- Agent sessions, messages, tool calls and handoffs persist.
- Handoff self-decision is blocked.
- Handoff race decisions have one winner.
- Agent tools are read-only and have no active-response write tool.
- Approval and handoff Four-Eyes constraints exist in API/store/DB.
- Gemini is exclusive; OpenAI is refused.
- Deterministic degradation and prompt-injection guards exist.
- Full hermetic suite: `1814 passed, 61 skipped, 0 failed`.
- Workflow suite: `170 passed, 1 skipped`.
- RAG/AI/approval suite: `134 passed, 1 skipped`.

## What not to assume

- Do not assume the Ubuntu runtime has the Agent migration.
- Do not claim live Wazuh pull, live Gemini, live Neo4j or live Chroma quality.
- Do not treat mock/fixture RAG tests as live retrieval.
- Do not treat browser/static contract tests as live browser evidence.
- Do not activate EDR or containment.
- PostgreSQL claims without `SOAR_EPHEMERAL_PG_URL` remain unverified.

## Exact implementation sequence

Start with the smallest coherent batch:

1. **HF-01** define the alert/case/handoff/investigation relationship.
2. **HF-03** add and persist L1 triage accept/edit/reject.
3. **HF-04** complete and validate the server-built L1→L2 handoff.

### Inspect first

- `soar/agents/analytics.py`
- `soar/agents/runtime.py`
- `soar/agents/store.py`
- `soc_dashboard/routes/agent_routes.py`
- `soc_dashboard/server.py`
- `soar/recommendation/store.py`
- `soar/persistence/models.py`
- `soc_dashboard/web/soc1-agent.js`

### Preserve

- `SOAROrchestrator`
- `RecommendationStore`
- `AgentRuntime`
- `AgentStore`
- `HybridRAGRetriever`
- `ApprovalStore`
- existing role profile and tool registry
- existing DB constraints and handoff unique-one-per-message rule

### Do not broad-scan

Do not add a new workflow engine, RAG database or EDR implementation. Do not redesign the console first. Do not change existing approval semantics.

## Modification boundaries

Recommended files for the first batch:

```text
soar/agents/analytics.py
soar/agents/runtime.py
soar/agents/store.py
soc_dashboard/routes/agent_routes.py
soar/recommendation/store.py
soc_dashboard/web/soc1-agent.js
```

Only add a migration if an isolated PostgreSQL design review proves one is necessary.

## Required behavior

### L1 triage review

Persist:

- original agent result ID/message ID;
- accepted/modified/rejected;
- analyst identity from session;
- analyst note;
- optional bounded revised classification/severity/confidence;
- timestamp.

The AI result must remain separate from the human decision.

### Handoff

Server must build and validate:

- alert and recommendation/case references;
- original alert context;
- analyst assessment;
- AI findings;
- evidence origins/references;
- indicators;
- MITRE evidence;
- severity/confidence;
- false-positive assessment;
- unresolved questions;
- escalation reason;
- recommended L2 steps;
- creator/receiver/timestamps/status.

The client must not supply creator, role, approval, case or privileged fields.

## Test commands

```text
python -m pytest -q -p no:cacheprovider -rs \
  tests/test_agent_core.py \
  tests/test_qa_agent_l1.py \
  tests/test_qa_agent_l2.py \
  tests/test_qa_agent_admin_security.py \
  tests/test_soc_l1_workflow.py \
  tests/test_wf01_workflow_guard.py

python -m pytest -q -p no:cacheprovider -rs \
  tests/test_hybrid_rag_and_grounding.py \
  tests/test_rag01_evidence_category.py \
  tests/test_rag03_epistemic_split.py \
  tests/test_ai01_direct_client_governance.py \
  tests/test_ai02_03_04_single_flight_and_degradation.py \
  tests/test_mission4n32_four_eyes_e2e.py
```

Add focused tests for:

- persisted L1 triage review;
- identity spoof rejection;
- complete handoff payload;
- handoff/case linkage;
- L2 reopening accepted handoff;
- no AI result mutation by the human review.

## Acceptance criteria

The first batch is complete only if:

1. A controlled alert can receive an L1 AI triage.
2. L1 can accept, edit or reject it.
3. The original AI result and human decision remain distinct.
4. A server-built handoff includes case and evidence context.
5. A client cannot forge creator/receiver/approval fields.
6. L2 can open the persisted handoff and continue from it.
7. Four-Eyes remains unchanged.
8. `executed:false` remains true for all recommendations.
9. API and store tests pass with no live infrastructure changes.

## Completion return

Report:

- exact files changed;
- exact test commands and pass/fail/skip counts;
- migration status, if added;
- PostgreSQL/live skips;
- acceptance evidence for triage review and handoff;
- confirmation that no deployment, credential, Wazuh, partner infrastructure or containment action changed.
