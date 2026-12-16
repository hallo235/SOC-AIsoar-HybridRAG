# SOC L1 to SOC L2 Workflow Readiness

**Mission:** MISSION 02 - SOC L1 → SOC L2 End-to-End Workflow Engineering  
**Phase:** 1 - Workflow gap analysis  
**Audit HEAD:** `52476f8`  
**Audit date:** 2026-12-01

No code, migration, configuration or deployment changes are made in this phase.

## 1. Executive conclusion

The repository has strong components for ingestion, alert detail, deterministic triage, role agents, approval and case status, but it does not yet implement one authoritative end-to-end L1→L2 workflow record.

The strongest implemented path is currently:

```text
Wazuh webhook/pull
→ durable queue
→ worker/orchestrator
→ recommendation/case/approval
→ SOC console
→ role-bound Agent Core
→ persisted agent handoff
→ approval/audit
```

The core weakness is integration consistency:

- the Agent Core handoff is a separate persisted record;
- accepting a handoff does not change the recommendation/case state;
- L1 analyst accept/edit/reject of AI findings is not represented as a dedicated Agent Core contract;
- the handoff payload is server-built but not a complete L1-case evidence package;
- SOC L2 can investigate the alert, but there is no dedicated handoff-to-investigation continuation API;
- live Wazuh, live Gemini, live Neo4j and live Chroma evidence remain unavailable.

## 2. Current workflow architecture

### Ingestion

- Push endpoint: `POST /api/webhook/wazuh` and alias `POST /api/alerts`
- Implementation: `soc_dashboard/server.py::DashboardService._receive_alert_impl`
- Validation: `soc_dashboard/webhook_guard.py`
- Durable queue: `soar/durable_queue.py`
- Worker: `soar/worker.py`
- Normalization: `soar/ingestion.py`
- Orchestrator: `soar/orchestrator.py`
- Persistence: `soar_recommendations`, `soar_alerts`, `soar_ingest_queue`, `soar_cases` or recommendation case fields

### L1/L2 analyst workflow

- Recommendation list/detail/status: `soc_dashboard/server.py`
- Case notes/tasks/verdict: `soc_dashboard/server.py`
- Case and approval persistence: `soar/recommendation/store.py`
- Four-Eyes: `soar/approval_store.py`
- Workflow guard: `soar/workflow.py`, `soc_dashboard/server.py::_guard_analyst_transition`
- SOC console: `soc_dashboard/web/soc1.js`

### Agent workflow

- Profile registry: `soar/agents/profiles.py`
- Shared runtime: `soar/agents/runtime.py`
- Tool registry: `soar/agents/tools.py`
- Deterministic analytics:
  - `analyze_l1`
  - `analyze_l2`
- Persistence: `soar/agents/store.py`
- HTTP routes: `soc_dashboard/routes/agent_routes.py`
- Agent DB tables:
  - `soar_agent_sessions`
  - `soar_agent_messages`
  - `soar_agent_tool_calls`
  - `soar_agent_handoffs`

## 3. Workflow gap matrix

Status meanings:

- `IMPLEMENTED`: code exists.
- `PARTIAL`: only part of the required behavior exists.
- `MOCKED`: only mocks/fixtures demonstrate behavior.
- `MISSING`: no implementation found.
- `TESTED`: an automated test ran successfully.
- `LIVE_VERIFIED`: real infrastructure evidence was inspected.
- `NOT_VERIFIED`: insufficient evidence.

| Workflow step | API endpoint | Backend implementation | Database | Frontend | Agent/tool/permission | Existing test | Status/gap |
|---|---|---|---|---|---|---|---|
| Wazuh ingestion | `/api/webhook/wazuh`, `/api/alerts` | `DashboardService._receive_alert_impl`, `webhook_guard`, `durable_queue` | `soar_ingest_queue`, recommendation/alert models | Health/queue view | N/A | webhook, timestamp and queue tests | `IMPLEMENTED`, `TESTED`; historical live push only, current live `NOT_VERIFIED` |
| Queue and worker processing | `/api/v1/ingest/status/{id}`, worker loop | `SoarEventWorker`, `SOAROrchestrator` | queue tables and recommendation tables | Queue/DLQ views | N/A | worker, lease, concurrency tests | `IMPLEMENTED`, `TESTED`; real Ubuntu state `NOT_VERIFIED` |
| View real/controlled alert | `/api/v1/recommendations/{id}`, `/api/v1/recommendations` | recommendation store | `soar_recommendations`, `source_alert_json` | alert queue/detail | `alert.view` | console/source contract tests | `IMPLEMENTED`, `TESTED`; live alert presentation `NOT_VERIFIED` |
| Raw and normalized event context | recommendation detail exposes `source_alert` | recommendation store/orchestrator | source alert JSON and normalized fields | investigation detail | `alert.view` | workspace/evidence tests | `PARTIAL`; no dedicated raw-vs-normalized contract/UI split in the handoff |
| Asset/source/destination context | detail APIs | normalized alert + case observables | recommendation JSON | investigation cards | `alert.view` | adapter/workspace tests | `PARTIAL`; endpoint asset/process/network context is limited |
| Request L1 AI triage | `POST /api/v1/agent/chat` | `AgentRuntime.handle`, `analyze_l1` | agent session/message/tool-call tables | agent panel | SOC_L1 profile, `agent.chat`, L1 tools | Agent Core/L1 QA tests | `IMPLEMENTED`, `TESTED`; not live Gemini |
| Structured findings | chat response `analysis` | deterministic L1 analytics | agent message `result` | agent answer panel | read-only L1 tools | L1 structured-result tests | `PARTIAL`; contract differs from requested triage contract |
| Facts/hypotheses/unknowns | chat response | `Findings`: FACT/HYPOTHESIS/GAP | agent message JSON | agent answer rendering | L1 tools | L1 invariants | `IMPLEMENTED`, `TESTED` |
| Evidence and origin | chat `evidence/tool_calls`, stored `hybrid_rag` | tool calls and Hybrid RAG | recommendation/evidence JSON | evidence section | `knowledge.search`, alert tools | RAG/evidence tests | `PARTIAL`; provenance is distributed across recommendation and agent payload |
| MITRE mapping | alert/hybrid evidence, chat | `mitre.lookup`, evidence fusion | recommendation MITRE fields | evidence/detail view | `knowledge.search`, `mitre.lookup` | MITRE/RAG tests | `PARTIAL`; only supported when evidence exists |
| Severity/confidence | chat `severity`, `confidence` | deterministic L1 analyzer | recommendation/agent JSON | agent and investigation view | L1 tools | confidence and evidence tests | `IMPLEMENTED`, `TESTED`; calibration remains limited |
| AI recommended next steps | chat `recommendations` | L1 analytics | agent message JSON | agent answer | L1 tools | L1 QA tests | `IMPLEMENTED`, `TESTED` |
| Accept/edit/reject AI findings | no dedicated endpoint | only generic status/note APIs | `analyst_review` in recommendation | no explicit accept/edit/reject AI control | `alert.update` | status tests only | `MISSING` as an analyst decision contract |
| Record analyst decision | `PATCH /api/v1/recommendations/{id}/status` | recommendation store, `_guard_analyst_transition` | `analyst_review`, status | status pills/buttons | `alert.update` | workflow guard tests | `PARTIAL`; no AI finding revision payload |
| Close/monitor/escalate | recommendation status endpoints | workflow guard | recommendation/case JSON | status pills | `alert.update`, `case.update` | WF-01 tests | `IMPLEMENTED`, `TESTED` |
| Create persisted handoff | `POST /api/v1/agent/handoffs` | `AgentStore.create_handoff` | `soar_agent_handoffs` | agent handoff button | handoff permission, `alert.update` | Agent Core, QA-L1/Security tests | `IMPLEMENTED`, `TESTED` |
| Complete handoff payload | server-built draft | L1 `handoff_draft` | handoff JSON | inbox | SOC_L1 profile | S11 handoff test | `PARTIAL`; lacks complete case ID, raw context, evidence refs, indicators, analyst review, escalation history |
| L2 handoff inbox | `GET /api/v1/agent/handoffs` | `AgentStore.list_handoffs` | `soar_agent_handoffs` | handoff panel | target role/profile | Admin/QA handoff tests | `IMPLEMENTED`, `TESTED` |
| Accept/reject handoff | `POST /api/v1/agent/handoffs/{id}/decision` | `AgentStore.decide_handoff` | handoff status/decider/decision note | handoff decision controls | target profile, no creator-as-decider | dual-role/race/security tests | `IMPLEMENTED`, `TESTED` |
| Handoff acceptance changes case | no integration endpoint | no call to recommendation/case | handoff and recommendation remain separate | no linked continuation state | N/A | test asserts handoff does not touch recommendation | `MISSING` |
| Continue L2 investigation | `POST /api/v1/agent/chat` with alert context | `AgentRuntime`, SOC_L2 profile | agent session/message/tool-call tables | agent panel | SOC_L2 tools/permissions | L2 Agent tests | `PARTIAL`; can use alert context but is not tied to accepted handoff record |
| Correlate alerts/indicators | SOC_L2 tools | `incident.correlate`, `alert.related` | recommendation records | incidents/L2 view | `incident.correlate`, `alert.related` | L2 correlation tests | `IMPLEMENTED`, `TESTED` for host/IP/user |
| Attack timeline | L2 Agent analysis | incident correlation analytics | recommendation records | investigation/incident UI | SOC_L2 tools | L2 timeline test | `IMPLEMENTED`, `TESTED` deterministically |
| Hybrid RAG for L2 | via agent tools/chat and orchestrator RAG | BM25/Chroma/Neo4j retrievers | external stores + recommendations | agent/evidence UI | `knowledge.search`, `mitre.lookup` | RAG/L2 tests | `PARTIAL`; live stores and cross-store sync `NOT_VERIFIED` |
| Structured L2 report | chat `analysis` | L2 deterministic analytics | agent message JSON | agent answer | SOC_L2 tools | L2 Agent tests | `PARTIAL`; no dedicated persisted investigation report contract |
| Response recommendation | L2 chat/response plan, orchestrator approval | `analyze_l2`, approval store | agent message, recommendation/approval | response approval view | SOC_L2 tools, `response.approve` only for human | L2/approval tests | `IMPLEMENTED`, `TESTED` as recommendation/advisory |
| High-impact approval | `/api/v1/approvals/{id}/decision` | `ApprovalStore`, backend/API guard | approval JSON + recommendation | approval view | `response.approve`, authorized role | Four-Eyes and race tests | `IMPLEMENTED`, `TESTED` hermetically |
| Execution of approved action | governed EDR bridge | `execute_for_approval` | response execution JSON | execution status | separate EDR gateway; approval required | mock EDR tests | `IMPLEMENTED`, `TESTED`; live execution `NOT_VERIFIED/OFF` |
| Audit/case closure | status/audit APIs | update_review/audit log | recommendation/case/audit tables | audit activity/case view | RBAC permissions | audit/workflow tests | `IMPLEMENTED`, `TESTED`; append-only live DB `NOT_VERIFIED` |

## 4. Data-contract gaps

### Existing AI triage contract

The existing deterministic L1 result is in `soar/agents/analytics.py::analyze_l1`. It contains:

- `alert_id`
- `classification`
- `severity`
- `confidence`
- `headline`
- `findings`
- `knowledge_context`
- `escalation`
- `recommendations`
- `uncertainty`
- `handoff_draft`

It does not provide one flat contract with all requested fields:

- summary: absent as a dedicated field; only `headline`
- observed facts: embedded in `findings`
- hypotheses: embedded in `findings`
- unknowns: `uncertainty`
- evidence: tool refs and knowledge context; no unified evidence array
- indicators: absent
- false-positive assessment: only a classification label
- model/provider metadata: separate under `ai`
- analyst review state: absent

### Existing L2 investigation contract

The L2 result should be inspected in `soar/agents/analytics.py::analyze_l2` and contains timeline, entities, findings, risk, hunting and response-plan fields. It is evidence-oriented, but it is not tied to a dedicated persisted investigation case object.

### Existing handoff contract

The handoff payload is built in `analyze_l1` and persists:

- `alert_refs`
- `classification`
- `severity`
- `confidence`
- `facts`
- `hypotheses`
- `gaps`
- `questions_for_l2`
- optional sender note

It is missing or incomplete for:

- case ID and case reference;
- raw alert reference or raw payload snapshot;
- evidence objects and origins;
- indicators;
- MITRE technique/tactic evidence;
- false-positive assessment;
- L1 analyst accept/edit/reject state;
- unresolved questions separate from gaps;
- escalation reason;
- recommended L2 investigation steps;
- handoff timestamp fields beyond the handoff record;
- acceptance state synchronized to the recommendation/case.

## 5. State-transition gaps

The system has two independent workflow state models:

1. Pipeline/recommendation states:
   `NEW`, `ACKNOWLEDGED`, `IN_REVIEW`, `ESCALATED`, `RESOLVED`, `DISMISSED`.
2. Agent handoff states:
   `OPEN`, `ACCEPTED`, `RETURNED`.

They are not currently synchronized.

Accepting a handoff is explicitly tested not to modify approval or recommendation state. This prevents an unintended workflow side effect, but it means the system cannot derive:

- whether L2 has accepted a case;
- whether L1 escalation is being actively investigated;
- which handoff corresponds to the recommendation;
- whether a handed-off case was returned and requires L1 action.

The minimal design should add explicit workflow transitions rather than reuse existing statuses with ambiguous semantics.

## 6. Critical gaps

### P0

1. No dedicated L1 analyst review of the AI triage.
2. No complete server-owned L1→L2 handoff-to-case/workflow link.
3. No live end-to-end evidence of the controlled Wazuh workflow.
4. No live Gemini quality/evaluation evidence.

### P1

1. Hand-off payload lacks evidence objects, indicators and MITRE detail.
2. No dedicated persisted L2 investigation report.
3. No synchronized handoff and recommendation/case state.
4. Returning a handoff has no documented L1 continuation workflow.
5. L2 context only receives alert ID and handoff payload; no dedicated case continuation transaction.

### P2

1. Live Neo4j and Chroma consistency is not verified.
2. RAG stale-document policy and reconciliation are not exposed as a workflow criterion.
3. Raw and normalized alert presentation should be separated clearly in the UI.
4. Alert asset/process/network context is incomplete for EDR-ready correlation.

## 7. Existing implementation to reuse

Do not create a second workflow engine. Reuse:

- `SOAROrchestrator` for alert processing;
- `RecommendationStore` for recommendation/case source of truth;
- `AgentRuntime` and `AgentStore` for role agents and persisted conversations;
- `analyze_l1` and `analyze_l2` for deterministic evidence-bound analysis;
- `HybridRAGRetriever` for retrieval;
- `ApprovalStore` and DB constraints for Four-Eyes;
- `soc1.js` investigation and status components;
- existing RBAC and permission catalog;
- existing workflow guard and append-only audit patterns.

## 8. Recommended minimal implementation plan

### Phase 2 - Data contract and state-transition design

- Extend the existing L1 analysis without replacing it.
- Add a server-owned analyst review object with:
  - original AI result reference;
  - accepted/modified/rejected status;
  - analyst notes;
  - modified classification/severity/confidence;
  - reviewer identity;
  - timestamp.
- Define a stable handoff payload contract using existing alert/case/agent IDs.
- Add explicit handoff/case workflow mapping:
  - handoff ID;
  - recommendation/case ID;
  - alert ID;
  - source handoff state;
  - continuation state.
- Keep `executed=false`.

### Phase 3 - L1 completion

- Add L1 AI triage accept/edit/reject API and UI.
- Persist the edited/accepted AI decision in `analyst_review`.
- Separate telemetry, evidence and analyst decision in the investigation UI.
- Add a complete handoff preview before persistence.

### Phase 4 - Handoff

- Build and validate handoff payload only in `AgentStore`/route logic.
- Include case ID, evidence references, indicators, MITRE mappings and escalation reason.
- Integrate handoff creation with recommendation status `ESCALATED`.
- Integrate handoff acceptance with a dedicated in-progress case state.
- Preserve no-creator-as-decider and database constraints.

### Phase 5 - L2 completion

- Add persisted L2 investigation report and conclusion.
- Tie each L2 report to handoff ID and case/recommendation ID.
- Add timeline/correlation/impact/response recommendation as one structured report.
- Preserve facts/hypotheses/unknowns separation.

### Phase 6 - Approval/audit

- Reuse existing approval store and approval endpoint.
- Add the human decision and handoff conclusion to case audit history.
- Keep action execution off by default.

### Phase 7 - Evaluation

- Build controlled synthetic/approved lab alert evaluation.
- Add a regression set for false grounding and unsupported claims.
- Report deterministic Agent Core and Gemini behavior separately.

### Phase 8 - UI

- Extend the existing investigation workspace.
- Add AI triage review controls.
- Add L2 handoff inbox/continuation view.
- Avoid a console-wide redesign.

## 9. Recommended acceptance priorities

The first end-to-end vertical slice should be:

```text
controlled alert
→ persisted recommendation/case
→ L1 triage
→ explicit accept/modify/reject
→ complete persisted handoff
→ L2 accept
→ L2 structured investigation
→ recommendation
→ Four-Eyes decision
→ audit/case closure
```

It should be complete with no live action execution, no live EDR change and no live Gemini claim unless separately verified.

## 10. Phase 1 verification

Focused workflow test run:

```text
python -m pytest -q -p no:cacheprovider -rs \
  tests/test_agent_core.py \
  tests/test_qa_agent_l1.py \
  tests/test_qa_agent_l2.py \
  tests/test_qa_agent_admin_security.py \
  tests/test_soc_l1_workflow.py \
  tests/test_wf01_workflow_guard.py \
  tests/test_apr01_approval_first_decision_wins.py

170 passed, 1 skipped
```

The skipped test requires an isolated `SOAR_EPHEMERAL_PG_URL`.

No live/real-data access occurred during the test run.
