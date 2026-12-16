# PROJECT DISCOVERY & GRADUATION READINESS AUDIT

**Project:** SOC-AIsoar-HybridRAG  
**Audit date:** 2026-12-01  
**Audit HEAD:** `52476f8`  
**Branch:** `release/2026-11-28-baseline`  
**Working tree at audit:** clean

This report distinguishes implementation, automated testing, integration verification and live verification. The Ubuntu runtime was not accessed. The repository and test evidence are the highest available sources of truth for this audit.

## A. Executive Summary

### Overall result

SOC-AIsoar-HybridRAG is a materially implemented advisory SOC platform with:

- Starlette/Uvicorn API and role-bound browser console.
- PostgreSQL operational persistence and durable ingestion queue.
- Wazuh push and pull implementations.
- Rules, playbooks, Hybrid RAG, Gemini-only AI and deterministic degradation.
- SOC L1/L2, Admin and SOAR Developer agent profiles.
- Persisted agent sessions, tool calls and handoffs.
- Backend-enforced RBAC and database/API Four-Eyes controls.
- Append-oriented audit support and governed active-response bridge.

The project is **not yet verified as a complete live production workflow**. Live Wazuh push evidence exists historically, but this audit did not access the Ubuntu host or partner lab. Live Indexer pull, live Gemini quality, live Neo4j/Chroma consistency and live EDR execution remain unverified or disabled.

### Major strengths

- Strong separation between ingestion, queue, worker and orchestration.
- Durable queue with fingerprint deduplication, leases, fencing tokens, retry and DLQ.
- Four-Eyes enforced in API, application store and database.
- Agent tools are read-only and permission-checked.
- Prompt-injection, secret redaction and no-execution guards are implemented.
- Extensive hermetic test suite and independent QA regression tests.
- Browser, RBAC, RAG, webhook, queue and approval behavior have code and tests.

### Largest risks

1. The Agent Core is committed locally but not pushed or deployed.
2. The live Wazuh → SOAR → worker → PostgreSQL → L1/L2 approval chain was not reverified end-to-end.
3. Neo4j and Chroma live contents and synchronization are unknown.
4. The live Gemini path is not quality-evaluated.
5. Wazuh Indexer pull is blocked by external prerequisites.
6. EDR live execution is intentionally disabled and untested live.
7. PostgreSQL-specific Agent Core, queue and audit claims are not all covered in this local run.
8. Old demo credentials remain in repository history and require rotation.

### Verified test evidence

The hermetic suite was run directly at HEAD `52476f8`:

```text
python -m pytest -q -rs -p no:cacheprovider
1814 passed, 61 skipped, 0 failed
```

The focused core audit run passed 344 tests with 19 PostgreSQL/live skips.

## B. Repository & Architecture Map

### Repository structure

| Area | Key paths |
|---|---|
| API and console | `soc_dashboard/server.py`, `soc_dashboard/web/`, `soc_dashboard/routes/` |
| Agent Core | `soar/agents/profiles.py`, `runtime.py`, `tools.py`, `store.py`, `analytics.py` |
| Queue and worker | `soar/durable_queue.py`, `soar/worker.py` |
| Orchestration | `soar/orchestrator.py`, `soar/rule_engine.py`, `soar/playbook_engine.py` |
| Wazuh ingest | `soar/ingestion.py`, `soar/wazuh_indexer/`, `soc_dashboard/webhook_guard.py` |
| RAG | `soar/hybrid_rag.py`, `soar/knowledge_retriever.py`, `graph_rag.py` |
| AI | `soar/ai_analyst.py`, `soar/model_router.py`, `soar/gemini_models.py` |
| IAM/RBAC | `soar/iam/`, `soc_dashboard/iam_guard.py`, `soc_dashboard/iam_routes.py` |
| Approvals | `soar/approval_store.py`, `soar/persistence/models.py` |
| EDR | `soar/edr/` |
| Database migrations | `migrations/versions/` |
| Tests | `tests/` |
| Deployment | `deploy/ubuntu/`, `deploy/systemd/`, `deploy/nginx/` |
| Canonical documentation | `docs/` |

### Framework and entry points

- API framework: Starlette.
- ASGI server: Uvicorn.
- Frontend: server-rendered/static HTML/CSS/JavaScript console.
- Python worker: `python -m soar.worker`.
- Wazuh pull service: `python -m soar.wazuh_indexer.puller`.
- Database: PostgreSQL; SQLite is used for hermetic tests/dev compatibility only.
- Migration system: Alembic.
- AI provider: Google Gemini only.
- Reverse proxy: Nginx.

The API entry point is `DashboardService` in [soc_dashboard/server.py](../../soc_dashboard/server.py). Agent routes are registered by [soc_dashboard/routes/agent_routes.py](../../soc_dashboard/routes/agent_routes.py).

### Architecture diagram

```mermaid
flowchart LR
  subgraph External["External/lab"]
    W["Wazuh Manager"]
    WI["Wazuh Indexer"]
  end

  subgraph SOAR["SOAR host"]
    N["Nginx TLS"]
    API["Starlette API"]
    WH["Worker"]
    PG[("PostgreSQL")]
    WorkerQueue["Durable ingest queue"]
  end

  subgraph Knowledge["Knowledge"]
    BM["BM25 corpus"]
    CH[("ChromaDB")]
    NJ[("Neo4j")]
  end

  subgraph AI["AI"]
    GM["Google Gemini"]
  end

  Browser["SOC analyst browser"] --> N
  W -- Push HTTPS --> N
  WI -- Pull HTTPS --> SOAR
  N --> API
  API --> WorkerQueue
  WorkerQueue --> WH
  WH --> PG
  WH --> BM
  WH --> CH
  WH --> NJ
  WH --> GM
  PG --> API
  API --> Browser
```

### Migration state

The documented and implemented Alembic head is `f6b2c8d4e0a1`, introduced by [migrations/versions/f6b2c8d4e0a1_add_soar_agent_core.py](../../migrations/versions/f6b2c8d4e0a1_add_soar_agent_core.py). The migration adds:

- `soar_agent_sessions`
- `soar_agent_messages`
- `soar_agent_tool_calls`
- `soar_agent_handoffs`

It also adds handoff/profile constraints and indexes. The migration has not been applied to the local live runtime as part of this read-only audit.

## C. Feature Inventory

| Feature | Backend | Frontend | Database | Test | Live evidence | Status |
|---|---|---|---|---|---|---|
| Wazuh webhook ingest | HMAC/token/schema validation | Health and alert views | Durable queue | `TESTED` | Historical owner evidence | `LIVE STATUS UNVERIFIED` |
| Timestamp normalization | Python-independent parser | — | occurred_at | `TESTED` | — | `TESTED` |
| Queue retry/DLQ | Lease, fencing and replay | DLQ view | Queue tables | `TESTED` | Staging evidence from docs | `PARTIAL LIVE` |
| Rule/playbook analysis | RuleEngine/PlaybookEngine | Investigation and approval views | Recommendations/cases | `TESTED` | Not live-derived | `TESTED` |
| Hybrid RAG | BM25/vector/graph fusion | RAG source/evidence views | Chroma/Neo4j external stores | Offline/mocked tests | Live contents unknown | `PARTIAL` |
| Gemini AI | Gemini-only router and guards | AI status/cost | AI usage tables | Mock/live probe | Live quality not evaluated | `PARTIAL` |
| SOC L1 workspace | Alert, triage, escalation APIs | L1 dashboard/queue | Recommendations/cases | Browser + unit tests | No live end-to-end | `TESTED` |
| SOC L2 workspace | Investigation/hunting APIs | L2 investigation/approval | Recommendations/cases | Unit/browser contracts | No live end-to-end | `TESTED` |
| Agent Core | Shared runtime/profiles/tools/store | Agent panel | Agent tables | Agent/QA tests | Not deployed | `TESTED, NOT LIVE` |
| Agent handoff | Server-built payload and Four-Eyes | Handoff panel | DB constraints | Unit/QA tests | Not live | `TESTED, NOT LIVE` |
| IAM/RBAC | Session auth, permissions | Role workspaces | IAM tables | Extensive tests | Staging evidence only | `TESTED` |
| Approval | First-decision-wins, expiry, executed:false | Approval panel | Recommendation/approval state | Real-store tests | No live workflow | `TESTED` |
| Admin management | Account/role operations | Admin workspace | IAM tables | Unit/browser contracts | No live verification | `TESTED` |
| SOAR Dev workspace | Playbook/RAG/pipeline tools | Developer workspace | Governance stores | QA/static tests | No browser demo account | `PARTIAL` |
| EDR active response | Allowlist/gateway/Four-Eyes | Execution status | Response execution persistence | Mocked contract tests | Live call intentionally not run | `MOCKED/IMPLEMENTED` |

## D. Database & Data Flow Audit

### PostgreSQL

PostgreSQL is the operational source of truth. It persists IAM, alerts, recommendations, cases, approvals, queue state, audit logs, AI usage and Agent Core entities.

Verified design properties include:

- At-least-once queue processing.
- Compare-and-swap lease ownership.
- Fencing tokens.
- Unique fingerprint/idempotency constraints.
- Foreign keys and DB constraints.
- Append-only audit trigger migration.
- Approval Four-Eyes constraint.
- Agent handoff Four-Eyes constraint.
- UTC and backend-specific SQL test coverage.

SQLite is not a PostgreSQL production replacement. It is used in the hermetic test suite and local compatibility paths. Production queue behavior fails closed instead of silently moving to memory.

### Alert lifecycle

```text
Webhook/Pull
→ fingerprint and dedup
→ soar_ingest_queue
→ worker lease
→ normalize
→ rules/playbooks
→ Hybrid RAG
→ Gemini or AI_DEGRADED
→ recommendation
→ optional approval
→ case/audit
```

Durable queue state is implemented by [soar/durable_queue.py](../../soar/durable_queue.py). Worker processing is implemented by [soar/worker.py](../../soar/worker.py).

### Neo4j

Implementation exists in [graph_rag.py](../../graph_rag.py) and [soar/knowledge_retriever.py](../../soar/knowledge_retriever.py):

- Read-only Cypher guard.
- Parameterized indicator queries.
- Timeout and result limits.
- Static MITRE mapping fallback.
- Operational graph support.

No live Neo4j content synchronization or live traversal was verified in this audit.

### ChromaDB

Chroma access exists through [graph_rag.py](../../graph_rag.py) and local Chroma metadata reads in [soar/hybrid_rag.py](../../soar/hybrid_rag.py). It supports Gemini embeddings, local fallback, BM25 fallback and source/chunk provenance. The live collection and synchronization state are unknown.

### BM25

BM25 is implemented locally in [soar/hybrid_rag.py](../../soar/hybrid_rag.py). It uses the governed knowledge corpus and a minimum relevance threshold. It is tested offline and can operate without an external vector service.

### Cross-store consistency

PostgreSQL holds operations, Neo4j holds graph knowledge/relationships, and Chroma/BM25 hold retrieval material. Live synchronization is unverified.

## E. Wazuh Integration Audit

### Push path

```text
Wazuh integratord
→ Nginx HTTPS
→ POST /api/webhook/wazuh
→ token/HMAC/schema validation
→ durable queue
→ ack
```

- Implementation: [soc_dashboard/webhook_guard.py](../../soc_dashboard/webhook_guard.py).
- Timestamp handling: [soar/timestamps.py](../../soar/timestamps.py).
- Sender: `integrations/wazuh/custom-soar-integration.py`.

Protection includes bearer token, HMAC, timestamp replay window, depth/key limits, stream size limits and rate limiting. HMAC v2 is implemented, but deployment with the partner sender is not verified.

Live status: **CODE VERIFIED; LIVE STATUS UNVERIFIED DURING THIS AUDIT**. `docs/STATE.md` records historical live push verification.

### Pull path

```text
SOAR
→ Wazuh Indexer HTTPS
→ search_after pagination
→ checkpoint
→ durable queue
```

Implementation exists in [soar/wazuh_indexer/](../../soar/wazuh_indexer), with mocked HTTPS and PostgreSQL tests.

Live status is **BLOCKED BY EXTERNAL INFRASTRUCTURE**. Missing evidence includes Indexer account, CA, tailnet ACL, real index mapping and partner authorization.

### Queue and worker

- Durable commit before acknowledgement.
- Duplicate 200 response.
- Persistence failure 503.
- Lease renewal.
- Retry backoff.
- Dead-letter state.
- Replay with monotonic fencing.
- Stale worker writes rejected.

## F. Agent Core & Four Role Agents

The Shared Agent Core is implemented in [soar/agents/runtime.py](../../soar/agents/runtime.py). It provides shared profile resolution, task planning, governed tools, deterministic/Gemini phrasing, persistence and audit. The LLM never chooses tools.

### SOC L1

Implements triage, false-positive analysis, escalation package, queue summary, alert details, related-alert correlation, knowledge search and MITRE lookup.

Status: **IMPLEMENTED + TESTED**, live alert study not verified.

### SOC L2

Implements incident investigation, attack-chain correlation, threat-hunt hypotheses, response planning and approval-state lookup.

Status: **IMPLEMENTED + TESTED**, real investigations not evaluated.

### Admin

Implements system health, approval overview, IAM overview, recent audit, Gemini usage/cost and handoff inbox. No state-changing agent tool exists.

Status: **IMPLEMENTED + TESTED**.

### SOAR Developer

Implements playbook registry, pipeline/DLQ status, knowledge status/search and agent tool catalog. It cannot activate playbooks or execute actions.

Status: **IMPLEMENTED + TESTED**; SOAR Dev browser workspace was not browser-tested.

### Role isolation

Role isolation is enforced by database-derived roles, `agent.chat`, profile entitlement, per-tool permission, session ownership and handoff recipient rules.

## G. SOC L1 → SOC L2 Workflow Audit

```mermaid
sequenceDiagram
  participant W as Wazuh
  participant Q as Queue/Worker
  participant L1 as SOC L1
  participant AG as Agent Core
  participant L2 as SOC L2
  participant A as Approver
  participant E as Audit

  W->>Q: Alert
  Q->>Q: Normalize + rules + RAG + AI
  Q->>L1: Recommendation + evidence
  L1->>AG: Triage request
  AG->>L1: Structured findings
  L1->>L1: Accept/edit/escalate
  L1->>L2: Persisted handoff
  L2->>AG: Deep investigation
  AG->>L2: Evidence/hypotheses
  L2->>L2: Response recommendation
  L2->>A: Approval request
  A->>A: Four-Eyes decision
  A->>E: Approval/audit record
```

| Step | Implementation | Verification | Missing |
|---|---|---|---|
| Wazuh alert | Push/pull code | Webhook and queue tests | Live end-to-end |
| L1 sees alert | Recommendation API/UI | Unit/browser evidence | Live alert presentation |
| AI triage | Agent/runtime/tools | Agent tests | Real Gemini/live alert |
| Evidence/source display | Evidence in record/UI | RAG tests | Live source quality |
| L1 decision | Status/task API | Workflow tests | Live analyst use |
| L1→L2 handoff | Persisted handoff API/store | Unit/QA tests | Live cross-role transfer |
| L2 investigation | Agent tools and UI | Agent tests | Live investigation |
| Response recommendation | Agent and orchestrator | Tests | Real containment lab outcome |
| Approval | API/store/DB checks | Real-store/PG tests | Live two-person decision |
| Case closure | Status/API workflow guards | Tests | Live closure |
| Audit | Audit log and IAM audit | Migrations/tests | Live audit review |

Agent handoffs persist alert/session/message IDs, creator, target profile, payload, status, decider, decision note and timestamps. The payload is rebuilt server-side from the assistant message.

Four-Eyes is enforced in API/application logic and database constraints.

## H. Security & Governance

### Authentication

IAM sessions, Argon2id password hashing and bearer/session support are implemented. Production strict mode and server-side permission checks are expected outside tests.

### RBAC

Role and permission matrices exist with a least-privilege implementation. Fixed demo accounts are `admin`, `soc1` and `soc2`.

### Tool permissions

Every agent tool has profile and permission checks. Denials are returned and persisted.

### Four-Eyes

Four-Eyes is implemented across application and database layers. Approval/handoff decisions are first-decision-wins and creators cannot decide their own items.

### Prompt injection

Defenses include normalization, delimiter escaping, RAG quarantine, untrusted-data framing and refusal of execution/approval claims.

### Secret protection

Secrets are redacted before title/answer/prompt persistence. Production credentials remain outside Git.

### Audit trail

Agent, approval and IAM actions write audit records. Append-only PostgreSQL trigger migration exists but was not re-applied to the live runtime.

### Remaining governance risks

- Public Git history contains old credentials.
- Staging account configuration must be confirmed.
- Live break-glass authorization must be reviewed.
- Sensitive metadata in tool-call arguments should remain under review.

## I. Frontend & UX Audit

The role-bound console is in [soc_dashboard/web/soc1.js](../../soc_dashboard/web/soc1.js). Historical browser evidence lists 7 SOC1 views, 9 SOC2 views and 6 Admin views with no JS errors or HTTP 5xx. It was not re-run in this audit.

### Alert queue

Uses backend API data, summary optimization and live/simulation provenance. Loading, error and empty states exist.

### Investigation workspace

Displays status, valid next steps, evidence, recommendation, workflow lock reasons, approval state and EDR execution status.

### Agent panel

Calls the backend Agent Core and is role-bound. Alert context is offered only for alert-centred views and comes from an explicitly selected alert.

### Admin

Account create/edit/reset/delete/retire/unlock operations use server authorization.

### SOAR Dev

Navigation and tools exist, but no demo browser account was available in the historical browser audit.

## J. EDR Readiness

Existing components include Wazuh API bridge, active-response contract, telemetry normalization, capability models, allowlist/never-block policy, TTL deduplication, approval-gated gateway and execution-status persistence.

Missing for an end-to-end EDR product:

- vendor-neutral endpoint telemetry model;
- process tree ingestion;
- network connection context;
- endpoint identity and asset inventory;
- standardized cross-source IOC model;
- live Wazuh/EDR correlation;
- vendor-neutral connector plugin contract;
- live response execution evidence.

EDR integration should normalize Wazuh, endpoint agents and future vendors into shared event, asset and process models.

## K. Testing & Reliability

Full hermetic run:

```text
1814 passed
61 skipped
0 failed
```

Skipped tests include live infrastructure, PostgreSQL-only tests without `SOAR_EPHEMERAL_PG_URL`, live Gemini/Neo4j and Windows-only shell cases.

Present test types include unit, API, RAG, agent, RBAC, approval/Four-Eyes, queue concurrency, timestamp, webhook security, UI contract, browser, mock Wazuh and deployment bundle tests.

| Category | Evidence |
|---|---|
| PostgreSQL real | Historical isolated PostgreSQL 18 runs |
| Local hermetic DB | TESTED |
| Gemini live | Partial historical probe |
| Neo4j live | NOT VERIFIED |
| Chroma live | NOT VERIFIED |
| Wazuh live push | Historical live evidence |
| Wazuh live pull | BLOCKED |
| Browser | Historical headless audit |
| EDR live | NOT EXECUTED |

[docs/quality/FAILURE_KB.md](../../docs/quality/FAILURE_KB.md) contains 70 entries covering timestamp parsing, webhook mismatches, API routing, WebSocket authorization, SQLite/PostgreSQL divergence, Four-Eyes bypass, prompt injection, secret leakage and Wazuh/EDR contracts.

## L. Deployment Consistency

### Repository

- Branch: `release/2026-11-28-baseline`
- HEAD: `52476f8`
- Working tree: clean
- Agent Core committed locally and not pushed.

### Ubuntu runtime

No Ubuntu connection or runtime command was performed. Therefore:

- current service commit is unverified;
- current Alembic version is unverified;
- live API health is unverified;
- live queue/DLQ state is unverified;
- live Gemini/Neo4j/Chroma configuration is unverified;
- live Wazuh sender state is unverified.

No runtime Git metadata or code state is assumed.

## M. Graduation Readiness Scorecard

| Category | Weight | Score | Evidence |
|---|---:|---:|---|
| Core SOC workflow | 20 | 16 | Strong implementation and tests; live end-to-end not verified |
| AI investigation quality | 15 | 10 | Evidence grounding strong; live Gemini quality low confidence |
| Hybrid RAG and knowledge | 15 | 9 | BM25/vector/graph implementation; live store consistency unknown |
| Security and governance | 15 | 13 | RBAC, DB/API checks, audit and advisory-only |
| Backend and data reliability | 10 | 9 | Queue, leases and PostgreSQL tests strong |
| Frontend and SOC usability | 10 | 9 | Historical browser audits and role workspaces |
| Wazuh/EDR integration | 10 | 6 | Push/live evidence; pull/EDR live unresolved |
| Documentation and demo readiness | 5 | 5 | Canonical docs and detailed test evidence |
| **Total** | **100** | **77** | |

## N. Prioritized Roadmap

### P0 — Critical for graduation defense

1. **Verify and deploy the Agent Core migration**
   - Migration `f6b2c8d4e0a1` is new and runtime deployment is pending.
   - Acceptance: upgrade/rollback/upgrade in isolated PostgreSQL.
   - Required for demo: yes.

2. **Verify live L1→L2 handoff and Four-Eyes approval**
   - Live actor workflow is not proven.
   - Acceptance: one real or controlled alert traced through case, handoff, approval and audit.
   - Required for demo: yes.

3. **Run real Gemini evaluation**
   - Live phrasing and grounding are unknown.
   - Acceptance: measured hallucination, citation, abstention and degradation results.
   - Required for demo: strongly recommended.

### P1 — Core product completion

1. Complete live Wazuh alert trace from webhook to worker and console.
2. Add TP/FP evaluation on labelled live or controlled alert data.
3. Verify Agent L1/L2 output quality and source citations.
4. Finish SOAR Dev browser verification.

### P2 — Reliability and security

1. Run isolated PostgreSQL suites for all Agent Core and audit tables.
2. Rotate old demo/staging credentials.
3. Confirm live append-only audit enforcement.
4. Verify live approval expiry and stale-decision behavior.
5. Add browser test for complete role workflow.

### P3 — EDR integration

1. Add normalized asset/endpoint model.
2. Add process and network telemetry.
3. Add vendor-neutral connector interface.
4. Reconcile Wazuh and EDR alerts.
5. Live active response only after partner authorization.

### P4 — Advanced capabilities

1. Threat-hunting timeline and attack-chain UI.
2. Cross-case incident correlation.
3. AI cost and latency optimization.
4. Multi-worker operational autoscaling.
5. Knowledge reconciliation across BM25, Chroma and Neo4j.

## O. Graduation Demo Plan

### Duration

12–15 minutes.

### Demo environment

- isolated staging environment;
- fixed demo accounts `admin`, `soc1`, `soc2`;
- one synthetic or authenticated live test alert;
- live Wazuh only if partner authorization is confirmed;
- Gemini live only if key and cost limits are configured;
- EDR live response disabled.

### Scenario

1. Trigger a controlled Wazuh alert or replay an explicitly labelled test event.
2. Show the event accepted and queued durably.
3. Open it in the SOC L1 workspace.
4. Use the L1 agent to produce classification, evidence and confidence.
5. Record or modify the L1 decision.
6. Create a persisted handoff to SOC L2.
7. Accept the handoff with the SOC2 account.
8. Run the L2 investigation and show facts vs hypotheses.
9. Show the response recommendation with `executed:false`.
10. Submit the approval and let a different authorized account decide.
11. Show the state update, audit record and selected evidence.
12. Close or resolve the case and show the timeline.

### Expected outputs

- queue, event and recommendation records;
- evidence with origin/category;
- handoff with creator/receiver;
- approval with requester/approver;
- no containment action executed;
- audit history for every decision.

No live Gemini, Neo4j, Chroma or EDR claim should be made unless independently demonstrated.

## P. Questions for Project Owner

1. Is Agent Core currently deployed on Ubuntu?
2. What Alembic head is installed on staging?
3. Is the live Wazuh push sender still active?
4. Is HMAC v2 enabled in production?
5. Is a Gemini key configured on staging?
6. Are Neo4j Aura and Chroma live or only standby/configured?
7. Is live Wazuh Indexer pull enabled?
8. Is the staging shared demo password rotated?
9. Are append-only audit triggers applied to PostgreSQL?
10. Is the live active-response gateway enabled or off?
11. What live throughput, queue depth and p95 latency are observed?
12. Is the latest repository commit present on the runtime, or is a patch build running?

## Q. Final Verdict

**`READY_FOR_INTEGRATION_TESTING`**

The repository is ready for controlled integration testing and a staged end-to-end demo. It is not sufficient evidence for `READY_FOR_GRADUATION_DEFENSE` until live core workflow, live knowledge stores, live AI behavior and deployment provenance are independently verified.