# SOC SOAR Event Pipeline Architecture

## Scope
This repository currently contains a security investigation assistant backed by Neo4j and Graph RAG. The Phase 1 implementation adds a lightweight event pipeline without altering the current chatbot and Neo4j graph logic.

## Current runtime reality
- Real: Streamlit UI, JSON/JSONL log ingestion, Neo4j graph querying, Chroma vector context retrieval, Gemini-powered reasoning.
- Mock: Alert normalization / workflow orchestration / audit trail before this phase.
- Missing: Wazuh adapter, policy engine, execution agent, TheHive adapter, approval workflow, full SOC1 dashboard.

## Phase 1 architecture

1. Input alert
   - Wazuh-like JSON or JSONL payload enters the pipeline via `soar.ingestion`.
2. Validation and normalization
   - Raw alert is validated and converted to `NormalizedAlert`.
   - `trace_id` and `correlation_id` are generated and preserved.
3. Workflow state transition
   - `WorkflowStateMachine` records `RECEIVED` and `NORMALIZED` events.
4. Audit trail
   - `AuditTrail` stores every accepted/duplicate/error event for review.
5. Output for next phase
   - The normalized alert and workflow state are passed to the Context Engine in a later phase.

## Phase 2 architecture (Context Engine)

- The `ContextEngine` accepts a `NormalizedAlert` and extracts only the indicators that are actually available in the alert.
- It calls the repository’s real `query_graph_rag` function and reuses the existing Graph RAG pipeline without rewriting it.
- It transforms the returned graph payload into structured evidence records with `trace_id` and `correlation_id` preserved.
- It distinguishes between:
  - `SUCCESS` when evidence is found,
  - `PARTIAL` when some retrievals fail but some evidence exists,
  - `NOT_FOUND` when the graph returns no usable records,
  - `ERROR` when the retrieval layer fails or the alert is invalid.
- It keeps the alert object intact even when evidence retrieval fails.

## Design rule
The current implementation deliberately avoids running any external service or executing unauthorized actions. It is a safe, stateless pipeline foundation for the next phases.

## Data contracts in Phase 1 and Phase 2
- `NormalizedAlert`
- `WorkflowEvent`
- `AuditRecord`
- `ContextEvidence`
- `ContextResult`

These are located in `soar/schemas.py` and `soar/context_engine.py` and remain intentionally small and focused on traceability and evidence validation.
