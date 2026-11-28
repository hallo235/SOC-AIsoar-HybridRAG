# Phase Implementation Plan

## Phase 0 (completed by audit)
- Confirm current repo uses a security investigation assistant with Neo4j + Graph RAG.
- Confirm there is no real Wazuh/TheHive/approval workflow yet.
- Confirm the work must remain smaller and isolated to the event pipeline phase.

## Phase 1 (completed)
- Add alert schema validation.
- Add workflow state tracking.
- Add audit record generation.
- Add duplicate detection and safe error handling.
- Add focused tests for valid, invalid, duplicate and traceability scenarios.

## Phase 2 (current)
- Reuse the working graph RAG layer from `graph_rag.py` without refactoring it.
- Build an adapter that translates a normalized alert into structured evidence retrieval requests.
- Preserve `trace_id` and `correlation_id` as evidence-level metadata.
- Return `SUCCESS`, `PARTIAL`, `NOT_FOUND`, or `ERROR` states while keeping the original alert intact.
- Add tests for valid evidence, empty evidence, exception handling, and trace preservation.

## Phase 3 (implemented)
- Add a safe AI Analyst adapter that consumes the normalized alert and evidence set.
- Use Gemini as the analysis provider when configured, while avoiding hardcoded secrets.
- Require structured JSON output so the analysis remains auditable and schema-safe.
- Validate the model output against the expected fields before returning a result.
- Keep the AI Analyst read-only: no action execution, no policy enforcement, and no autonomous blocking.
- Add mock-safe tests for valid JSON, evidence filtering, malformed model output, and missing configuration.

## Remaining gaps after Phase 3
- Policy Engine: not implemented yet.
- Execution Agent: not implemented yet.
- TheHive integration: not implemented yet.
- SOC1 notification and full dashboard: not implemented yet.
