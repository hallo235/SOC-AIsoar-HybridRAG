# Two-Dashboard MVP Validation

## Audit and compatibility

Before implementation, the worktree showed pre-existing modifications to `app.py`, `base_rag.py`, `evaluate.py`, `graph_rag.py`, ingestion scripts and `soc_ui.py`, deletion of `evaluation_report.md`, and untracked `docs/`, `soar/` and `tests/`. These changes were preserved. Existing checkpoint docs identify Neo4j Aura as the configured target, and prior read-only validation reported an empty graph. No `.env` contents or secrets were printed in this task.

Inspected contracts:
- Existing Windows-event graph labels/edges and direct legacy ingestion: `ingest_logs.py`, `ingest_all_logs.py`, `app.py`, `graph_rag.py`.
- Wazuh normalization/workflow/audit: `soar/ingestion.py`, `soar/schemas.py`.
- Existing vector configuration: `./chroma_db`, Google Generative AI embeddings, models `models/gemini-embedding-2` and `models/gemini-embedding-001`.
- Existing UI: Streamlit `app.py` and `soc_ui.py`; neither was rewritten for the dashboard MVP.

The existing fixture is JSONL content named `.json`; a bounded metadata sample showed 118 total records in the full dry-run, with four WFA-profile 5156/5158 records. The remainder are other Windows event IDs and are reported unsupported by this decoder.

## Validation criteria

- A dry-run leaves graph counts at zero.
- Supported WFA event records map only to the current graph contract and have calculable unique node/relationship estimates.
- Mock ingestion requires explicit confirmation and repeated ingestion does not increase graph counts.
- Mock graph evidence, deterministic mock analysis and lifecycle events flow to Dashboard 2.
- REST history replays missed WebSocket events after reconnect.
- Knowledge preview/index is distinct from graph ingestion and does not mutate Chroma.
- No dashboard-triggered live Neo4j write, Gemini call, model training or security action is enabled. One explicitly requested, bounded Neo4j test-fixture write is recorded below.

## Commands and results

### Existing Phase 1–3 regression

Command:

```powershell
python -m pytest tests/test_phase1_event_pipeline.py tests/test_phase2_context_engine.py tests/test_phase3_ai_analyst.py tests/test_end_to_end_offline.py -q
```

Actual final output: `20 passed, 1 skipped in 7.27s`.

### New dashboard tests

Command:

```powershell
python -m pytest tests/test_two_dashboard_core.py tests/test_two_dashboard_api.py -q
```

Actual final output: `14 passed, 1 warning in 7.39s`. The warning is Starlette's deprecation notice for its current `httpx`-based test client; it does not fail the tests.

Coverage includes bounded catalog discovery, JSON/JSONL and multipart upload, custom dotted-field mapping, strict WFA and Wazuh validation, redaction, zero-write dry-run, graph estimate/schema, explicit mock confirmation, idempotent mock ingestion, approved-source/document glob filtering, retrieval evidence IDs, mock provider labels, analysis failure publication, WebSocket events and REST reconnect history.

### Selected repository-fixture demo path

The API end-to-end test selected `data/extracted_logs/cmd_lsass_memory_dumpert_syscalls_2020-10-1822561997.json` and observed:

- `RECORDS_READ=118`
- `VALID_WFA_RECORDS=4`
- `REJECTED_UNSUPPORTED_OR_INVALID=114`
- `EXPECTED_NODES=13`, `EXPECTED_RELATIONSHIPS=16`
- After explicit mock confirmation: `MOCK_NODES=13`, `MOCK_RELATIONSHIPS=16`
- `MOCK_ANALYSES=4`, `LIFECYCLE_EVENTS=8`
- Every completed analysis reported provider `mock` and returned mock graph evidence.

Dry-run tests also verify graph counts remain `0 nodes / 0 relationships` before confirmation.

The same workflow was exercised against the actual Uvicorn process at `127.0.0.1:8765`:

- `GET /api/catalog`: HTTP 200, 49 catalogued files, normalized fixture path.
- `DRY_RUN=PARTIAL; READ=118; VALID=4; REJECTED=114; ESTIMATED=13/16`.
- `MOCK_INGEST=MOCK_INGESTED; COUNTS=13/16; ALERTS=4`.
- `EVENTS=8; NEW_ALERT=4; ANALYSIS_COMPLETED=4`.
- All normalized raw-event alerts reported `source_type=windows_wfa`.
- `GET /api/health`: HTTP 200; repository and analysis provider `mock`; live Gemini, Neo4j writes and security actions false.

### Explicitly authorized Neo4j test-log load

After the user requested Neo4j ingestion, read-only checks re-verified the configured Aura target and database, confirmed it was empty (`0 nodes / 0 relationships`), inspected its labels/relationship types, and confirmed the configured principal had graph CREATE privilege. The selected fixture dry-run returned 4 valid WFA events, 114 unsupported/invalid rows, estimates of 13 nodes/16 relationships, and no collisions on the existing `(source, event_id, timestamp)` event key.

One bounded parameterized `UNWIND` + `MERGE` transaction per supported event type loaded the fixture. No delete/reset was run, raw payloads were not separately persisted, and no Gemini call was made.

- Target host: `8dc32b9d.databases.neo4j.io`; credentials omitted.
- Source: `cmd_lsass_memory_dumpert_syscalls_2020-10-1822561997.json`.
- Run ID: `wfa-a5f30035b44c`.
- Actual Neo4j counters on first write: `13 nodes / 16 relationships created`.
- Read-only totals after load: `13 nodes / 16 relationships`; event labels: `2 NetworkConnection + 2 PortBind`; source-scoped edges: `16`.
- Run-tagged event nodes: `4`.
- Repeating the same MERGE batches created `0 nodes / 0 relationships`; final totals remained `13 / 16`.

### Compile and diagnostics

- `python -m compileall -q soar soc_dashboard tests`: `COMPILEALL=PASS`.
- VS Code diagnostics: no errors in the dashboard package or new tests.
- JavaScript syntax check: unavailable because Node.js is not installed in this environment.
- Running local HTTP smoke: `/`, `/app.js`, `/styles.css` and `/api/health` each returned HTTP 200.

No Gemini request was part of any validation command. The one Neo4j write above was a manually guarded, user-requested test-fixture operation; the dashboard itself still exposes only read-only Neo4j diagnostics.

## Rename compatibility

This is a terminology/identifier rename, not a change to the incoming JSON shape or graph schema. Input keys such as `EventID`, `TimeCreated`, `ProcessID`/`ProcessId`, `Application`, `SourceAddress`, `DestAddress`, `DestPort`, `Direction` and `SourcePort`, numeric event IDs 5156/5158, graph labels/relationships, and Wazuh fields remain unchanged. The internal WFA-specific Python symbols, rule ID prefix, alert ID prefix and normalized `source_type` value use the new spelling; consumers matching the former internal values must update. Existing `app.py`, `soc_ui.py`, graph retrieval and knowledge ingestion implementations were not modified.

## Explicit limitations

- The user-approved test fixture was written once to Neo4j and verified above. The MVP still contains no live Neo4j ingestion endpoint; its UI uses an in-memory mock graph and offers only explicit read-only Neo4j diagnostics.
- Live Gemini/embeddings and persistent Chroma indexing were not run. Mock analysis/evidence are clearly labeled.
- WebSocket replay retains the newest 500 events in memory; REST alert snapshot synchronization remains available after reconnect.
- The current unauthenticated webhook is safe only while the server remains bound to loopback; it is not deployable publicly as-is.
- Raw Windows events other than the WFA-supported IDs 5156/5158 require a compatible explicit decoder.
- `include`/`exclude` knowledge-source rules are validated configuration metadata; indexing still requires explicit source selection and currently remains memory-only.
- No Phase 4, policy engine, action execution or fine-tuning was implemented.

## Authorization still required for live providers

A reusable live Neo4j writer still requires an explicit runtime enable flag, per-run operator confirmation, and a separately approved fixture/idempotency plan; none is implemented in the dashboard. The one-off run used the already verified `NEO4J_URI`, `NEO4J_DATABASE` and write-capable principal. `NEO4J_USER` and `NEO4J_PASSWORD` remain in secret/environment configuration and were not exposed.

A future live Gemini path requires a verified `GOOGLE_API_KEY` (or the analyst module's `GEMINI_API_KEY`) supplied through secret/environment configuration, approval to send the selected alert/context externally, and a separately run model-call test. No key or model response was assumed or invented.
