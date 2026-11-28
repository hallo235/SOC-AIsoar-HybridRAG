# Two-Dashboard MVP Runbook

## Official SOC1 entry point

The project’s primary local dashboard is the SOAR Analyst Board served by the Starlette service in [soc_dashboard/server.py](../../soc_dashboard/server.py). Use the following command from the repository root:

```powershell
python -m soc_dashboard.server
```

Open the dashboard at <http://127.0.0.1:8765/soc1>.

This is the official SOC1 entry point for the mock-first SOAR workflow. The older Streamlit workflows in [app.py](../../app.py) and [soc_ui.py](../../soc_ui.py) remain as legacy Graph RAG prototypes and are not the default operator dashboard.

## Start the mock demo

From the repository root in PowerShell:

```powershell
& "D:\<workspace>\PythonProject\.venv\Scripts\python.exe" -m soc_dashboard.server
```

Open <http://127.0.0.1:8765>. The process binds to loopback only. Do not forward this port or expose the unauthenticated webhook to a network.

Fresh environment setup uses the repository requirements:

```powershell
python -m pip install -r requirements.txt
python -m soc_dashboard.server
```

The older `app.py` and `soc_ui.py` remain unchanged and retain their existing live integration behavior. They are not the mock-first demo entry point.

## Dashboard 1 workflow

1. Select a configured data file/directory or upload JSON/JSONL.
2. Keep the WFA mapping defaults or provide a JSON mapping from canonical field names to dotted paths in the source object.
3. Run dry-run. Review accepted/rejected records, parsing and validation errors, bounded redacted preview, estimated graph counts and the run ID.
4. Select **Confirm mock ingest** and approve the browser confirmation. Graph nodes, edges and decoded alerts are created in memory only.
5. For a `.md`/`.txt` source, dry-run previews chunks; confirmation indexes those chunks in memory only. Existing Chroma remains unchanged.
6. Use the retrieval test field to inspect mock graph/document sources and evidence IDs.
7. Neo4j status shows the current mock graph. **Check live read-only** makes a separate read-only connectivity/count/schema request only when clicked.

## Dashboard 2 workflow

- The alert queue receives `new-alert` events.
- The alert view shows bounded raw-field preview, normalized fields, analysis provider/status, summary, verdict, evidence IDs and uncertainties.
- `analysis-completed` and `analysis-failed` appear in notifications.
- On WebSocket reconnect, the browser fetches `/api/history` after its last event cursor, then synchronizes the alert snapshot from `/api/alerts`. The in-memory event replay retains the latest 500 events.
- A decoded Wazuh-style object can be posted to `http://127.0.0.1:8765/api/webhook/wazuh`; it must include the fields required by the existing Wazuh normalizer.

## Supported data and limits

- JSON, JSONL and NDJSON for event records; `.md` and `.txt` for knowledge documents.
- A JSON array/object is accepted; line-delimited JSON under a `.json` extension is accepted for compatibility with the existing fixture.
- Maximum uploaded file: 5 MiB in the core parser; maximum HTTP request: 6 MiB.
- Catalog directory scan: configured roots only, at most 5 levels deep and 500 files in the UI catalog. A selected directory preview is limited to 20 files / 20 MiB / 10,000 records.
- At most 5 records are previewed. Credential-like keys and common key/value or Bearer-token strings are redacted; nested values are represented by type rather than recursively dumped. Document chunks use the same credential-pattern redaction before mock indexing.
- WFA graph decoding supports EventID 5156 and 5158 only. Other raw Windows event IDs are rejected and counted. They are not reinterpreted as Wazuh alerts.
- Custom mapping keys are limited to the documented WFA canonical fields. Values are dotted source paths or a list of alternative paths.

## Live provider gates

This MVP intentionally has no live Neo4j write operation. A read-only check requires `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, and optionally `NEO4J_DATABASE` to be configured outside the UI; it does not display those values. Live write authorization is not inferred from successful connectivity.

Live Gemini is not called. Before enabling a future live analyst path, provide an explicitly authorized `GOOGLE_API_KEY` (or `GEMINI_API_KEY` for `AIAnalyst`) through environment/secret storage and approve the external data-sharing boundary. The existing retrieval modules use Google Generative AI embeddings, models `models/gemini-embedding-2` and fallback `models/gemini-embedding-001`, and `./chroma_db`; mock indexing in this MVP does not change or validate that store.

No training, policy engine, remediation or security action exists in this demo.
