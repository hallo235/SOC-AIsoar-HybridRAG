# Two-Dashboard SOC MVP Architecture

## Compatibility assessment

The repository already has two distinct ingestion contracts: Wazuh-like decoded alerts normalized by `soar.ingestion`, and raw Windows event JSON/JSONL records handled by the legacy graph scripts. The extracted log fixture is JSONL content in a `.json` file and contains Windows event IDs 5156/5158 mixed with unrelated event IDs. The existing graph vocabulary is `Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection`, `PortBind`, and `Technique`; this MVP reuses the WFA labels and relationships and does not add a parallel graph model.

The old direct Neo4j loaders use event-node `CREATE` and fill absent fields with placeholders, so they are not used by this MVP. The selected mock path validates required fields, rejects unsupported events, and deduplicates by source-scoped event identity. The repository's vector store remains `./chroma_db`; the existing embedding provider/models are reported in the UI but not called or changed. Existing Streamlit entry points remain untouched.

## Runtime shape

```text
Dashboard 1 (browser)
  -> localhost Starlette API
      -> catalog / parser / strict decoder
      -> dry-run summary (no writes)
      -> explicit mock graph ingestion (in-memory only)
      -> mock context evidence -> deterministic mock analysis
      -> REST alert history + WebSocket lifecycle events
Dashboard 2 (browser)
  <- WebSocket notifications and reconnect history sync
```

`python -m soc_dashboard.server` serves both dashboards and the API on `127.0.0.1:8765`. There is no network bind override. The unauthenticated Wazuh-style endpoint is only for this localhost development boundary; it must not be exposed publicly or through a shared reverse proxy.

## Provider boundaries

- Repository: mock in-memory graph is the default and only ingestion target in this MVP.
- Analysis: deterministic mock output is the default and only analysis provider in the two-dashboard flow.
- Neo4j: an operator can explicitly run a read-only connectivity/count/schema check. There is no live write endpoint or Aura write path in this MVP.
- Gemini: no live LLM or embedding call is made by this service.
- Chroma: `./chroma_db` is displayed as the existing configured store. Mock document chunks stay in process memory and do not modify Chroma.
- Security actions, policy enforcement and model training are absent.

The capability is retrieval-augmented analysis, not model training.

## Shared pipeline

1. Upload, catalog source selection, and local Wazuh-style REST/webhook input enter the same Starlette service.
2. JSON and JSONL are parsed with bounded record limits. `.json` files containing JSONL are supported because the existing extracted fixture uses that combination.
3. WFA records are accepted as raw graph events only when EventID is 5156 or 5158 and every required field is present. The decoder does not fabricate timestamps, process IDs, hosts, IP addresses, ports or direction.
4. Wazuh decoded alerts use the existing `ingest_wazuh_alert` validator.
5. Dry-run reports counts, schema errors, parsing errors, preview and graph estimates without mutating the mock graph.
6. Mock ingestion requires an explicit confirmation. It populates source-scoped graph entities and idempotent event keys in memory.
7. The mock context adapter returns evidence references; deterministic mock analysis cites those IDs and labels its provider.
8. `new-alert`, `analysis-completed` and `analysis-failed` events are published over WebSocket. `/api/history?after=<event_id>` supports reconnect synchronization; `/api/alerts` supplies the current REST snapshot.

## Existing graph mapping

The mapping and configuration formats, required WFA fields and idempotency keys are documented in [two-dashboard-mapping-config.md](two-dashboard-mapping-config.md). The graph edges retain the existing contract:

- `(Host)-[:RUNS]->(Process)`
- `(Process)-[:TRIGGERED]->(NetworkConnection|PortBind)`
- `(NetworkConnection)-[:FROM_IP|TO_IP]->(IPAddress)`
- `(NetworkConnection)-[:TO_PORT]->(Port)`
- `(PortBind)-[:ON_IP]->(IPAddress)`
- `(PortBind)-[:ON_PORT]->(Port)`

`Technique` and `ASSOCIATED_WITH_ATTACK` remain existing schema vocabulary only; the MVP does not infer or create technique mappings.

## Data separation

- Security events and entities: graph mapping only; source ID and run ID are associated with mock event nodes.
- Knowledge documents: explicitly selected `.md`/`.txt` files, previewed and chunked separately; chunks are in-memory mock index records.
- Analysis and audit: analysis results are keyed by alert ID in the mock service; existing SOAR audit structures remain available in `soar/`. No model output is recorded as a graph entity.

## API surface

- `GET /api/health`, `GET /api/catalog`
- `POST /api/dry-runs` (JSON request or multipart file upload)
- `POST /api/ingest/{run_id}` (requires `confirm_mock_ingestion: true`)
- `POST /api/alerts`, `POST /api/webhook/wazuh` (localhost-only decoded alert input)
- `GET /api/alerts`, `GET /api/history?after=<cursor>`
- `GET /api/graph/status`, `POST /api/graph/check-live` (read-only live diagnostic only)
- `GET|PUT /api/knowledge/config`, `POST /api/knowledge/index/{run_id}`
- `POST /api/knowledge/retrieval-test`
- `WS /ws/events?since=<cursor>`

The API returns mock mode explicitly and redacts common credential-like keys in raw previews. The catalog only searches the configured project data roots, limits directory depth and file count, and never automatically ingests catalog contents.
