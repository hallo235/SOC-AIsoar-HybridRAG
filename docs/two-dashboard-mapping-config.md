# Graph Mapping and Knowledge Configuration

## Graph mapping format

A mapping is a JSON object whose keys are canonical WFA field names and whose values are source JSON dotted paths. A value can be an array of alternative paths; the first present, non-empty value is used.

```json
{
  "event_id": "EventID",
  "timestamp": "TimeCreated",
  "hostname": "Hostname",
  "pid": ["ProcessID", "ProcessId"],
  "path": "Application",
  "protocol": "Protocol",
  "src_ip": "SourceAddress",
  "dst_ip": "DestAddress",
  "dst_port": "DestPort",
  "direction": "Direction",
  "src_port": "SourcePort"
}
```

Supported canonical keys: `event_id`, `timestamp`, `hostname`, `pid`, `path`, `protocol`, `src_ip`, `dst_ip`, `dst_port`, `direction`, `src_port`. Mapping keys outside this set and invalid path expressions are rejected. The service accepts no Cypher, labels, relationship names or arbitrary expressions from a mapping.

### Required fields

- WFA EventID 5156: event ID, timestamp, hostname, PID, application path, protocol, source IP, destination IP, destination port and direction.
- WFA EventID 5158: event ID, timestamp, hostname, PID, application path, protocol, source IP and source port.

`direction` is constrained to `%%14592`, `%%14593`, `Inbound`, or `Outbound`. Missing required values are errors, not placeholders. Only 5156 and 5158 map to graph events.

### Existing graph contract and identity

The mapping uses the existing `Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection` and `PortBind` labels and `RUNS`, `TRIGGERED`, `FROM_IP`, `TO_IP`, `TO_PORT`, `ON_IP` and `ON_PORT` relationships. The source identifier is scoped by source file and event identity (`source + event_id + timestamp`); host/process/IP/port keys are source-scoped. Repeated mock ingestion uses set/MERGE-equivalent semantics. This documents the future write contract only; the MVP does not write to Neo4j.

## Knowledge-source configuration

The API/UI configuration shape is:

```json
{
  "graph_source": "existing_graph_rag",
  "vector_store": "./chroma_db",
  "knowledge_sources": ["data/Security-Datasets/docs"],
  "embedding_provider": "google_generative_ai (configured existing provider; inactive in mock mode)",
  "embedding_model": "models/gemini-embedding-2",
  "chunk_size": 1000,
  "chunk_overlap": 120,
  "include": ["*.md", "*.txt"],
  "exclude": ["**/.git/**", "**/secrets/**"]
}
```

Only the existing graph source and `./chroma_db` are accepted. The existing embedding provider is Google Generative AI and model choices are `models/gemini-embedding-2` and `models/gemini-embedding-001`; the provider is displayed but inactive in mock mode. Chunk size is 100–5000 characters, overlap is non-negative and strictly smaller than chunk size. Knowledge sources must resolve inside configured project data roots; files are never included automatically. Include/exclude patterns filter only the explicitly selected file/directory before reading and chunking; they do not trigger a filesystem-wide indexing operation.

The document flow is `explicit source -> dry-run/chunk preview -> confirmed mock index -> retrieval test`. Chunk IDs are deterministic and source-scoped. The mock index is memory-only, separate from security graph data and Chroma. A future real Chroma index must be separately authorized and must preserve the same preview/run/error/status contract.
