# Cybersecurity Knowledge Base: Plan and Dry-Run

## Current compatibility assessment

- The repo has an existing Neo4j graph contract: `Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection`, `PortBind`, and `Technique`; graph retrieval is in `graph_rag.py`.
- Existing ATT&CK integration in `ingest_all_datasets_and_yaml.py` models `Technique` and `ASSOCIATED_WITH_ATTACK`, but its generic loader scans arbitrary dataset archives, creates event nodes, attaches a same-directory YAML technique to log rows, uses `CREATE` for events, and is not suitable for authoritative knowledge ingestion.
- `soar.context_engine.ContextEngine` consumes the existing `query_graph_rag` interface and converts returned records into evidence. `AIAnalyst` filters citations to returned evidence IDs. Keep both contracts; add source-aware retrieval in a later, separately reviewed slice.
- `./chroma_db` contains a `langchain` collection with 24 documents. Existing embedding code uses Google Generative AI; neither the Chroma collection nor its embeddings were called or changed by this work.
- The repo contains WFA operational logs and the general Atomic Red Team test corpus. It does not contain a pinned official ATT&CK Enterprise STIX bundle, official Sigma rule checkout, NVD API snapshot, or CISA KEV export.
- `data/Security-Datasets/scripts/misc/sigma-event-logs-otr.yml` is a test/config fixture with `kind`, `name`, `groups`, and `rules`; it has no Sigma rule `id`, `logsource`, and `detection` contract. It is not admitted as a knowledge source.

## Proposed implementation stages

1. **Source approval and snapshot staging (current capability):** choose one registered source type, stage a local export under `data/knowledge_sources/`, record source version/commit, source URL, retrieval timestamp, license, and digest in a sidecar manifest. No downloader is enabled.
2. **Dry-run and parser validation (implemented):** parse only the explicit selected file or Sigma directory; report format/schema errors, accepted/rejected records, duplicate stable IDs, entity/relationship estimates, unresolved external references, digest, provenance gaps and a bounded preview. This does not connect to Neo4j, Chroma, Gemini or the network.
3. **Schema review:** approve the additive mapping in [knowledge-base-schema.md](knowledge-base-schema.md). Reuse `Technique` for ATT&CK techniques; do not rename or repurpose operational labels.
4. **Small scoped write pilot (not implemented):** after owner approval of exact database, source version, entity count and relationship count, implement a separate explicit enable flag and per-run confirmation. Use bounded parameterized transactions, source/version manifests, checkpoints and actual Neo4j counters. No reset/delete functionality.
5. **Incremental source rollout (not approved):** ATT&CK Enterprise first; Sigma second with rule-level author/license attribution and only exact ATT&CK tag links; NVD pages by bounded date range; CISA KEV separately, merging Vulnerability nodes on canonical CVE ID and retaining both source provenance edges.
6. **Context Engine integration (not implemented):** add a separate structured-knowledge retriever behind the existing Context Engine while preserving `query_graph_rag`. Return immutable evidence IDs/source/version and explicitly distinguish source facts, alert facts, correlations and uncertainty.
7. **Vector indexing and offline evaluation:** persistent vector indexing is not implemented. A test-only evaluator now runs explicitly selected Wazuh alert fixtures through the existing normalizer and injected Context Engine/analyst, reports expected-evidence recall, citation grounding, unsupported claims/recommendations and verdict agreement, and never stores fixtures in the knowledge corpus. It has only been exercised with synthetic evidence; evaluation against an imported official source remains pending.

## Source registry reviewed

The registry is in `soc_knowledge/catalog.py`. Formats, official URLs and usage caveats were reviewed on 2026-10-11 against the linked upstream pages; this is not a legal opinion.

- **MITRE ATT&CK Enterprise:** the official `mitre-attack/attack-stix-data` repository describes versioned STIX 2.1 collection bundles and currently lists Enterprise v19.2. Its license requires reproducing MITRE's copyright designation/license; ATT&CK terms must be reviewed for the chosen snapshot. Do not use the floating `master` bundle for a pinned import.
- **SigmaHQ rules:** repository rules use Detection Rule License (DRL) 1.1. Preserve the individual rule author and any rule-level license metadata. Pin a repository commit; a branch head is not a source version.
- **NVD:** use the NVD CVE API 2.0 or its bounded paginated responses, not an unbounded feed by default. Respect rate limits and terms; the NVD requests prominent attribution: “This product uses the NVD API but is not endorsed or certified by the NVD.” API credentials, if later required, belong in secret storage and must not enter source/manifests/logs.
- **CISA KEV:** the `cisagov/kev-data` project provides JSON/CSV mirrors and states CC0 1.0 for its data. The CISA catalog is updated when entries change; pin the selected file digest/retrieval time. Third-party links inside entries retain their own terms.

## Local commands

List source registry and explicitly staged local snapshots:

```powershell
python -m soc_knowledge.cli catalog
```

Dry-run one pinned local snapshot (path must be below `data/knowledge_sources`):

```powershell
python -m soc_knowledge.cli dry-run --source mitre_attack_enterprise --path data/knowledge_sources/mitre/enterprise-attack-19.2.json
```

Other `--source` values: `sigma_rules`, `nvd_cve_2`, `cisa_kev`. Sigma may select an explicitly staged rule directory. A provenance manifest must be adjacent to a file as `<file>.provenance.json`, or inside a directory as `knowledge-source.provenance.json`.

The local dashboard also exposes `GET /api/knowledge/sources` and `POST /api/knowledge/dry-run`. Both remain localhost-only. There are no source download or knowledge-write endpoints.

## Safety and current gate

The CLI/API report `db_writes=0`, `vector_writes=0`, `network_calls=0`, and `gemini_calls=0`; `write_eligible` is always false. Missing or mismatched provenance blocks review. A future ingest must require owner approval naming the exact Neo4j database, source/version/digest, and expected entity/relationship scope. The earlier WFA test-log graph is operational data (13 nodes/16 relationships), not a knowledge source and not included in these knowledge counts.

Actual current knowledge import: **0 entities, 0 relationships, 0 records accepted, 0 records rejected, 0 duplicates, 0 import errors**. No authoritative export was present or downloaded. Synthetic parser tests are not imported data.