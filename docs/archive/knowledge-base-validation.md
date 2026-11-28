# Knowledge Base Dry-Run Report

## Source inventory

- Official ATT&CK Enterprise STIX snapshot present locally: **No**.
- Pinned official SigmaHQ rule checkout present locally: **No**.
- NVD CVE 2.0 snapshot present locally: **No**.
- CISA KEV export present locally: **No**.
- Existing Chroma collection: `langchain`, 24 documents; content/embeddings were not read or changed.
- Existing data is operational WFA logs plus a broad Atomic Red Team test corpus. Neither is automatically included as knowledge.
- The local Sigma-named YAML candidate is a test/config structure, not an individual Sigma rule, and is outside the dedicated knowledge-source root.

## Actual knowledge imports

No source snapshot was available and none was downloaded. Therefore actual imported knowledge counts are:

- Entities created: `0`
- Relationships created: `0`
- Accepted records: `0`
- Rejected records: `0`
- Duplicate records: `0`
- Import errors: `0`
- Neo4j writes / Chroma writes / Gemini calls: `0 / 0 / 0`

The separate pre-existing operational test-log graph is not a knowledge import: read-only state was 13 nodes/16 relationships from the WFA fixture, including 2 `NetworkConnection` and 2 `PortBind` nodes.

## Automated parser validation

Synthetic offline tests were added for ATT&CK STIX object and explicit relationship parsing, Sigma rule schema/ATT&CK tag extraction, NVD CVE 2.0 and KEV record validation, manifest digest/provenance gates, duplicate IDs, and path confinement. These tests run against temporary synthetic records only and do not import them into Neo4j or Chroma.

### Synthetic ATT&CK STIX 2.1 import preview

The preview test creates a temporary, minimal **synthetic fixture**, not an official MITRE export. It exercises techniques/subtechniques, a tactic, a threat group, a mitigation, explicit `uses`/`mitigates`/`subtechnique-of` relationships, structured tactic phases, duplicate stable IDs, a technique missing its MITRE external ID, malformed STIX UUID, revoked/deprecated objects, unsupported object/relationship types and an unresolved endpoint. Its provenance sidecar is tagged `fixture-v1`; none of these records are imported.

Actual dry-run values asserted by the passing fixture test:

- Status: `PARTIAL` because two intentionally invalid objects are rejected.
- Accepted entities: `Technique=2`, `AttackTactic=1`, `ThreatGroup=1`, `Mitigation=1` (`5` source objects).
- Estimated nodes including provenance: `Technique=2`, `AttackTactic=1`, `ThreatGroup=1`, `Mitigation=1`, `KnowledgeSource=1` (`6` total).
- Estimated relationships: `HAS_TACTIC=2`, `USES_TECHNIQUE=1`, `SUBTECHNIQUE_OF=1`, `MITIGATES=1`, `SOURCED_FROM=5` (`10` total).
- Duplicates: `2` (one repeated entity ID and one repeated relationship ID).
- Rejected: `2` (missing MITRE technique external ID and malformed STIX UUID).
- Ignored: `5` (revoked, deprecated, unsupported object, unresolved endpoint, unsupported relationship), each with a reason.
- Unresolved explicit references: `1`, including relationship ID/type and both endpoint refs.
- Graph estimates use explicit relationships and structured tactic phases only; no co-occurrence-derived edge is created.

Captured actual summary from the offline parser invocation:

```json
{
	"status": "PARTIAL",
	"source_version": "fixture-v1",
	"embedded_version": "2.1",
	"accepted_records": 5,
	"accepted_entities_by_label": {
		"AttackTactic": 1,
		"Mitigation": 1,
		"Technique": 2,
		"ThreatGroup": 1
	},
	"estimated_entities_by_label": {
		"AttackTactic": 1,
		"KnowledgeSource": 1,
		"Mitigation": 1,
		"Technique": 2,
		"ThreatGroup": 1
	},
	"estimated_relationships_by_type": {
		"HAS_TACTIC": 2,
		"MITIGATES": 1,
		"SOURCED_FROM": 5,
		"SUBTECHNIQUE_OF": 1,
		"USES_TECHNIQUE": 1
	},
	"duplicates_in_source": 2,
	"rejected_records": 2,
	"ignored_records": 5,
	"unresolved_external_references": 1,
	"db_reads": 0,
	"db_writes": 0,
	"vector_writes": 0,
	"network_calls": 0,
	"gemini_calls": 0,
	"write_eligible": false
}
```

The temporary sidecar is only a test of provenance validation. `fixture-v1` and synthetic test content are not an official release, and no snapshot was staged under `data/knowledge_sources`.

Fixture IDs for manual cross-check:

- Duplicate entity: `attack-pattern--11111111-1111-4111-8111-111111111111`.
- Duplicate relationship and unresolved edge: `relationship--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa`.
- Rejected missing technique reference: `attack-pattern--66666666-6666-4666-8666-666666666666`.
- Rejected malformed stable ID: `tool--not-a-valid-uuid-000000000000`.
- Ignored revoked malware: `malware--77777777-7777-4777-8777-777777777777`.
- Ignored deprecated tool: `tool--88888888-8888-4888-8888-888888888888`.
- Ignored unsupported object: `identity--99999999-9999-4999-8999-999999999999`.
- Unresolved `uses` edge: `relationship--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa` from `intrusion-set--33333333-3333-4333-8333-333333333333` to missing `attack-pattern--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb`.
- Ignored unsupported relationship: `relationship--cccccccc-cccc-4ccc-8ccc-cccccccccccc` (`related-to`).
- Unresolved target: `attack-pattern--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb`.

### Mock batch retry preview

A separate mock-only test verifies that the same external ID in another pinned source version creates a distinct snapshot identity rather than overwriting the prior version.

### Offline alert-evaluation helper

The test-only evaluator reuses `soar.ingestion.ingest_wazuh_alert` and the existing `ContextEngine`; an analyst is injected, so the helper never constructs a model client. Each row separates normalized `alert_facts`, source-referenced retrieved evidence, analyst `inferred_correlations`, uncertainties and missing information. A synthetic alert/evidence test reported `expected_evidence_recall=1.0`, `claim_grounding_rate=0.5`, `claims_unsupported_or_uncited=1`, `recommendation_grounding_rate=0.5`, `recommendations_unsupported_or_uncited=1`, and `verdict_accuracy=1.0`. It marked one evidence item `VERIFIED_KNOWLEDGE_FACT` only because the synthetic record included `source_id`, `source_version`, `record_external_id`, and a digest. A second test confirmed that the same declared class without provenance becomes `UNVERIFIED_KNOWLEDGE_FACT`.

These are harness results over synthetic evidence, not retrieval-quality claims for MITRE data. The evaluator checks citation presence/reference validity and expected labels; it does not semantically prove that a natural-language claim is true. Operational test alerts remain evaluation inputs only and are not staged into the knowledge corpus.

Unit tests only: the in-memory mock applies batch 1 (two entities), simulates a failure before batch 2, resumes under the same run ID by skipping the committed batch and creating the pending edge, then replays the completed run with `0 entities / 0 relationships created`. A malformed transaction is rejected before any mock mutation. This helper is not a Neo4j writer.

Actual test results on 2026-10-11:

- Existing regression command: `20 passed, 1 skipped in 7.56s`.
- Dashboard, parser, mock-import and offline-evaluation tests: `27 passed, 1 warning in 8.08s`. The warning is Starlette's current `httpx` test-client deprecation notice.
- Compile smoke: `python -m compileall -q soar soc_dashboard soc_knowledge tests` returned `COMPILEALL=PASS`.
- VS Code diagnostics: no errors in `soc_knowledge`, dashboard server, or new tests.

Actual CLI checks:

- `python -m soc_knowledge.cli catalog`: four registered source definitions; local root exists and reports `local_files=[]`; network downloads and automatic ingestion are false.
- Dry-run attempted against `data/Security-Datasets/scripts/misc/sigma-event-logs-otr.yml`: exited `2`, status `ERROR`, message `Knowledge source path must be inside data/knowledge_sources`; output explicitly reported zero database/vector/network calls.
- Synthetic test-only CISA-shaped dry-run through the localhost API: 1 accepted CVE, estimated 1 `Vulnerability`, 1 `KnowledgeSource`, 1 `SOURCED_FROM`; writes, network and Gemini calls all zero. The synthetic record was temporary and not imported.
- Refreshed localhost server: health `ready`; repository and analyst are mock; Neo4j writes/Gemini false; knowledge UI panel present; knowledge catalog returned 4 registered sources, 0 local snapshots and downloads disabled; out-of-root dry-run returned HTTP 400.
- Final read-only Neo4j check after dry-run/API tests: `13 nodes / 16 relationships`; `KnowledgeSource` label absent (zero knowledge-source nodes). No graph change resulted from this task.
- Final read-only Chroma check: collection `langchain`, `24` documents; unchanged, with no content/embedding reads.
- The absent `KnowledgeSource` label produced a non-fatal Neo4j notification during read-only count verification; it confirmed no knowledge nodes were created.

See [knowledge-base-ingestion-plan.md](knowledge-base-ingestion-plan.md) for commands, source/license review, schema proposal and owner approval gate. See [knowledge-base-schema.md](knowledge-base-schema.md) for identity, provenance and relationship constraints.