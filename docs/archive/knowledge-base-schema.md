# Knowledge Graph Mapping and Provenance

## Compatibility decision

Do not create a second ATT&CK technique label. Reuse the repository's existing `Technique` label and stable ATT&CK external ID property `id`; retain `title` and a stable `source` namespace for compatibility with `graph_rag.py`. The current dashboard's operational graph labels remain separate.

Candidate additive labels, pending owner/schema approval:

- `KnowledgeSource`: stable `source_id`, `provider`, `dataset`, `source_version`, `source_url`, `license_id`, `retrieved_at`, `content_sha256`, `imported_at`, and run status.
- `AttackTactic`: ATT&CK external tactic ID and shortname. This is not a free-text inferred tactic.
- `DetectionRule`: Sigma rule UUID, title, status, level, logsource and author/license metadata.
- `Vulnerability`: canonical CVE ID plus source-specific NVD/KEV fields. NVD and KEV records for the same CVE should merge on CVE ID and preserve separate provenance.
- `Malware`, `Tool`, `ThreatGroup`, `Campaign`, and `Mitigation` are optional ATT&CK/STIX object mappings; import only supported, validated STIX object types.

## Candidate relationships

- `(entity)-[:SOURCED_FROM]->(KnowledgeSource)` for every imported entity; never omit source-version provenance.
- `(Technique)-[:HAS_TACTIC]->(AttackTactic)` only where a technique's structured `kill_chain_phases` matches an imported ATT&CK tactic shortname.
- `(ThreatGroup|Malware|Tool|Campaign)-[:USES_TECHNIQUE]->(Technique)` only from an explicit STIX `relationship` object with `relationship_type=uses` and resolved source/target IDs.
- `(Mitigation)-[:MITIGATES]->(Technique)` only from an explicit STIX `mitigates` relationship.
- `(Technique)-[:SUBTECHNIQUE_OF]->(Technique)` only from explicit STIX `subtechnique-of` references.
- `(DetectionRule)-[:DETECTS]->(Technique)` only from an exact Sigma `attack.tNNNN[.NNN]` tag whose target ATT&CK ID exists in the selected/imported ATT&CK collection. Unresolved tags are reported, not linked.
- No edge is created merely because entities co-occur in a document, share a vendor, or are mentioned in prose. No exploitation/compromise conclusion is inferred from a technique match or KEV membership.

The dry-run estimates supported object/relationship counts without connecting to Neo4j. The proposed relationships above are a schema review artifact, not an authorization to create labels or relations. `Technique` and the existing operational graph are not written by this implementation.

## Stable identities and provenance

- ATT&CK objects: use STIX `id` (`type--UUID`) as source-record identity; map techniques to ATT&CK external ID such as `T1059` for `Technique.id`. Deduplicate on stable external ID, not title.
- Sigma: use rule `id` (UUID) as stable identity; preserve author, source repository commit, rule path, source version and license. Do not deduplicate on title.
- Vulnerabilities: normalize CVE IDs to uppercase and use the CVE ID as canonical `Vulnerability` identity; maintain per-source records via `SOURCED_FROM`.
- KnowledgeSource: one immutable snapshot identity keyed by registered `source_id`, pinned `source_version`, and SHA-256 digest. Updating a source creates a new snapshot record; it does not erase history.
- Evidence references: stable hash of `source_id + source_version + record_external_id + digest`; evidence also carries source URL, license, retrieval timestamp and record type.
- Operational alerts, analyst results, evaluation fixtures and audit records remain separate from this knowledge corpus.

## Required sidecar manifest

File snapshot: `<snapshot>.provenance.json`. Sigma directory snapshot: `knowledge-source.provenance.json` inside the selected directory.

```json
{
  "source_version": "v19.2-or-pinned-commit-or-NVD-date-range",
  "retrieved_at": "2026-10-11T12:00:00Z",
  "source_url": "https://official-source.example/versioned-export",
  "license_id": "MITRE-ATTACK-TERMS",
  "sha256": "hex digest of selected file or sorted directory aggregate"
}
```

The dry-run verifies required fields, UTC timestamp form, configured source/license match, and digest. Manifests must not contain credentials, API keys, or bearer tokens. For NVD pagination, each bounded API response/page should have its own version/range and digest; do not concatenate unrelated pages and lose provenance.