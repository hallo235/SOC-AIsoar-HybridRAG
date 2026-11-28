# Live Data Pipeline Validation Checkpoint

## 1. Repository status snapshot

### Git status
Command run:
```powershell
Set-Location 'd:\<workspace>\SOC-aichat-graphRAG-'; git --no-pager status --short
```

Result:
- modified: [app.py](../../app.py), [base_rag.py](../../base_rag.py), [evaluate.py](../evaluate.py), [graph_rag.py](../../graph_rag.py), [ingest_all_datasets_and_yaml.py](../ingest_all_datasets_and_yaml.py), [ingest_knowledge.py](../ingest_knowledge.py), [ingest_log_chroma.py](../../ingest_log_chroma.py), [soc_ui.py](../../soc_ui.py)
- deleted: [evaluation_report.md](../evaluation_report.md)
- new: [docs](..) and [soar](../../soar), [tests](../../tests)

### Diff summary
Command run:
```powershell
Set-Location 'd:\<workspace>\SOC-aichat-graphRAG-'; git --no-pager diff --stat
```

Result:
- 9 files changed
- 694 insertions, 318 deletions

This confirms the workspace is mid-change and no user changes were reverted. The current checkpoint is a review-only stop, not a feature expansion.

## 2. Actual entry points and ingestion pipeline

### Real ingestion flow used by the project
The codebase has three relevant paths:

1. Offline alert normalization and workflow pipeline
   - [soar/ingestion.py](../../soar/ingestion.py)
   - functions: `normalize_wazuh_alert()`, `ingest_wazuh_alert()`, `ingest_wazuh_file()`
   - purpose: accept raw Wazuh-like alert dicts, deduplicate, normalize, generate trace IDs, workflow state, and audit records

2. Direct graph ingestion for raw event logs
   - [ingest_logs.py](../ingest_logs.py)
   - [ingest_all_logs.py](../ingest_all_logs.py)
   - purpose: read JSON/JSONL Windows WFP logs, filter EventID 5156/5158, and write nodes/relationships to Neo4j

3. Retrieval and analysis pipeline
   - [graph_rag.py](../../graph_rag.py)
   - [soar/context_engine.py](../../soar/context_engine.py)
   - [soar/ai_analyst.py](../../soar/ai_analyst.py)
   - purpose: Graph RAG query, evidence extraction, and read-only structured security analysis

### Direct Neo4j write path in code
The direct graph write path is built around these imports and connections:
- [ingest_logs.py](../ingest_logs.py): `from neo4j import GraphDatabase` and `GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))`
- [ingest_all_logs.py](../ingest_all_logs.py): same pattern
- [app.py](../../app.py): `GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))`
- [graph_rag.py](../../graph_rag.py): same pattern

The offline/Phase 1–3 path is intentionally separate from live direct writes and is the safe validated path in this repo.

## 3. Neo4j configuration actually used

### Config source
The project reads environment values with `os.getenv(...)` and `load_dotenv()` in:
- [app.py](../../app.py)
- [graph_rag.py](../../graph_rag.py)
- [ingest_logs.py](../ingest_logs.py)
- [ingest_all_logs.py](../ingest_all_logs.py)

### Active target and type
The actual configured target is an AuraDB endpoint, not a local Neo4j instance:
- `NEO4J_URI=neo4j+s://<NEO4J_HOST>`
- `NEO4J_USER=<NEO4J_USERNAME>`
- `NEO4J_DATABASE=<NEO4J_DATABASE>`

Credentials were masked and not printed in full.

This is a managed Neo4j Aura target, not a local `bolt://localhost:7687` instance.

## 4. Read-only verification against the live target

Command run:
```powershell
Set-Location 'd:\<workspace>\SOC-aichat-graphRAG-'; Get-Content '.env' | ForEach-Object { if ($_ -match '^[^#\s]') { $parts = $_ -split '=',2; if ($parts.Length -eq 2) { [System.Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim()) } } }; & "D:\<workspace>\PythonProject\.venv\Scripts\python.exe" -c "import os; from neo4j import GraphDatabase; uri=os.getenv('NEO4J_URI'); user=os.getenv('NEO4J_USER'); pwd=os.getenv('NEO4J_PASSWORD'); db=os.getenv('NEO4J_DATABASE') or 'neo4j'; print(f'NEO4J_URI={uri}'); print(f'NEO4J_USER={user}'); driver=GraphDatabase.driver(uri, auth=(user, pwd));
try:
    with driver.session(database=db) as session:
        node_count = session.run('MATCH (n) RETURN count(n) AS count').single().value()
        rel_count = session.run('MATCH ()-[r]->() RETURN count(r) AS count').single().value()
        print(f'NODE_COUNT={node_count}')
        print(f'REL_COUNT={rel_count}')
finally:
    driver.close()
"
```

Exit code: 0

Result:
- `NEO4J_URI=neo4j+s://<NEO4J_HOST>`
- `NEO4J_USER=<NEO4J_USERNAME>`
- `NODE_COUNT=0`
- `REL_COUNT=0`

This confirms the actual configured database is reachable and currently empty. No write, reset, or delete operation was executed.

## 5. Offline ingestion test with synthetic fixture

Command run:
```powershell
Set-Location 'd:\<workspace>\SOC-aichat-graphRAG-'; @'
import json
import os
import tempfile
from soar.ingestion import ingest_wazuh_file

rows = [
    {... valid row 1 ...},
    {... valid row 2 ...},
    {... duplicate of row 1 ...},
    {... invalid row missing rule metadata ...},
    {... valid row 3 ...},
]

with tempfile.NamedTemporaryFile('w', suffix='.jsonl', delete=False) as handle:
    for row in rows:
        handle.write(json.dumps(row) + '\n')
    path = handle.name

result = ingest_wazuh_file(path, source='wazuh', is_mock=True)
print(f'READ_RECORDS={len(rows)}')
print(f'VALID_ACCEPTED={sum(1 for item in result["alerts"] if item["status"] == "accepted")}')
print(f'DUPLICATES={sum(1 for item in result["alerts"] if item["status"] == "duplicate")}')
print(f'ERROR_RECORDS={len(result["errors"])}')
print(f'ERROR_ITEMS={result["errors"]}')
os.unlink(path)
'@ | & "D:\<workspace>\PythonProject\.venv\Scripts\python.exe" -
```

Exit code: 0

Actual result:
- `READ_RECORDS=5`
- `VALID_ACCEPTED=3`
- `DUPLICATES=1`
- `ERROR_RECORDS=2`
- `ERROR_ITEMS=['Duplicate alert detected', 'Alert payload is missing rule metadata']`

Interpretation:
- 5 records were processed from the synthetic fixture
- 3 unique records were accepted as valid
- 1 record was rejected as a duplicate
- 1 record was rejected due to missing rule metadata
- the error list also includes the duplicate detection path, so the error count reflects both validation error and duplicate classification in the pipeline output

## 6. Regression validation for Phase 1–3

Command run:
```powershell
Set-Location 'd:\<workspace>\SOC-aichat-graphRAG-'; & "D:\<workspace>\PythonProject\.venv\Scripts\python.exe" -m pytest tests/test_phase1_event_pipeline.py tests/test_phase2_context_engine.py tests/test_phase3_ai_analyst.py tests/test_end_to_end_offline.py -q
```

Exit code: 0

Result:
- `20 passed, 1 skipped in 7.28s`

This confirms the offline Phase 1–3 path is green in this repo without live service calls.

## 7. Graph RAG / Context Engine / AI Analyst status

### Mocked verification
The current repo verifies the read-only analyst path through mock data and synthetic evidence; this is the safe path and it passed.

### Live integration status
No live Graph RAG call against the AuraDB target was executed for a write or data-load operation, and no live Gemini API call was made in this session.

Reason:
- the target database is reachable but currently empty, and no write authorization decision was made in this checkpoint
- the project is not configured for a verified live Gemini integration in this environment
- the checkpoint is intentionally stopping at read-only verification, not live ingestion or automatic security action

## 8. Files changed in this checkpoint
- [soar/context_engine.py](../../soar/context_engine.py)
- [soar/ai_analyst.py](../../soar/ai_analyst.py)
- [tests/test_end_to_end_offline.py](../../tests/test_end_to_end_offline.py)
- [docs/checkpoint-live-data-pipeline.md](checkpoint-live-data-pipeline.md)

## 9. Current checkpoint status
Status: PASS WITH LIMITATIONS

Verified:
- repo state captured and preserved
- actual Neo4j target identified and checked read-only
- live target is AuraDB, not local Neo4j
- offline synthetic ingestion counts are real and reproducible
- Phase 1–3 offline regression is passing

Not performed / intentionally blocked:
- no live ingestion into AuraDB
- no live Graph RAG write validation against target database
- no live Gemini API call
- no Phase 4 policy engine or action execution

## 10. Final constraint for this checkpoint
This checkpoint stops here. No new feature development, policy engine, or automated security action was added or executed.
