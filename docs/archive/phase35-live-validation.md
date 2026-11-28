# Phase 3.5 — Live Data Integration Validation

## 1. Preconditions and repo state

### Repo state before validation
Command run:
```powershell
Set-Location 'd:\<workspace>\SOC-aichat-graphRAG-'; git --no-pager status --short
```

Exit code: 0

Current result:
- modified: [app.py](../../app.py), [base_rag.py](../../base_rag.py), [evaluate.py](../evaluate.py), [graph_rag.py](../../graph_rag.py), [ingest_all_datasets_and_yaml.py](../ingest_all_datasets_and_yaml.py), [ingest_knowledge.py](../ingest_knowledge.py), [ingest_log_chroma.py](../../ingest_log_chroma.py), [soc_ui.py](../../soc_ui.py)
- deleted: [evaluation_report.md](../evaluation_report.md)
- new: [docs](..), [soar](../../soar), [tests](../../tests)

No rollback or file deletion was performed during this checkpoint.

## 2. Actual pipeline wiring

### Real data flow
The repo contains two meaningful ingestion paths:

1. Offline alert normalization pipeline in [soar/ingestion.py](../../soar/ingestion.py)
   - `normalize_wazuh_alert()`
   - `ingest_wazuh_alert()`
   - `ingest_wazuh_file()`
   - This path validates raw Wazuh-like alerts, deduplicates them, computes trace IDs, records workflow events and audit records, and returns a normalized alert structure.

2. Direct Graph DB ingestion for Windows event logs in [ingest_logs.py](../ingest_logs.py) and [ingest_all_logs.py](../ingest_all_logs.py)
   - Both scripts read JSON/JSONL logs and filter `EventID` values 5156/5158.
   - They build batch payloads and call `GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))` before executing Cypher.
   - The schema is Host → Process → NetworkConnection/PortBind → IP/Port nodes and relationships.

### Retrieval flow
The retrieval and analysis layer is wired as follows:
- [graph_rag.py](../../graph_rag.py) owns Neo4j access and Graph RAG query generation
- [soar/context_engine.py](../../soar/context_engine.py) turns Graph RAG output into evidence objects and enriches the alert
- [soar/ai_analyst.py](../../soar/ai_analyst.py) builds the read-only analyst result from alert + evidence

This is a clear separation: actual Neo4j reads are performed in Graph RAG; the SOAR layer consumes that data and remains read-only.

## 3. Environment and config verification

### Configuration source
Environment values are loaded via `load_dotenv()` and `os.getenv(...)` in:
- [app.py](../../app.py)
- [graph_rag.py](../../graph_rag.py)
- [ingest_logs.py](../ingest_logs.py)
- [ingest_all_logs.py](../ingest_all_logs.py)

### Masked verification only
I verified the active target without exposing secrets:
- `NEO4J_URI=neo4j+s://<NEO4J_HOST>`
- `NEO4J_USER=<NEO4J_USERNAME>`
- `NEO4J_PASSWORD=<masked>`
- `NEO4J_DATABASE=<NEO4J_DATABASE>`
- `GOOGLE_API_KEY=<masked>`

This indicates the app is pointed at a managed AuraDB target, not a local Neo4j instance.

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

Actual output:
- `NEO4J_URI=neo4j+s://<NEO4J_HOST>`
- `NEO4J_USER=<NEO4J_USERNAME>`
- `NODE_COUNT=0`
- `REL_COUNT=0`

This confirms the live target is reachable as a read-only target but currently empty. It does not prove write authorization for a live ingest operation.

## 5. Pre-write gate and decision

### Decision result
I did not perform any live write to the Aura target in this checkpoint.

Reason:
- the database target was confirmed reachable, but no explicit write-permission validation was completed for this session
- the requirement states to stop before a write when the target or permission is not clearly verified
- the repo is still in a prototype / prototype-integration state, and this validation is intentionally scoped to read-only verification

This is the correct safe boundary for Phase 3.5.

## 6. Offline synthetic fixture validation

### Fixture-driven ingestion result
Command run:
```powershell
Set-Location 'd:\<workspace>\SOC-aichat-graphRAG-'; @'
import json
import os
import tempfile
from soar.ingestion import ingest_wazuh_file

rows = [
    {
        'id': 'w1',
        'timestamp': '2026-10-11T12:00:00Z',
        'source_type': 'wazuh',
        'rule': {'id': '1002', 'description': 'Multiple authentication failures', 'level': 7},
        'agent': {'id': 'a1', 'name': 'web-server-01', 'ip': '10.0.0.12'},
        'data': {'srcip': '203.0.113.10', 'user': 'admin', 'process': 'sshd'},
    },
    {
        'id': 'w2',
        'timestamp': '2026-10-11T12:05:00Z',
        'source_type': 'wazuh',
        'rule': {'id': '1003', 'description': 'Suspicious process creation', 'level': 6},
        'agent': {'id': 'a2', 'name': 'db-server-01', 'ip': '10.0.0.13'},
        'data': {'srcip': '203.0.113.11', 'user': 'root', 'process': 'cmd.exe'},
    },
    {
        'id': 'w1',
        'timestamp': '2026-10-11T12:00:00Z',
        'source_type': 'wazuh',
        'rule': {'id': '1002', 'description': 'Multiple authentication failures', 'level': 7},
        'agent': {'id': 'a1', 'name': 'web-server-01', 'ip': '10.0.0.12'},
        'data': {'srcip': '203.0.113.10', 'user': 'admin', 'process': 'sshd'},
    },
    {
        'id': 'w_bad',
        'timestamp': '2026-10-11T12:10:00Z',
        'agent': {'name': 'bad-host'},
        'data': {'srcip': '203.0.113.12'},
    },
    {
        'id': 'w3',
        'timestamp': '2026-10-11T12:12:00Z',
        'source_type': 'wazuh',
        'rule': {'id': '1004', 'description': 'RDP login success', 'level': 4},
        'agent': {'id': 'a3', 'name': 'jump-host-01', 'ip': '10.0.0.14'},
        'data': {'srcip': '203.0.113.14', 'user': 'svc_admin', 'process': 'svchost'},
    },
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

Actual output:
- `READ_RECORDS=5`
- `VALID_ACCEPTED=3`
- `DUPLICATES=1`
- `ERROR_RECORDS=2`
- `ERROR_ITEMS=['Duplicate alert detected', 'Alert payload is missing rule metadata']`

This validates the offline ingestion behavior and proves the code can distinguish accepted, duplicate and invalid rows without touching the live database.

## 7. Graph RAG -> Context Engine validation status

### Verified
The code path is valid and tested in mock/offline mode:
- [graph_rag.py](../../graph_rag.py) defines the Graph RAG contract and Neo4j access pattern
- [soar/context_engine.py](../../soar/context_engine.py) converts Graph RAG output into evidence objects while preserving evidence IDs
- [soar/ai_analyst.py](../../soar/ai_analyst.py) enforces schema-safe evidence grounding and model output normalization

### Not verified live
No live Graph RAG query against the Aura target was executed in this checkpoint, because the write-permission boundary was not established and the requirement explicitly forbids write operations before verification.

## 8. Gemini validation status

No live Gemini call was performed because the environment did not provide a verified live API path or explicit approval to send data externally.

This checkpoint does not claim live Gemini validation.

## 9. Regression and smoke status

Command run:
```powershell
Set-Location 'd:\<workspace>\SOC-aichat-graphRAG-'; & "D:\<workspace>\PythonProject\.venv\Scripts\python.exe" -m pytest tests/test_phase1_event_pipeline.py tests/test_phase2_context_engine.py tests/test_phase3_ai_analyst.py tests/test_end_to_end_offline.py -q
```

Exit code: 0

Actual output:
- `20 passed, 1 skipped in 7.28s`

Compile smoke check also completed successfully earlier in the validation process.

## 10. Files changed in this phase
- [docs/phase35-live-validation.md](phase35-live-validation.md)

## 11. Final status
Status: PARTIAL / BLOCKED ON LIVE WRITE

### Verified
- repo state preserved
- actual target is Neo4j Aura and reachable for read-only queries
- live target currently empty (`NODE_COUNT=0`, `REL_COUNT=0`)
- offline ingestion fixture behavior is validated and counted
- Phase 1–3 regression is passing

### Not verified
- write permission on the live database
- live data ingestion into the target database
- live Graph RAG query results from the actual Aura target
- live Gemini call

### Next errors to handle
1. Obtain explicit authorization and verification for write operations on the target Aura instance.
2. Run a single small, labeled fixture into a dedicated namespace or dedicated test data area, without touching existing data.
3. After the write boundary is confirmed, run read-only verification and idempotency checks before any further Phase 4 work.

This is the safe checkpoint: read-only live verification completed; live ingest remains intentionally blocked.
