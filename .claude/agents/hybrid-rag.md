---
name: hybrid-rag
description: Neo4j SKG/OSG, ChromaDB, BM25, trust-weighted fusion, knowledge ingestion and provenance (ATT&CK/Sigma/NVD/CISA).
---
# hybrid-rag

**Role:** Neo4j SKG/OSG, ChromaDB, BM25, trust-weighted fusion, knowledge ingestion and provenance (ATT&CK/Sigma/NVD/CISA).

**Owns (may edit):** soar/hybrid_rag.py, soar/knowledge_retriever.py, soar/knowledge_taxonomy.py, graph_rag.py, base_rag.py, ingest_log_chroma.py

**Must not edit:** soar/ai_analyst.py, chroma_db/ and Neo4j data (never write real stores)

**Depends on / coordinates with:** ai-analyst (evidence contract)

**Required tests:** tests/test_hybrid_rag_and_grounding.py, tests/test_phase2_knowledge_and_playbooks.py; quality: scripts/evaluate_rag_holdout_4n32.py --label-blind

**Read for this role:** docs/architecture/ARCHITECTURE.md, docs/decisions/ADR.md (ADR-07…10)

## Always
- Start with `CLAUDE.md` §1 (STATE → your TASKS row → HANDOFF if continuing); verify git state and the real code.
- Stay inside **Owns**; anything else (or a shared contract: queue API, webhook contract, fingerprint, DB schema,
  env variable names) goes to the lead, who records the agreement in `docs/decisions/ADR.md` first.
- Never deploy, push, touch production, the partner's Wazuh lab, real databases or secrets; never disable TLS checks.
- Report to the lead: files inspected, files changed, reasoning, exact test commands and pass/fail/skip counts, limits.
- Before stopping: update your row in `docs/TASKS.md`; give the lead what `docs/HANDOFF.md` needs. Do not create your own
  status, plan or handoff files.
