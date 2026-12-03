# ARCHITECTURE — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-27 · Data paths: [DATA_FLOW.md](DATA_FLOW.md)
Implementation labels: `IMPLEMENTED` / `TESTED` / `PARTIALLY IMPLEMENTED` / `NOT IMPLEMENTED`; deployment/infrastructure
labels as in [CLAUDE.md](../../CLAUDE.md) §2. "TESTED" means automated tests on the dev host unless stated otherwise.

## 1. Deployment view
```mermaid
flowchart LR
  subgraph LAB["Partner Wazuh lab (VMware <lab-lan-range>) — not ours"]
    AG["Agents: DVWA + ModSecurity, AD WS2022, Kali"] --> WM["Wazuh Manager + integratord"]
    WM --> WI["Wazuh Indexer :9200<br/><wazuh-tailnet-fqdn>"]
    WD["Wazuh Dashboard"]
    FW["OPNsense"]
  end
  subgraph SOAR["Ubuntu SOAR — /opt/soc-aisoar, tag:soar, <soar-tailnet-ip>"]
    NX["Nginx :443 TLS"] --> API["Uvicorn 127.0.0.1:8765<br/>soc_dashboard.server"]
    PULL["soar-wazuh-pull.service"]
    WK["soar-worker.service"]
    PG[("PostgreSQL 127.0.0.1:5432")]
    API --> PG
    PULL --> PG
    WK --> PG
  end
  CLOUD["Google Gemini API · Neo4j Aura"]
  WM -- "push HTTPS 443 (Tailscale)" --> NX
  PULL -- "pull HTTPS 9200 (Tailscale)" --> WI
  WK --> CLOUD
  ANALYST["SOC analyst browser"] -- HTTPS 443 --> NX
```
Uvicorn and PostgreSQL listen only on loopback. TCP 8443 is not part of the design.

## 2. Components
| Component | Code | Implementation | Deployment / live |
|---|---|---|---|
| Nginx reverse proxy (TLS, rate limit, webhook location 256 KiB) | `deploy/ubuntu/nginx-soar.conf` | IMPLEMENTED (config) | NOT VERIFIED on Ubuntu |
| Starlette API + SOC web console (L1/L2/admin workspaces; `soc1.html` markup + `soc1.css` + `soc1.js`) | `soc_dashboard/server.py`, `soc_dashboard/web/` | TESTED (API tests + headless Edge audit with the fixed accounts, 2026-11-29) | NOT VERIFIED on the VM |
| Webhook `POST /api/webhook/wazuh` (+ alias `/api/alerts`) | `soc_dashboard/webhook_guard.py` | TESTED | BLOCKED (sender targets :8443) |
| Durable queue `soar_ingest_queue` (SKIP LOCKED + fencing, DLQ) | `soar/durable_queue.py` | TESTED incl. isolated PostgreSQL concurrency | NOT VERIFIED on Ubuntu |
| Worker pool | `soar/worker.py` (`python -m soar.worker`) | TESTED | NOT VERIFIED |
| Wazuh Indexer pull + checkpoints | `soar/wazuh_indexer/` | TESTED with MOCK Indexer | BLOCKED BY EXTERNAL INFRASTRUCTURE |
| Layered connectivity health | `soar/wazuh_indexer/health.py`, `soar/integration_health.py` | TESTED with MOCK | — |
| Orchestrator, rule engine, playbooks | `soar/orchestrator.py`, `soar/rule_engine.py`, `soar/playbook_engine.py` | TESTED | — |
| Lab detection contract (S1, S2, S4–S8 → attack type, severity, playbook, action; rule id + group) | `playbooks/lab/detection_catalog.yaml`, `soar/detection_catalog.py`, `playbooks/lab/*.yaml` | TESTED (ADR-42) | NOT VERIFIED on live lab alerts |
| Playbook registry (repository import, ENABLED/DISABLED decides recommendations, real test step) | `soar/governance/playbook_registry.py`, `soar/governance/playbook_service.py` | TESTED (ADR-40) | NOT VERIFIED on Ubuntu |
| Knowledge releases → BM25 corpus (unverified class) | `soar/governance/knowledge_service.py`, `soar/hybrid_rag.py` | TESTED (ADR-40) | — |
| Operational Security Graph view (persisted extracted entities) | `soc_dashboard/osg_builder.py` | TESTED | — |
| Hybrid RAG: BM25 + ChromaDB + Neo4j, trust-weighted fusion (not RRF); BM25 corpus = WAF + lab playbooks, curated taxonomy, ATT&CK v20.1 reference (`soar/knowledge_data/`), governed releases, Chroma chunks; retrieved chunks only license anchored MITRE IDs (ADR-66) | `soar/hybrid_rag.py`, `soar/knowledge_retriever.py`, `graph_rag.py` | TESTED (offline; `scripts/evaluate_knowledge_context.py`) | Neo4j SKG VERIFIED 2026-12-04 (ADR-65); Chroma: 24 chunks read from a copy, semantic path needs Gemini (unavailable on the VM) |
| AI analyst (Gemini, read-only tools, `AI_DEGRADED`) | `soar/ai_analyst.py`, `soar/model_router.py`, `soar/gemini_models.py` | TESTED with mocks; live path has gaps (TASKS AI-01) | PARTIALLY VERIFIED live call 2026-11-26 |
| Approvals / Four-Eyes / cases / audit | `soar/approval_store.py`, `soar/persistence/models.py` | TESTED (DB CHECK + append-only triggers on PostgreSQL) | live DB migration NOT VERIFIED |
| IAM / RBAC (least privilege, ADR-38) / account management (ADR-39) / break-glass | `soar/iam/`, `soc_dashboard/iam_guard.py`, `soc_dashboard/iam_routes.py` | TESTED | — |
| CLI | `soar/cli.py` + `cli_console.py` (analyst console) + `cli_admin.py` (accounts, playbooks) + `cli_ubuntu.py` (systemd/journal, read-only) | TESTED (API e2e, ADR-37) | NOT VERIFIED |
| Wazuh sender (runs on the partner's manager) | `integrations/wazuh/custom-soar-integration.py` | TESTED (local transport tests) | BLOCKED (partner config) |
| Tailscale design package (Model A) | `docs/infrastructure/tailscale/`, `scripts/tailscale/` | IMPLEMENTED (policy validated offline) | PARTIALLY VERIFIED (partner reports connectivity) |
| WAF / EDR / Linux adapters | `soar/adapters/` | PARTIALLY IMPLEMENTED (fixtures + TCP probe only) | NOT IMPLEMENTED live |
| Wazuh Manager API client (agents, active response) | `soar/edr/wazuh_client.py`, `soar/edr/response_gateway.py` | IMPLEMENTED, disabled by default, Four-Eyes gated | not used for ingestion |

## 3. Data stores
| Store | Holds |
|---|---|
| PostgreSQL (27 tables) | IAM, sessions, alerts, cases, tasks, recommendations, approvals (CHECK four-eyes), workflow, `soar_ingest_queue`, `soar_ingest_checkpoints`, append-only `soar_audit_logs`/`iam_audit_logs`, settings |
| Neo4j Aura | SKG (MITRE ATT&CK Enterprise v20.1 from STIX + Security-Datasets scenarios, read-only; ADR-65) + OSG (operational graph from alerts) |
| ChromaDB | knowledge chunks, 3072-dim Gemini embeddings; direct SQLite reader fallback |
| SQLite | hermetic tests and local dev only |

## 4. Principles (details in [decisions/ADR.md](../decisions/ADR.md))
Advisory only · backend-enforced authorization · Gemini only · evidence-based status · durable before acknowledged ·
TLS verification never optional · provenance never upgraded to live without authentication.
