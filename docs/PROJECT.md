# PROJECT — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Kind:** stable definition (changes rarely) · **Current status:** [STATE.md](STATE.md)

## 1. Mission
Help SOC Level-1/Level-2 analysts triage and investigate security alerts faster and more consistently, with
evidence-grounded AI assistance, while keeping every containment action under human control. The platform is
**advisory only**: it recommends, a human approves (Four-Eyes), nothing destructive runs automatically.

## 2. Scope
| In scope | Out of scope |
|---|---|
| Ingesting Wazuh alerts (push webhook; Indexer pull), WAF/EDR/Linux adapters (contract level) | Operating the partner's Wazuh/VMware lab |
| Normalisation, deduplication, durable PostgreSQL queue, worker pool | Automatic containment / active response |
| Deterministic rules, Hybrid RAG (BM25 + ChromaDB + Neo4j), Gemini investigation | Any LLM provider other than Google Gemini |
| Recommendations, cases, tasks, Four-Eyes approvals, audit log | Multi-tenant SaaS, public internet exposure of internal services |
| SOC web console, CLI, IAM/RBAC, break-glass | |

## 3. Product definition
An analyst sees a queue of normalised alerts in the SOC console. Each alert is investigated by deterministic rules
plus Hybrid RAG context (MITRE ATT&CK, Sigma, NVD/CISA advisories, curated playbooks) and, when enabled, a Gemini
analyst constrained to that evidence. The result is a recommendation with severity, confidence, MITRE mapping and
proposed actions (`executed: false`). A second, authorised person must approve any containment.

## 4. System boundaries
| Boundary | Inside | Outside |
|---|---|---|
| Ubuntu SOAR host (`/opt/soc-aisoar`, tag `tag:soar`, Tailscale `<soar-tailnet-ip>`) | Nginx, Uvicorn API (127.0.0.1:8765), worker, Wazuh pull service, PostgreSQL (127.0.0.1:5432) | — |
| Partner Wazuh lab (`<wazuh-tailnet-fqdn>`) | Wazuh Manager, Indexer :9200, Dashboard; agents on DVWA/ModSecurity, AD, Kali | owned by another person |
| Cloud services | Google Gemini API, Neo4j Aura | reached over the internet |
| Windows 11 dev host | source of truth, tests, isolated PostgreSQL | not a stand-in for the SOAR host in connectivity tests |

## 5. Target architecture (summary)
Wazuh → (push :443 / pull :9200) → validation + provenance → fingerprint dedup → PostgreSQL durable queue → worker →
rules + Hybrid RAG + Gemini → recommendation/case/approval → SOC console. Details:
[architecture/ARCHITECTURE.md](architecture/ARCHITECTURE.md), [architecture/DATA_FLOW.md](architecture/DATA_FLOW.md).

## 6. Main components
| Component | Code |
|---|---|
| API + web console | `soc_dashboard/server.py`, `soc_dashboard/web/`, `soc_dashboard/webhook_guard.py` |
| Durable queue + worker | `soar/durable_queue.py`, `soar/worker.py` |
| Wazuh Indexer pull | `soar/wazuh_indexer/` |
| Orchestration | `soar/orchestrator.py`, `soar/rule_engine.py`, `soar/playbook_engine.py` |
| Hybrid RAG | `soar/hybrid_rag.py`, `soar/knowledge_retriever.py`, `graph_rag.py` |
| AI analyst | `soar/ai_analyst.py`, `soar/model_router.py`, `soar/gemini_models.py` |
| IAM / approvals | `soar/iam/`, `soc_dashboard/iam_guard.py`, `soar/approval_store.py` |
| Persistence | `soar/persistence/models.py`, `migrations/versions/` |
| CLI | `soar/cli.py`, `soar/cli_console.py`, `soar/cli_ubuntu.py` (`python -m soar …`, `soar.bat`; `/usr/local/bin/soar` on Ubuntu) |

## 7. Technology stack
Python 3.13 · Starlette + Uvicorn · SQLAlchemy 2 + Alembic + psycopg 3 · PostgreSQL 16 (Ubuntu) / 18 (local isolated
tests) · Neo4j Aura · ChromaDB (3072-dim Gemini embeddings) · Google Gemini API (`langchain-google-genai`) · vanilla JS
console · Nginx + systemd on Ubuntu 24.04 · Tailscale between SOAR and the Wazuh lab · pytest.

## 8. Responsibilities
| Who | Responsible for |
|---|---|
| Project owner (user) | approvals for commits/pushes/deployments, production `.env` and secrets, Ubuntu host, Gemini key and billing, coordination with the Wazuh partner |
| Infrastructure partner | Wazuh lab, Indexer account/CA, Tailscale ACLs for the lab, authorising test alerts |
| Lead agent | architecture consistency, task registry, shared contracts, docs `STATE`/`HANDOFF`/`TASKS`/`ADR` |
| Specialist agents (`.claude/agents/`) | their owned paths, tests for their changes, task-row updates |

## 9. Glossary (short)
**SKG/OSG** — Security Knowledge Graph (curated, read-only) / Operational Security Graph (built from alerts) in Neo4j.
**Four-Eyes** — approver must differ from requester. **AI_DEGRADED** — Gemini unavailable, deterministic triage used.
**Fencing token** — monotonically increasing lease counter that rejects stale workers. **DLQ** — dead-letter queue.
**Provenance tiers** — see [security/SECURITY.md](security/SECURITY.md).
**Playbook registry** — governed playbook versions the pipeline uses (ENABLED / DISABLED / DRAFT; ADR-40).
**Least privilege** — each role holds exactly the permissions its screens use (ADR-38).
