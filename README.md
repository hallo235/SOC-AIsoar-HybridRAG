# 🛡️ SOC-AIsoar-HybridRAG
## Enterprise Security Orchestration, Automation, and Response Platform with Grounded Hybrid RAG & Google Gemini AI Analyst
**Project:** `SOC-AIsoar-HybridRAG`  
**Version:** 2.0.0  
**Authority:** Canonical Repository Overview  

[![Python 3.13+](https://img.shields.io/badge/python-3.13+-blue.svg)](https://www.python.org/downloads/)
[![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-336791.svg)](https://www.postgresql.org/)
[![Neo4j Aura Cloud](https://img.shields.io/badge/Neo4j-Aura%20Cloud-008CC1.svg)](https://neo4j.com/)
[![ChromaDB](https://img.shields.io/badge/ChromaDB-Vector%20Store-orange.svg)](https://www.trychroma.com/)
[![Google Gemini API](https://img.shields.io/badge/Google%20Gemini-3.5%20Flash--Lite-4285F4.svg)](https://ai.google.dev/)
[![Tests](https://img.shields.io/badge/pytest-1208%20passed%20(2026--11--27)-brightgreen.svg)](docs/STATE.md)
[![License: Proprietary](https://img.shields.io/badge/License-Proprietary-red.svg)](#)

---

## 1. PRODUCT OVERVIEW & MANDATE

**SOC-AIsoar-HybridRAG** is an enterprise-grade intelligent security orchestration and investigation platform engineered to empower SOC Analysts (L1 and L2). The platform solves three core operational challenges in modern security operations:
1. **Alert Fatigue & Noise:** Vendor-neutral source adapters ingest, normalize, and deduplicate alerts into `CanonicalSecurityEvent` v1.0.0 with deterministic SHA-256 idempotency fingerprinting.
2. **AI Hallucinations in Security:** Eliminates probabilistic speculation by grounding investigation hypotheses in authoritative knowledge (MITRE ATT&CK STIX 2.1, SigmaHQ rules, NVD CVEs) using multi-modal **Hybrid RAG** (Reciprocal Rank Fusion $k=60$ across BM25, ChromaDB, and Neo4j).
3. **Execution Safety & Governance:** Guarantees that no containment action (e.g., host isolation, IP blocking) is executed automatically (`executed: false` default invariant) without strict backend-enforced **Four-Eyes Two-Person approval** (`requested_by != approver_id`).

---

## 2. HIGH-LEVEL SYSTEM ARCHITECTURE

$$\text{INGESTION} \longrightarrow \text{CANONICAL NORMALIZATION} \longrightarrow \text{DURABLE QUEUE} \longrightarrow \text{WORKER POOL} \longrightarrow \text{HYBRID RAG} \longrightarrow \text{GEMINI AI ANALYST} \longrightarrow \text{FOUR-EYES GATE} \longrightarrow \text{7 WORKSPACES}$$

```mermaid
flowchart TD
    subgraph INGESTION["1. Telemetry Ingestion Layer"]
        W["Wazuh SIEM"]
        WF["WAF Engine"]
        ED["Windows EDR"]
        LX["Linux Auditd"]
    end

    subgraph NORMALIZATION["2. Adapters & Canonical Normalization"]
        ADP["Modular Vendor Adapters (soar/adapters/)"]
        CANON["CanonicalSecurityEvent v1.0.0\n(Deterministic SHA-256 fingerprint)"]
        QUEUE["soar_ingest_queue (PostgreSQL)\n(SELECT FOR UPDATE SKIP LOCKED)"]
    end

    subgraph PROCESSING["3. Worker Pool & Knowledge Correlation"]
        WORKERS["Distributed Worker Pool (soar/worker.py)\n(Leasing, Fencing Tokens, DLQ)"]
        CORR["Entity Correlation & Deduplication"]
    end

    subgraph KNOWLEDGE["4. Hybrid RAG Fusion Engine"]
        NEO["Neo4j Aura Cloud\n(195 SKG Immutable + 23 OSG Nodes)"]
        CHROMA["ChromaDB Vector Store\n(24 Chunks, 3072 Dimensions)"]
        BM25["BM25 Lexical Keyword Search"]
        RRF["Trust-weighted evidence fusion"]
    end

    subgraph AI["5. Google Gemini AI Analyst"]
        ROUTER["Gemini Model Router\n(2.0-flash, 2.0-flash-lite, 1.5-pro)"]
        TOOLS["Bounded Read-Only Tools (Max 4 Steps)"]
        STATE["Investigation State Machine\n(Facts, Hypotheses, Abstention)"]
    end

    subgraph GOVERNANCE["6. Human-in-the-Loop Governance"]
        REC["Recommendations (executed: false default)"]
        FOUREYES["Four-Eyes Backend Gate (requested_by != approver_id)"]
        BG["Break-Glass Emergency Engine (15-min TTL)"]
    end

    subgraph CONSOLE["7. Enterprise SOC Web Console"]
        UI["Unified SOC Web Console (soc_dashboard/web/)\n7 Workspaces: Login, L1 Queue, Investigation, L2 Cases, Admin, Dev, Break-Glass"]
    end

    INGESTION --> NORMALIZATION
    NORMALIZATION --> PROCESSING
    PROCESSING <--> KNOWLEDGE
    PROCESSING <--> AI
    KNOWLEDGE --> AI
    AI --> GOVERNANCE
    GOVERNANCE --> CONSOLE
    CONSOLE <--> PROCESSING
```

---

## 3. KEY SYSTEM CAPABILITIES

| Capability | Technical Mechanism | Operational Guarantee |
| :--- | :--- | :--- |
| **Multi-Source Ingestion** | Adapters for Wazuh, WAF, Windows EDR, and Linux Auditd | Offline fixture replay + live webhook support with HMAC validation |
| **Durable Queuing** | PostgreSQL row-level locking (`SELECT ... FOR UPDATE SKIP LOCKED`) | Zero event loss during crashes; monotonic fencing tokens prevent stale writes |
| **Dual-Graph Topology** | Neo4j Aura Cloud: 195 read-only SKG nodes + 23 dynamic OSG nodes | Curated knowledge is strictly immutable; OSG maps real-time session entities |
| **Semantic Vector Index** | ChromaDB with 24 content-aware chunks (3072-dim embeddings) | Sub-millisecond retrieval with direct SQLite reader fallback |
| **Grounded Retrieval** | Trust-weighted fusion across BM25, ChromaDB, and Neo4j | Mission 4N.32 offline holdout: Recall@3 = 1.00 when the SIEM alert already carries MITRE IDs, **0.07 label-blind** — see `docs/engineering/mission_4n32/BAO_CAO_TOI_UU_CHROMADB_HYBRID_RAG.md` |
| **Sole Operational AI** | Google Gemini exclusive; routing in `soar/gemini_models.py` (default `gemini-3.5-flash-lite`, fallback `gemini-3.1-flash-lite`, migration 2026-11-26) | Zero OpenAI calls; client-side rate limiters; 429 → `AI_DEGRADED` |
| **AI Quality & Safety** | Prompt injection defense + strict abstention (`INSUFFICIENT_EVIDENCE`) | 12 / 12 acceptance cases passed; three-tier evidence citations |
| **Four-Eyes Governance** | Backend-enforced two-person authorization in `soar_approvals` | Requester cannot self-approve containment actions |
| **Emergency Break-Glass**| 15-minute time-to-live (TTL) elevation with dedicated audit log | Automated session expiration prevents lingering superuser privileges |
| **Enterprise UI** | 7 workspaces, dark theme (`--bg-primary: #0b0f19`), WCAG AAA text | Responsive from 1920x1080 down to 1280x720 without horizontal overflow |

---

## 4. CURRENT STATE

Status, branch, verified commit, test results and open defects live only in [docs/STATE.md](docs/STATE.md).
Store sizes quoted elsewhere in this README (Neo4j 218 nodes, ChromaDB 24 chunks) are HISTORICAL claims from Missions
4N.32–4N.35 and have not been re-verified.

---

## 5. QUICK START & DEVELOPMENT SETUP

### Prerequisites
- Python 3.10+ (Recommended: Python 3.13)
- PostgreSQL 16 (Local or Docker)
- Neo4j Aura Cloud instance or local Neo4j 5.x
- Google Gemini API key (optional for offline testing with deterministic fallback)

### Installation
```bash
# 1. Clone the repository
git clone https://github.com/hallo235/SOC-AIsoar-HybridRAG.git
cd SOC-AIsoar-HybridRAG

# 2. Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Copy and configure environment variables
cp .env.example .env
```

### Running the Services Locally
```bash
# Start the SOC API Server and Web Console (Port 8000)
python soc_dashboard/server.py

# Start the Ingestion Worker Pool (in a separate terminal)
python -m soar.worker
```
- Web Console: `http://localhost:8000/soc1.html`
- Login & SSO: `http://localhost:8000/login.html`
- Admin Governance: `http://localhost:8000/soc_config.html`

### Executing Automated Tests
```bash
# Run full regression test suite (860 tests, offline)
pytest -q

# Run AI Analyst 12-case acceptance evaluation
python scripts/evaluate_ai_analyst_12_cases.py

# Run Grounded Hybrid RAG metrics evaluation on real Wazuh alerts
python scripts/evaluate_grounded_metrics.py
```

---

## 6. DOCUMENTATION NAVIGATION

Start with [CLAUDE.md](CLAUDE.md) (agents) or [docs/PROJECT.md](docs/PROJECT.md) (people). Current status:
[docs/STATE.md](docs/STATE.md) · tasks: [docs/TASKS.md](docs/TASKS.md) · handoff: [docs/HANDOFF.md](docs/HANDOFF.md).
Reference: [architecture](docs/architecture/ARCHITECTURE.md) · [data flow](docs/architecture/DATA_FLOW.md) ·
[Wazuh](docs/integrations/WAZUH.md) · [security](docs/security/SECURITY.md) · [runbook](docs/operations/RUNBOOK.md) ·
[deployment](docs/operations/DEPLOYMENT.md) · [decisions](docs/decisions/ADR.md). History: `docs/archive/`
(`docs/archive/MANIFEST.csv` maps original paths).

---

## 7. SECURITY WARNING & KNOWN LIMITATIONS

1. **Local Development Safety:** Automated scripts and unit tests run in offline sandbox mode. External VMware ESXi hosts and live agent networks must not be contacted without explicit operator flags.
2. **Provider Exclusivity:** Google Gemini is the sole permitted operational LLM provider. OpenAI inference is disabled in production.
3. **Residual Non-Blocking Disclosures:** Refer to [docs/STATE.md](docs/STATE.md) §7 and [docs/TASKS.md](docs/TASKS.md) for details on external VMware network separation and API key prerequisites.
