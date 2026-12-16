# DATA FLOW — alert lifecycle

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-27 · Components: [ARCHITECTURE.md](ARCHITECTURE.md) ·
Wazuh specifics: [../integrations/WAZUH.md](../integrations/WAZUH.md)

## 1. Paths
| Path | Route | Implementation | Real infrastructure |
|---|---|---|---|
| A — Indexer pull | SOAR → Tailscale → `https://<wazuh-tailnet-fqdn>:9200` (read-only) → durable queue | TESTED (MOCK) | BLOCKED BY EXTERNAL INFRASTRUCTURE |
| B — Push | Wazuh integratord → Tailscale → Nginx :443 → `/api/webhook/wazuh` → durable queue | TESTED (local) | BLOCKED (sender points at :8443) |
| C — Manager API | SOAR → :55000 | IMPLEMENTED, disabled; not used for ingestion | not enabled |
| Replay / simulator | `python -m soar replay`, `POST /api/v1/alerts/simulate` → durable queue | TESTED | local only (`PUBLIC_DEMONSTRATION_DATASET` / synthetic) |

## 2. Stages
```
source ─► validation ─► provenance ─► fingerprint/dedup ─► soar_ingest_queue (commit) ─► ack
                                                                │
                              worker claim (lease + fencing) ◄──┘
                                   │
               normalize → rules → Hybrid RAG → Gemini (or AI_DEGRADED) → recommendation (executed=false)
                                   │
                        case + approval request (Four-Eyes) → audit log → SOC console (/ws/events)
```
| Stage | Code | Behaviour |
|---|---|---|
| Validation (push) | `soc_dashboard/webhook_guard.py` | credential, timestamp window, rate limit, streamed size ≤ `SOAR_WEBHOOK_MAX_BYTES` (256 KiB), HMAC, JSON shape (`rule.id`, depth ≤ 8, ≤ 2000 keys) |
| Validation (pull) | `soar/wazuh_indexer/puller.py:validate_hit` | `_source` object, valid `rule.id`, sort values present; invalid hits counted and skipped |
| Provenance | `webhook_guard.resolve_source_mode`, puller | push: `live` only for explicit + authenticated declarations, otherwise `simulation`/declared non-live; pull: `live` (authenticated TLS channel); audit record in `_ingest_provenance` |
| Fingerprint | `soar/durable_queue.py:compute_payload_fingerprint` | explicit key → `wazuh-alert-v2` (manager, agent, alert id, rule, UTC timestamp) → legacy content hash; lookup also matches legacy fingerprints |
| Durable queue | `soar/durable_queue.py` | UNIQUE(fingerprint); concurrent duplicates resolved by the constraint; production fails closed (`QueuePersistenceError`); RAM fallback only in dev/test and flagged `durable:false` |
| Acknowledgement | `soc_dashboard/server.py` | 202 only after commit (`durable:true`); duplicate 200; persistence failure 503 (sender spools and retries) |
| Claim / processing | `soar/worker.py`, `process_sync` | CAS claim bumps `fencing_token`; renew/complete/fail require worker id + token; no DB transaction held during AI/RAG |
| Retry / DLQ | `mark_failed` | `FAILED` with backoff until `attempts >= max_attempts` (default 3) → `DEAD_LETTER`; replay via `/api/v1/ingest/queue/dlq/{id}/replay` (keeps fencing monotonic) |
| Investigation | `soar/orchestrator.py`, `soar/hybrid_rag.py`, `soar/ai_analyst.py` | trust-weighted evidence fusion; unverified knowledge capped below direct logs; Gemini output constrained to evidence; `AI_DEGRADED` on 429/503 |
| Response | `soar/approval_store.py`, `soar/playbook_engine.py` | recommendations never execute; containment requires a second authorised human |

## 3. Failure and retry behaviour
| Failure | Result |
|---|---|
| PostgreSQL down during push | 503; Wazuh sender retries 3× then spools to `/var/ossec/logs/soar-spool`; nothing processed |
| PostgreSQL down during pull | cycle stops, checkpoint not advanced; next cycle re-reads |
| Worker crash | lease expires → another worker reclaims with a higher fencing token; the stale worker's writes are rejected |
| Puller crash mid-page | checkpoint stays at the last fully committed page; overlap window + fingerprint dedup |
| Indexer 5xx / timeout / refused / DNS | bounded retry with backoff (≤ `WAZUH_PULL_MAX_RETRIES`); auth/TLS/403 never retried |
| Gemini 429/503 | deterministic triage, `AI_DEGRADED`; event preserved |
| Duplicate delivery (push + pull, retries, overlap) | same fingerprint → `DUPLICATE`, one queue row |
Known limits: alerts indexed later than `WAZUH_PULL_OVERLAP` after their own timestamp are missed by pull; webhook
replay with a new timestamp is only stopped by dedup (TASKS W-05).
