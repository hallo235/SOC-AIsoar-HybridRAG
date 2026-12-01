# Wazuh Ingestion Contract Replay

**Date:** 2026-12-01  
**Repository baseline:** `release/2026-11-28-baseline`, HEAD `52476f8`  
**Verdict:** **PASS_WITH_CONDITIONS** — synthetic SQLite pipeline verified; Wazuh-specific PostgreSQL integration remains NOT TESTED.

## 1. Scope and isolation

The replay used local `TestClient` requests to `POST /api/webhook/wazuh` and the existing queue/worker/orchestrator. No network request was sent to Wazuh, Ubuntu, production or partner infrastructure.

The pytest harness in `tests/conftest.py` sets `SOAR_RECOMMENDATION_DB` and `IAM_DATABASE_URL` to per-run temporary SQLite files, points ChromaDB at a nonexistent temporary directory, disables live enrichment, blocks outbound network access and guards production data files. The test runs reported **0 live/real-data access attempts** and no changes to `data/recommendations.db` or `chroma_db/`.

No `SOAR_EPHEMERAL_PG_URL` was configured; `pg_ctl`, `psql` and Docker were unavailable. The PostgreSQL module was not substituted with SQLite evidence.

## 2. Synthetic payload matrix

| Payload / condition | Result | Evidence |
|---|---|---|
| Valid native Wazuh SSH alert | PASS | Async webhook returns 202, `durable: true`, stable event ID and ingress ID; raw JSON is preserved in the `wazuh-raw/v1` envelope. |
| Missing optional `agent` and `data` | PASS after fix | Accepted and normalized; absent agent/IP values remain `unknown`. A `location` such as `/var/log/auth.log` remains source metadata and is no longer misreported as host. |
| Missing required `rule` / `rule.id` | PASS | HTTP 400 before enqueue; no queue row. |
| Invalid JSON / non-object JSON / invalid rule schema | PASS | HTTP 400; no processing. |
| Duplicate event | PASS | First delivery is 202; identical replay is 200 `DUPLICATE` with the original ingress ID. Same alert as a sender envelope also deduplicates; distinct Wazuh event IDs are not merged. |
| Oversized body, declared or chunked | PASS | HTTP 413 in the webhook security tests. |
| Missing/invalid HMAC, tampered body, missing/invalid token or timestamp | PASS | HTTP 401. Proxied request without configured credentials fails closed (403/503 according to the proxy/auth condition). |
| Retryable worker failure after queue commit | PASS | Sync endpoint returns 202 `RETRY_SCHEDULED`; durable queue row stays failed/retryable, duplicate delivery exposes its queue state, and a worker retry completes with a recommendation. |
| Unnormalizable payload (missing timestamp) | PASS with DLQ behavior | Raw event is durably accepted with `normalization_error`; worker retries and moves it to DLQ at the configured attempt limit rather than silently dropping it. |

## 3. Pipeline evidence

1. **Webhook/authentication — TESTED:** route validates local/proxy policy, credential, timestamp/HMAC, rate and size before parsing and enqueue. The synthetic tests exercise valid and rejected requests. No real credential was used.
2. **Normalization — TESTED:** existing `normalize_wazuh_alert` path preserves event/rule identity, severity, timestamp, agent and source IP where supplied. `raw_body_sha256`, the unmodified raw payload and source-mode provenance are stored in the envelope. A local signed fixture with explicit `source_mode: live` exercises the authenticated classification branch only; it is not live operational evidence. Ordinary fixtures resolve to `simulation`.
3. **Durable queue/dedup — TESTED on isolated SQLite:** the async response is durable against the test SQLite-backed queue; duplicate identity resolves to the same ingress record. The queue is claimed and its state progresses to `PROCESSED`, retryable failure, or `DEAD_LETTER` as asserted.
4. **Worker → persisted recommendation/case — TESTED on isolated SQLite:** a worker consumes the Wazuh envelope and persists a recommendation keyed by the event ID, with normalized source alert, rule/source-IP values, nested case file `CASE-<event-id>`, and all proposed actions retaining `executed: false`.
5. **Raw alert retention — TESTED on isolated SQLite:** exact request JSON and body hash are stored in `soar_ingest_queue.payload`; correlation and ingest provenance are kept in envelope metadata, not injected into the raw Wazuh alert.

SQLite persistence here uses the existing SQLite `soar_ingest_queue` and `recommendations` stores; the case file is persisted inside the recommendation record. This does **not** prove PostgreSQL `JSONB`, relational `SoarAlert`/`SoarCase` writes, PostgreSQL uniqueness/concurrency or PostgreSQL worker recovery.

## 4. Defect reproduced and fixed

When an otherwise valid alert omitted `agent` and `data`, `NormalizedAlert.from_raw_alert()` copied Wazuh `location` into `host`. Reproduction with `location="/var/log/auth.log"` produced normalized `host="/var/log/auth.log"`, inventing a host identity from a log-source path.

The normalizer now derives host only from `agent.name`, an explicit `host`, or the existing agent fallback (which is `unknown` when absent). The raw alert and `location` are unchanged. A regression test asserts the absent host, agent and IP remain `unknown` and the original raw payload is preserved. `docs/integrations/WAZUH.md` now documents the mapping.

Changed within this mission:

- `soar/schemas.py`
- `tests/test_raw_wazuh_webhook_ingestion.py`
- `docs/integrations/WAZUH.md`
- `docs/TASKS.md` (W-06 evidence)
- `docs/audit/WAZUH_INGESTION_REPLAY.md`

No webhook/API contract, database schema or migration was changed.

## 5. Tests and exact results

| Command | Result |
|---|---|
| `python -m pytest -q tests/test_raw_wazuh_webhook_ingestion.py tests/test_w09_sync_processing_failure.py tests/test_q01_retry_not_blocked_by_memory_dedup.py tests/test_wazuh_timestamp_parsing.py tests/test_mission4n40_webhook_security.py tests/test_raw_wazuh_webhook_pg.py tests/test_mission4n12_pipeline.py tests/test_mission4n4_wazuh_adaptation.py` | **181 passed, 3 skipped** |
| `python -m pytest -q tests/test_raw_wazuh_webhook_ingestion.py::TestEnvelope::test_missing_optional_agent_and_data_do_not_turn_log_location_into_host` before the fix | **1 failed as expected**: actual host was `/var/log/auth.log`, not `unknown`. |
| `python -m pytest -q tests/test_raw_wazuh_webhook_ingestion.py::TestConsumption::test_worker_processes_envelope` before the normalizer fix | **1 passed**: queue worker completed and recommendation/case persistence assertions passed. The full suite above reran after the fix. |
| `python -m pytest -q -rs tests/test_raw_wazuh_webhook_pg.py` | **3 skipped**; each requires `SOAR_EPHEMERAL_PG_URL` for an isolated PostgreSQL database. |
| `python scripts/documentation/run_all_checks.py` | **4 checks passed**: links, source references, Gemini catalog and canonical docs. |

The three skips are `tests/test_raw_wazuh_webhook_pg.py` cases; they require `SOAR_EPHEMERAL_PG_URL` pointing to an isolated database whose name contains `ephemeral`. No PostgreSQL test ran.

## 6. PASS / FAIL / NOT TESTED

| Area | Status | Notes |
|---|---|---|
| Valid/malformed/missing-required/optional payload handling | PASS | Includes regression for absent agent/data and exact raw retention. |
| Authentication, signature, replay window and payload size | PASS | Local synthetic credentials only. |
| Event identity and deduplication | PASS | Same alert and envelope replay resolve to one queue item. |
| Worker retry, persistence recovery and DLQ | PASS | SQLite-backed focused tests. |
| Recommendation and nested case persistence | PASS | Verified through the worker and existing recommendation store. |
| SQLite behavior | TESTED | Isolated pytest-created files; not operational SQLite. |
| PostgreSQL JSONB, constraints, concurrency and worker processing | NOT TESTED | No local isolated PostgreSQL URL or server tooling available; three PG tests skipped. |
| Real Wazuh push / Ubuntu runtime / partner network | NOT TESTED by design | No real Wazuh or Ubuntu connection was made. |
| Gemini, live RAG and deployment | NOT TESTED | Explicitly out of scope. |

## 7. Conclusion

The current revision accepts representative synthetic Wazuh webhook payloads, preserves raw evidence, deduplicates stable event identity, durably queues events in the isolated SQLite test path, and processes a valid event into a persisted recommendation with a nested case file. Retry and DLQ behavior are covered. One normalization defect was reproduced, fixed and regression-tested.

**Verdict: `PASS_WITH_CONDITIONS`**. Run `tests/test_raw_wazuh_webhook_pg.py` against an isolated PostgreSQL database before making PostgreSQL-specific or production-readiness claims. This report is not evidence of live Wazuh integration.

No Ubuntu, production, real Wazuh manager/indexer or partner infrastructure was accessed or changed. No credentials, TLS, firewall or Tailscale settings were modified; no production database was touched; no deployment, migration, commit or push was performed.
