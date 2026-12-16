# Wazuh PostgreSQL Integration Verification

**Date:** 2026-12-01  
**Repository baseline:** `release/2026-11-28-baseline`, HEAD `52476f8`  
**Verdict:** **PASS_WITH_CONDITIONS** — the webhook queue's PostgreSQL JSONB, deduplication and worker path passed; PostgreSQL retry/rollback and recommendation/case persistence are not fully covered by this test module.

## Environment and isolation

- PostgreSQL **18.6**, from the already installed PostgreSQL 18 binaries.
- Created a new temporary cluster under `C:\Users\quang\AppData\Local\Temp\wazuh-pg-verification-20261201_180003\pgdata`, bound only to `127.0.0.1:55432`.
- Test database: `wazuh_ingestion_ephemeral_20261201_180003`. Its name satisfies the test fixture's `ephemeral` guard.
- `SOAR_EPHEMERAL_PG_URL` was set only in the PowerShell process invoking pytest. The test fixture applied Alembic migrations to that database.
- A separate PostgreSQL Windows service was observed listening on `0.0.0.0:5432`; it was not connected to or modified. No operational database was accessed.
- After tests, the temporary PostgreSQL cluster was stopped with `pg_ctl -m fast`; its exact scratch directory was removed. Port `55432` had no listener afterward. The separate `5432` listener remained.

## Commands and results

| Command | Result |
|---|---|
| `python -m pytest -q -rs tests/test_raw_wazuh_webhook_pg.py` with no PostgreSQL URL | **3 skipped**; fixture reported that `SOAR_EPHEMERAL_PG_URL` was unset. |
| `$env:SOAR_EPHEMERAL_PG_URL='postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/wazuh_ingestion_ephemeral_20261201_180003'; python -m pytest -q -rs tests/test_raw_wazuh_webhook_pg.py` | **3 passed in 4.46s**; 0 live/real-data access attempts. |
| `python -m pytest -q -rs tests/test_raw_wazuh_webhook_ingestion.py tests/test_w09_sync_processing_failure.py tests/test_q01_retry_not_blocked_by_memory_dedup.py` | **44 passed in 3.22s** on hermetic SQLite; 0 live/real-data access attempts. |

No source or test changes were needed. The SQLite regression command is SQLite evidence only and is not counted as PostgreSQL verification.

## PostgreSQL behavior verified

| Behavior | Status | Evidence |
|---|---|---|
| Raw Wazuh envelope persistence | **PASS** | `test_native_alert_stored_as_jsonb_envelope` confirmed the raw payload is a JSON object in PostgreSQL, byte-body SHA-256 is retained, normalized rule ID is present, and the stored fingerprint matches the queue fingerprint function. |
| JSONB serialization/deserialization | **PASS** | The test read `payload` back from PostgreSQL and compared `payload["raw"]` with the original synthetic alert; `jsonb_typeof(payload->'raw')` was `object`. |
| Concurrent duplicate delivery and database uniqueness | **PASS** | `test_concurrent_redelivery_creates_one_row` sent 12 concurrent copies: one response was 202, eleven were 200 duplicate responses, and the database contained one queue row. `SoarIngestQueue.fingerprint` is declared unique. |
| Worker claim and queue completion | **PASS** | `test_worker_processes_envelope_on_postgresql` ran the worker against the PostgreSQL queue and verified the row reached `PROCESSED` with the expected event ID. The post-suite database identity check confirmed the test fixture removed its queue rows. |
| Retry/recovery on PostgreSQL | **NOT TESTED** | Retry/recovery regressions passed in the separate SQLite run; the three PostgreSQL tests do not inject worker failure or verify PostgreSQL retry recovery. |
| Recommendation/case persistence on PostgreSQL | **NOT TESTED** | The PostgreSQL worker test verifies queue completion, not the recommendation/case record in PostgreSQL. The hermetic SQLite worker test verifies recommendation source fields, nested case ID and `executed: false`; this is not PostgreSQL evidence. |
| Transaction rollback on injected PostgreSQL failure | **NOT TESTED** | No rollback/failure-injection case exists in the executed Wazuh PostgreSQL test module. |

The database was directly identified after the test run as `wazuh_ingestion_ephemeral_20261201_180003`, PostgreSQL `18.6`, server address `127.0.0.1`, port `55432`. The queue row count was zero after fixture teardown.

## Defects, blockers and conclusion

- **Defects/fixes:** none found or made during this verification.
- **Skipped/blocked:** the initial run without a URL skipped all three tests as designed. After creating the isolated cluster, all three ran and passed. No PostgreSQL test remained skipped in the successful run.
- **Operational safety:** no connection was made to the existing PostgreSQL service on port `5432`, production, Ubuntu, Wazuh or partner infrastructure. No service configuration, source code, schema outside the ephemeral database, or operational data was changed.
- **Remaining evidence gap:** PostgreSQL retry/rollback behavior and persisted recommendation/case records were not asserted by the PostgreSQL Wazuh tests. Do not treat the SQLite result as proof of those PostgreSQL behaviors.

**Final verdict: `PASS_WITH_CONDITIONS`**. The current Wazuh webhook's PostgreSQL queue path passed JSONB persistence, concurrent deduplication and worker processing on an isolated PostgreSQL 18.6 database. Broader PostgreSQL recovery and recommendation/case persistence claims remain unverified. Gemini, live RAG, live Wazuh and deployment were not started.
