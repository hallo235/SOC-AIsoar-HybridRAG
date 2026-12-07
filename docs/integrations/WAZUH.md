# WAZUH INTEGRATION — single reference

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-11-27 · Status: code TESTED (local/MOCK/isolated PostgreSQL);
real lab **BLOCKED BY EXTERNAL INFRASTRUCTURE** (§6). Architecture context: [../architecture/DATA_FLOW.md](../architecture/DATA_FLOW.md).

## 1. Endpoints and directions
| Path | Direction | Port | Auth | Status |
|---|---|---|---|---|
| Push | Wazuh Manager (integratord) → SOAR Nginx → `POST /api/webhook/wazuh` | TCP 443 | token + HMAC-SHA256(body) + `X-SOC-Timestamp` | code TESTED; real BLOCKED |
| Pull | SOAR → Wazuh **Indexer** `https://<wazuh-tailnet-fqdn>:9200` | TCP 9200 | HTTP Basic, read-only account, CA-verified TLS | code TESTED (MOCK); real BLOCKED |
| Manager API | SOAR → Wazuh Manager | TCP 55000 | JWT (`WAZUH_API_*`) | disabled; not used for ingestion |
Indexer (OpenSearch API, :9200) and Manager API (:55000) are different services with different accounts; never
reuse one's credentials or client for the other. **TCP 8443 is not used**; do not add a `0.0.0.0` listener.
Required tailnet grants (partner/tailnet owner applies them): `tag:wazuh → tag:soar:443`, `tag:soar → tag:wazuh:9200`.

## 2. Push (Path B)
- Sender: `integrations/wazuh/custom-soar-integration.py` (install notes: `integrations/wazuh/README.md`). Body
  `{"source":"wazuh","source_mode":"live","alert":{…}}`, headers `X-SOC-Delivery: async`, `X-SOC-Timestamp`,
  `X-SOC-Webhook-Key` / `Authorization: Bearer`, `X-SOC-Signature: sha256=<hmac(body)>`. TLS always verified against
  `SOAR_CA_FILE` (default `/var/ossec/etc/soar-ca.pem`); plaintext to non-loopback hosts refused; 3 attempts, 10 s timeout,
  then spool (`/var/ossec/logs/soar-spool`, 0600, ≤ 5000) + `--replay-spool`. One `api_key` is both token and HMAC key.
- Server: credential mandatory for proxied/remote requests (`SOAR_WEBHOOK_TOKEN` and/or `SOAR_WEBHOOK_SECRET`, equal for
  this sender), `SOAR_WEBHOOK_REQUIRE_AUTH=true` recommended, `SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true` (±300 s). The sender adds `X-SOC-Signature-V2` (HMAC over `timestamp "." body`,
W-05); after the partner installs it, set `SOAR_WEBHOOK_HMAC_V2_REQUIRED=true`.
- Responses: 202 `ACCEPTED` + `durable:true` after commit · 200 `DUPLICATE` · 400 schema/JSON · 401 auth/HMAC/timestamp ·
  413 size · 429 rate · 503 credential not configured or persistence failure (sender retries/spools).
- `source_mode` is read from the envelope or the alert; `live` only when explicit, unambiguous and authenticated.

## 3. Pull (Path A)
| Variable | Default | Notes |
|---|---|---|
| `WAZUH_PULL_ENABLED` | false | disabled ⇒ health `NOT_CONFIGURED`, CLI exits 2 |
| `WAZUH_INDEXER_URL` | — | must be `https://`, host must match the certificate SAN |
| `WAZUH_INDEXER_USERNAME` / `WAZUH_INDEXER_PASSWORD` or `WAZUH_INDEXER_PASSWORD_FILE` | — | read-only account |
| `WAZUH_INDEXER_CA_CERT` | — | mandatory; no option disables verification (`WAZUH_INDEXER_VERIFY_TLS=false` is rejected) |
| `WAZUH_INDEX_PATTERN` | `wazuh-alerts-*` | confirm against real indices |
| `WAZUH_PULL_TIME_FIELD` / `WAZUH_PULL_TIEBREAK_FIELD` | `timestamp` / `id` | must be sortable in the real mapping |
| `WAZUH_PULL_INTERVAL` / `_LOOKBACK` / `_OVERLAP` | 30 / 900 / 120 s | overlap catches late-indexed alerts |
| `WAZUH_PULL_BATCH_SIZE` / `_MAX_PAGES` / `_MAX_RETRIES` | 200 / 25 / 3 | |
| `WAZUH_CONNECT_TIMEOUT` / `WAZUH_READ_TIMEOUT` | 5 / 20 s | DERP relay is slow |
- Client `soar/wazuh_indexer/client.py`: stdlib `http.client` + `ssl`, `CERT_REQUIRED` + hostname check + TLS ≥ 1.2 +
  RFC 5280 strict (Python 3.13) — a certificate without Authority Key Identifier is rejected. Only `GET /`,
  `GET /_cat/indices/<pattern>`, `GET /<pattern>/_mapping/field/<f>`, `POST /<pattern>/_search`. Errors classified
  (`DNS`, `CONNECTION_REFUSED`, `TIMEOUT`, `TLS_VERIFY`, `AUTH`, `FORBIDDEN`, `SERVER_ERROR`, `BAD_RESPONSE`, …); retries
  only for transient ones.
- Puller `soar/wazuh_indexer/puller.py` (`python -m soar.wazuh_indexer.puller [--once]`, unit
  `deploy/ubuntu/soar-wazuh-pull.service`): window `[checkpoint − overlap, now]`, sort `(timestamp, id)`, `search_after`;
  each `_source` enqueued with `source="wazuh"`, `source_mode="live"`, `_ingest_provenance{channel:indexer_pull,index,doc_id}`.
- Checkpoint `soar/wazuh_indexer/checkpoint.py`, table `soar_ingest_checkpoints` (migration `c9e2a4f6b8d1`):
  UNIQUE(source, index_pattern); exclusive lease with monotonic `lease_token`; advanced only after a whole page is
  durably committed; never moves backwards. At-least-once + idempotent.

## 4. Alert identity and mapping
- Dedup key `wazuh-alert-v2` = SHA-256 of {`manager.name` (lowercase), `agent.id`, `id` (`<epoch>.<offset>`, unique only
  per manager), `rule.id`, `timestamp` normalised to UTC ms}; identical for push payloads and Indexer `_source`/hits.
  Fallback: legacy content hash (old algorithm, also looked up for historical rows). Code:
  `soar/durable_queue.py:compute_payload_fingerprint`.
- Normalisation into the canonical event happens in the worker/orchestrator (`soar/adapters/wazuh_adapter.py`,
  `soar/normalizer.py`): `rule.{id,level,description,mitre}`, `agent.{id,name,ip}`, `data.{srcip,dstip,url,…}`,
  `timestamp`, `decoder`, `location`. Host identity comes from `agent.name` or an explicit `host`; `location` is a log
  source and is never used as a host fallback. Known gaps: missing `id` gets a random UUID in the adapter; the normaliser
  fills a missing `agent.id` with `"000"` (TASKS ING-01 notes the fingerprint alignment work).

## 5. Diagnostics and tests
- `python -m soar.wazuh_indexer.health` — 10 layers (config, DNS, TCP, TLS, auth, API, index pattern, read permission,
  SOAR ingestion, PostgreSQL); `integration_verified` only when 1–8 are HEALTHY. Also under
  `GET /api/v1/integrations/health` → `wazuh_indexer`.
- Tests: `tests/test_mission4n40_wazuh_indexer.py` (MOCK HTTPS server with throwaway CA),
  `tests/test_mission4n40_wazuh_indexer_health.py` (MOCK), `tests/test_mission4n40_pg_checkpoints.py` (isolated
  PostgreSQL), `tests/test_mission4n40_webhook_security.py`, `tests/test_mission4n39_wazuh_sender_transport.py`;
  real: `tests/test_mission4n40_wazuh_indexer_live.py` (needs `SOAR_LIVE_TESTS=1`,
  `SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY`, `SOAR_LIVE_WAZUH_INDEXER=1`, Indexer config, and an isolated
  `SOAR_EPHEMERAL_PG_URL`; must run on the Ubuntu SOAR host).

## 6. External requirements (BLOCKED until provided)
| # | Needed from | Item |
|---|---|---|
| D1 | partner | Indexer account with read-only search on `wazuh-alerts-*` (optional `indices:monitor` for index listing) |
| D2 | partner | CA of the Indexer certificate; certificate must carry SAN `<wazuh-tailnet-fqdn>` and Authority/Subject Key Identifiers |
| D3 | tailnet owner | grant `tag:soar → tag:wazuh:9200` |
| D4 | partner | real index names and mapping of `timestamp` (date) and `id` (keyword) |
| D5 | partner | integratord URL `https://<soar>:443/api/webhook/wazuh`, `api_key` = SOAR webhook token |
| D6 | partner + owner | Wazuh trusts the SOAR Nginx certificate's CA (`/var/ossec/etc/soar-ca.pem`); SAN matches the name Wazuh uses |
| D7 | partner | authorisation for one controlled test alert (e.g. SQL injection against DVWA) |
Partner onboarding checklist: `docs/infrastructure/tailscale/FRIEND_INFRASTRUCTURE_ONBOARDING.md`.
