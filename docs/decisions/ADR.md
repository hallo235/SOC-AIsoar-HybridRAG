# ADR — architectural decision record

**Project:** SOC-AIsoar-HybridRAG · **Last updated:** 2026-12-01
Single register. Merged from three earlier series (IAM ADR-00x 2026-11-07, engineering ADR-000x 2026-11-18,
DECISIONS ADR-001…011 to 2026-11-25; originals in git history only since ADR-41). "Formerly" lists the old IDs. Status: PROPOSED · ACCEPTED · SUPERSEDED · REJECTED.
"Alternatives: not recorded" means the source ADR did not document them. Add new decisions at the end.

| ID | Date | Title | Status |
|---|---|---|---|
| ADR-01 | 2026-11-07 | PostgreSQL is the authoritative store | ACCEPTED |
| ADR-02 | 2026-11-07 | Argon2id password hashing | ACCEPTED |
| ADR-03 | 2026-11-07 | Hybrid RBAC with permission catalog | ACCEPTED |
| ADR-04 | 2026-11-07 | Authorization enforced in the backend | ACCEPTED |
| ADR-05 | 2026-11-07 | Human-in-the-loop, Four-Eyes, `executed: false` | ACCEPTED |
| ADR-06 | 2026-11-18 | Gemini only, graceful `AI_DEGRADED` degradation | ACCEPTED |
| ADR-07 | 2026-11-18 | Dual graph in Neo4j (SKG + OSG) | ACCEPTED |
| ADR-08 | 2026-11-18 | ChromaDB with direct SQLite reader fallback | ACCEPTED |
| ADR-09 | 2026-11-18 | Hybrid RAG reciprocal rank fusion (RRF k=60) | SUPERSEDED by ADR-10 |
| ADR-10 | undated (≤ 2026-11-25) | Trust-weighted evidence fusion | ACCEPTED |
| ADR-11 | 2026-11-18 | PostgreSQL durable queue, SKIP LOCKED + fencing | ACCEPTED (amended by ADR-22) |
| ADR-12 | 2026-11-18 | Five-tier data provenance | ACCEPTED (amended by ADR-24) |
| ADR-13 | 2026-11-18 | Agent knowledge governance and drift detection | SUPERSEDED by ADR-28 |
| ADR-14 | undated (≤ 2026-11-25) | Web console and CLI share one backend | ACCEPTED |
| ADR-15 | undated (≤ 2026-11-25) | Uvicorn on loopback behind Nginx | ACCEPTED |
| ADR-16 | 2026-11-25 | Write endpoints require write permissions | ACCEPTED |
| ADR-17 | 2026-11-25 | Audit logs append-only in PostgreSQL | ACCEPTED (not applied to live DBs) |
| ADR-18 | 2026-11-25 | Destructive scripts only on isolated databases | ACCEPTED |
| ADR-19 | 2026-11-25 | Tailscale Model A, two tagged nodes | PROPOSED |
| ADR-20 | 2026-11-25 | Integration status must be evidence-based | ACCEPTED |
| ADR-21 | 2026-11-25 | Wazuh sender keeps TLS and never drops alerts silently | ACCEPTED |
| ADR-22 | 2026-11-27 | One lease contract; fencing token mandatory | ACCEPTED |
| ADR-23 | 2026-11-27 | Webhook: credential behind proxy, 202 only when durable | ACCEPTED |
| ADR-24 | 2026-11-27 | `live` provenance only from authenticated explicit declarations | ACCEPTED |
| ADR-25 | 2026-11-27 | Push on 443 via Nginx, pull from Indexer 9200; no 8443 listener | ACCEPTED |
| ADR-26 | 2026-11-27 | Indexer client: stdlib, mandatory TLS verification, no relax flag | ACCEPTED |
| ADR-27 | 2026-11-27 | Source-aware fingerprint with legacy lookup | ACCEPTED |
| ADR-28 | 2026-11-27 | Canonical documentation and handoff system | ACCEPTED |

---
### ADR-01 — PostgreSQL is the authoritative store · 2026-11-07 · ACCEPTED · Formerly ADR-001 (IAM), ADR-0002
**Context:** IAM and operational records were split across JSON files and SQLite. **Decision:** relational PostgreSQL
(SQLAlchemy + Alembic) is the source of truth for IAM and all SOAR records; SQLite only for hermetic tests/dev.
**Alternatives:** file stores, SQLite in production (rejected: no concurrency, constraints). **Consequences:** migrations
must be applied per environment; Four-Eyes and audit rules can be enforced in the DB.

### ADR-02 — Argon2id password hashing · 2026-11-07 · ACCEPTED · Formerly ADR-002 (IAM)
**Context:** credentials need a modern memory-hard hash. **Decision:** Argon2id (RFC 9106, `argon2-cffi`) as the only scheme; constant-time
comparison; bcrypt fallback only if `argon2-cffi` is unavailable. **Alternatives:** bcrypt/PBKDF2 only. **Consequences:** hashing cost tuned for the server.

### ADR-03 — Hybrid RBAC with permission catalog · 2026-11-07 · ACCEPTED · Formerly ADR-003 (IAM)
**Context:** roles alone were too coarse. **Decision:** roles map to codes in `soar/iam/permission_catalog.py` (aliases for
legacy names). **Alternatives:** pure roles; ABAC (designed in 4N.6, not adopted). **Consequences:** 11 seeded roles today
(5 canonical + 6 legacy, TASKS A-08).

### ADR-04 — Authorization enforced in the backend · 2026-11-07 · ACCEPTED · Formerly ADR-004 (IAM); AGENTS.md §2.2
**Decision:** every API route checks permissions server-side; the UI only reflects them. **Alternatives:** not recorded.
**Consequences:** frontend changes can never widen access; tests must call the API.

### ADR-05 — Human-in-the-loop, Four-Eyes, `executed: false` · 2026-11-07 · ACCEPTED · Formerly ADR-005 (IAM), ADR-0007, DECISIONS ADR-002
**Context:** automated containment in a SOC can cause outages. **Decision:** recommendations never execute; approval needs a
different, authorised person; enforced in `soar/approval_store.py` and DB CHECK `ck_soar_approvals_four_eyes` (4N.32),
with approvals re-hydrated from the store before decisions. **Alternatives:** auto-response for high confidence (rejected).
**Consequences:** response latency depends on humans; tests must use the real escalation flow.

### ADR-06 — Gemini only, graceful degradation · 2026-11-18 · ACCEPTED · Formerly ADR-0001, ADR-0009, DECISIONS ADR-001; AGENTS.md §2.1
**Decision:** Google Gemini is the sole LLM provider; model IDs only in `soar/gemini_models.py` (2026-11-26 migration:
`gemini-3.5-flash-lite`, fallback `gemini-3.1-flash-lite`); on 429/503 use deterministic rules (`AI_DEGRADED`); no
cross-provider fallback. **Alternatives:** OpenAI fallback (rejected). **Consequences:** Free Tier quotas limit live use.

### ADR-07 — Dual graph in Neo4j · 2026-11-18 · ACCEPTED · Formerly ADR-0003
**Decision:** SKG (curated ATT&CK/Sigma/NVD, read-only) and OSG (operational graph from alerts) in Neo4j Aura; READ
sessions with timeouts; static mapping fallback. **Alternatives:** not recorded. **Consequences:** live graph state must be
verified separately (NOT VERIFIED since 4N.35).

### ADR-08 — ChromaDB resilience · 2026-11-18 · ACCEPTED · Formerly ADR-0004
**Decision:** ChromaDB collection (3072-dim) with a direct read-only SQLite reader fallback. **Alternatives:** not recorded.
**Consequences:** reader depends on Chroma's internal schema.

### ADR-09 — RRF k=60 · 2026-11-18 · SUPERSEDED by ADR-10 · Formerly ADR-0005
Recorded RRF as the fusion method; the code never used it in that form and 4N.32 adopted trust-weighted fusion.

### ADR-10 — Trust-weighted evidence fusion · undated (≤ 2026-11-25) · ACCEPTED · Formerly DECISIONS ADR-003
**Decision:** `score = origin_weight × relevance + corroboration`; unverified knowledge capped below direct telemetry; only
verified evidence may add MITRE IDs. **Alternatives:** RRF (ADR-09). **Consequences:** knowledge never outranks logs.

### ADR-11 — Durable queue · 2026-11-18 · ACCEPTED, amended by ADR-22 · Formerly ADR-0006
**Decision:** `soar_ingest_queue` with `FOR UPDATE SKIP LOCKED`, leases, monotonic fencing token, bounded retries, DLQ.

### ADR-12 — Five-tier provenance · 2026-11-18 · ACCEPTED, amended by ADR-24 · Formerly ADR-0008; AGENTS.md §2.3
**Decision:** tiers in [../security/SECURITY.md](../security/SECURITY.md) §8; synthetic never labelled live.

### ADR-13 — Agent knowledge governance · 2026-11-18 · SUPERSEDED by ADR-28 · Formerly ADR-0010
Eight-tier authority model, canonical contract list and drift validators (`scripts/documentation/`). Validators remain;
the document set changed.

### ADR-14 — One backend for console and CLI · undated (≤ 2026-11-25) · ACCEPTED · Formerly DECISIONS ADR-004
**Decision:** `soar` CLI and web console share business logic, models, RBAC and queue; CLI supports JSON output.

### ADR-15 — Uvicorn on loopback behind Nginx · undated (≤ 2026-11-25) · ACCEPTED · Formerly DECISIONS ADR-005
**Decision:** Uvicorn `127.0.0.1:8765` under systemd sandboxing; Nginx terminates TLS, rate-limits, redirects HTTP.
4N.40 adds `--proxy-headers --forwarded-allow-ips 127.0.0.1` explicitly.

### ADR-16 — Write endpoints require write permissions · 2026-11-25 · ACCEPTED · Formerly DECISIONS ADR-006
**Decision:** `/api/v1/alerts/simulate` needs `case.create`; `PUT /api/knowledge/config` needs `knowledge.index`.

### ADR-17 — Append-only audit logs · 2026-11-25 · ACCEPTED (code), not applied to live DBs · Formerly DECISIONS ADR-007
**Decision:** triggers on `soar_audit_logs`/`iam_audit_logs` block UPDATE/DELETE (migration `b8d4f6a0c2e3`), with proven
exceptions for FK `SET NULL` cascades. **Alternatives:** role grants only (rejected: depends on DB role setup).

### ADR-18 — Destructive scripts only on isolated DBs · 2026-11-25 · ACCEPTED · Formerly DECISIONS ADR-008
**Decision:** `scripts/_test_env_guard.py` requires DB names containing `ephemeral`/`_bench` or an explicit confirmation phrase.

### ADR-19 — Tailscale Model A · 2026-11-25 · PROPOSED · Formerly DECISIONS ADR-009
**Decision (proposed):** two tagged nodes (`tag:soar`, `tag:wazuh`) in a dedicated lab tailnet; grants
`tag:wazuh → tag:soar:443`, admins → SOAR 22/443; 4N.40 adds the pull grant `tag:soar → tag:wazuh:9200`. No subnet routes.
**Alternatives:** subnet router (Model B, rejected — `docs/infrastructure/tailscale/SUBNET_ROUTER_DESIGN.md`).
**Consequences:** needs written approval from both owners.

### ADR-20 — Evidence-based integration status · 2026-11-25 · ACCEPTED · Formerly DECISIONS ADR-010
**Decision:** status comes from accepted events and real probes; TCP/VPN reachability is never reported as integration.

### ADR-21 — Wazuh sender TLS + spool · 2026-11-25 · ACCEPTED · Formerly DECISIONS ADR-011
**Decision:** CA-file trust, no remote plaintext, bounded spool + replay.

### ADR-22 — One lease contract, fencing token mandatory · 2026-11-27 · ACCEPTED
**Context:** stale workers could overwrite newer results (lost update reproduced on PostgreSQL 18) and `process_sync`
ignored leases. **Decision:** every transition is one conditional `UPDATE … WHERE status='PROCESSING' AND
lease_worker_id=? AND fencing_token=?`; worker id + token required; `process_sync` uses the same claim and refuses live
leases; no RAM fallback in DB mode. **Alternatives:** optimistic version column; keep optional ownership (rejected).
**Consequences:** callers must pass `fencing_token` (API change; all call sites and tests updated).

### ADR-23 — Webhook acknowledgement and authentication · 2026-11-27 · ACCEPTED
**Decision:** credential mandatory for proxied/remote requests (503 if not configured); 202 only after a durable commit;
any persistence failure ⇒ 503; streamed size limit. **Alternatives:** keep localhost-only anonymous mode behind Nginx
(rejected: Nginx connects from 127.0.0.1). **Consequences:** production must set `SOAR_WEBHOOK_TOKEN`.

### ADR-24 — Authenticated live provenance · 2026-11-27 · ACCEPTED
**Decision:** `source_mode` read from envelope or alert; `live` only when explicit, unambiguous and the request was
authenticated; conflicts/unknown ⇒ non-live with reason in `_ingest_provenance` (excluded from fingerprints).

### ADR-25 — Push 443, pull 9200, no 8443 · 2026-11-27 · ACCEPTED
**Decision:** push via Nginx 443; pull from the Wazuh Indexer 9200 with a separate read-only account; Manager API stays
disabled. **Alternatives:** new receiver on 0.0.0.0:8443 (rejected: bypasses Nginx/TLS policy).

### ADR-26 — Indexer client TLS policy · 2026-11-27 · ACCEPTED
**Decision:** stdlib `http.client`/`ssl` (no new dependency); CA mandatory, hostname check, TLS ≥ 1.2, Python 3.13 RFC 5280
strict; no flag to relax or disable. **Consequences:** a non-conforming partner certificate must be reissued.

### ADR-27 — Source-aware fingerprint · 2026-11-27 · ACCEPTED
**Decision:** `wazuh-alert-v2` key (manager, agent, alert id, rule, UTC timestamp) before the legacy content hash; enqueue
also matches legacy fingerprints. **Consequences:** push and pull of the same alert deduplicate; identical alerts without
source IDs collapse (documented).

### ADR-28 — Canonical documentation and handoff system · 2026-11-27 · ACCEPTED
**Context:** ~880 Markdown files with three competing state/handoff sets and three ADR series. **Decision:** `CLAUDE.md`
entry point; `docs/STATE.md`, `PROJECT.md`, `HANDOFF.md`, `TASKS.md`; one document per subject under `docs/<area>/`;
history moved to an archive folder (deleted later, ADR-41); agent roles in `.claude/agents/`; validators point at
the canonical set. **Alternatives:** keep files in place with an index (rejected: duplicate sources of truth).
**Consequences:** code comments citing archived docs pointed to the archive (re-pointed by ADR-41); `AGENTS.md` keeps only §2 anchors.

### ADR-29 — Raw Wazuh webhook envelope · 2026-11-28 · PROPOSED (uncommitted, owner review)
**Context:** the webhook rejected authentic Wazuh JSON-decoder alerts (AWS CloudTrail, Office 365, K8s audit) with HTTP 400
because the guard capped nesting at 8 levels, and it modified the received alert (`correlation_id`, `trace_id`,
`_ingest_provenance` were written into it). **Decision:** the queue payload for webhook deliveries is an envelope in the
existing `soar_ingest_queue.payload` column (no table, no migration): `{"_soar_envelope": "wazuh-raw/v1", "raw"` (received
object, unmodified)`, "raw_alert_key", "raw_body_sha256", "normalized"` (from `soar.ingestion.normalize_wazuh_alert`, raw
copies omitted)`, "normalization_error", "ingest", "_ingest_provenance"}`. Consumers use `soar/ingest_envelope.py`
(`raw_alert_of`, `ingest_meta`, `event_id_of`); plain payloads (simulator, replay, Indexer pull) remain valid. Fingerprints
are computed from `raw_alert_of(payload)`, so keys are unchanged. Guard limits: depth 32, key length 1024 (body size cap
unchanged). The channel-resolved `source_mode` is stamped on the normalized alert when it is `live` or when the alert
claims `live`; specific non-live labels (e.g. `dataset_replay`) are kept. **Alternatives:** new raw-event table (rejected:
migration not needed); mutate payload as before (rejected: evidence not preserved). **Consequences:** queue rows hold the
raw alert once plus a slimmed normalized copy; JSONB keeps values, not key order — byte-exactness via `raw_body_sha256`.

### ADR-30 — Python-version-independent timestamp parsing · 2026-11-28 · PROPOSED (uncommitted, owner review)
**Context:** production HTTP 500 `Invalid isoformat string: '2026-11-27T17:59:28.760+0000'`: `soar/persistence/store.py`
called `datetime.fromisoformat()`, which accepts the Wazuh `+0000` offset only from Python 3.11 (dev machine 3.13).
**Decision:** shared `soar/timestamps.py:parse_timestamp_utc` rewrites `Z`, `±hhmm`, `±hh` and 1–9 digit fractions to the
grammar every Python accepts, returns aware UTC, raises `ValueError` when invalid; naive ⇒ UTC (existing convention). Used by
the persistence store (invalid alert timestamp ⇒ `occurred_at` NULL + warning, never "now"), queue fingerprint
normalisation, Indexer pull, correlation and canonical event. **Consequences:** fingerprints identical to Python 3.13
results (golden-tested) except a lowercase `z` suffix (now normalised; Wazuh does not emit it); on 3.10 the `+0000`
alerts now hash like their `Z` equivalents. Formats outside the Wazuh/ISO date-time grammar (e.g. basic `20261127T…`)
still depend on the Python version. Verified with a Python 3.10 grammar emulation only — no real 3.10 interpreter.

### ADR-31 — Indexer TLS flags independent of Python version (amends ADR-26) · 2026-11-28 · PROPOSED (uncommitted)
**Context:** ADR-26 relied on Python 3.13 defaults; Python 3.10 does not set `VERIFY_X509_STRICT`, and 3.13 also sets
`VERIFY_X509_PARTIAL_CHAIN`. **Decision:** `build_tls_context` sets `VERIFY_X509_STRICT` and clears
`VERIFY_X509_PARTIAL_CHAIN` explicitly; CA, hostname and TLS ≥ 1.2 unchanged. Without partial chains an intermediate in
`WAZUH_INDEXER_CA_CERT` is not a trust anchor: the bundle must contain the root (Wazuh's `root-ca.pem`).
**Consequences:** same behaviour on every interpreter linked to OpenSSL ≥ 3.0; with OpenSSL 1.1.1 (e.g. the uv CPython
3.10.22 build) a leaf without Authority Key Identifier is still accepted — OpenSSL limitation, host OpenSSL must be ≥ 3.0.
Tests: valid chain, untrusted CA, hostname mismatch, missing AKI, chain via intermediate, intermediate-only bundle,
server without intermediate (`tests/test_mission4n40_wazuh_indexer.py`).

### ADR-32 — Synchronous webhook: 202 after a durable commit even if processing fails · 2026-11-28 · PROPOSED (uncommitted)
**Context:** production runs the synchronous path (sender without `X-SOC-Delivery: async`). A processing failure after the
durable commit returned 500; the sender retried and got `200 DUPLICATE` without reprocessing, so the 500 only produced
noise while the queue row (FAILED/RETRY_PENDING) silently depended on the worker. **Decision:** when the queue item is
durable, a processing exception answers `202 {"status":"ACCEPTED","mode":"QUEUED_FOR_WORKER","processing":"RETRY_SCHEDULED"}`
with ingress/event id and the exception class only; non-durable stays 500; enqueue failure stays 503; duplicates stay
200 and now include `queue_status`. HMAC, replay protection, raw evidence and the orchestrator-ERROR 400 are unchanged.
**Consequences:** the sender stops retrying an alert that is already safe; recovery is the worker/DLQ, so `soar-worker`
must run in production (W-09 operational part) and FAILED/DEAD_LETTER counts must be monitored.

### ADR-33 — Governed direct Gemini path (AI-01) · 2026-11-28 · PROPOSED (uncommitted)
**Context:** with an API key and live mode, `AIAnalyst.__init__` builds its own client, so production always took the
direct-client path, which had no schema validation, token budget, usage telemetry or cache (only the never-used routed
path had them). **Decision:** (1) every direct-client reply is checked against the model-side contract — a JSON object
with at least one substantive analysis field; every supplied top-level field must match `INVESTIGATION_JSON_SCHEMA`
type/enum; `severity_assessment` must be an object when present — reusing `gemini_provider.parse_and_validate_json`; a
violation enters the existing JSON-repair retry, then degrades to `AI_DEGRADED`/`ERROR` (never a raw dict). No key is
mandatory: partial answers are sanitised by `_build_result`, which abstains instead of fabricating missing values
(4N.33 tests), and SOAR enforces `executed=False` / `requires_human_review` itself. (2) When the analyst
owns the client (production) or the caller injects a cache/budget manager: budget check before the call (exhausted ⇒
`AI_DEGRADED`, no model call), usage record (tokens, model, catalog cost estimate) after success, cache keyed by task,
alert and prompt hash; degraded results are never cached. Injected test clients bypass the process-wide cache.
**Not done:** single-flight coalescing (AI-03) and a concurrency slot on this path.

### ADR-34 — AI single-flight ownership, abstaining degradation, persisted AI usage · 2026-11-28 · PROPOSED (uncommitted)
**Context:** (a) the in-process single-flight let a follower that timed out call the model itself and then remove the
leader's in-flight entry; the direct-client path (production) had none (ADR-33 "not done"). (b) The router's degraded
placeholder asserted `SUSPICIOUS/MEDIUM/0.5` although no model answered, and the analyst built a verdict from it.
(c) The cache key used the analyst's default model, not the model the router calls. (d) Token usage lived only in the
memory of the process that called Gemini; in production that is `soar-worker`, so the API's usage figures were empty.
**Decision:** (1) `AICache.acquire_inflight` returns an ownership token; only the owner's `finish_inflight` releases the
entry; an entry older than `inflight_max_age_seconds` (120 s) is taken over. Both analyst paths use
`_single_flight_enter`: a follower is served the leader's cached result, or — if the leader is still running after
`single_flight_wait_seconds` (25 s) — gets deterministic `AI_DEGRADED` triage (`llm_error_kind=single_flight_timeout`,
no model call). Cross-process duplicates of the *same alert* are already prevented by the queue lease/fencing (Q-01),
so no database lock is held during a model call. (2) The degraded placeholder abstains (`INSUFFICIENT_EVIDENCE`,
confidence 0.0, severity `UNKNOWN`); the analyst returns its evidence-grounded deterministic triage for any degraded
router answer. (3) Cache key = model from `router.resolve_model_for_task`. (4) New table `soar_ai_usage` (migration
`d3f5a7b9c1e2`, additive) records one row per model call or cache hit — ids, model, provider, token counts, catalog cost
*estimate*, latency, status, `cache_hit` — never prompt or answer text. Writes are best-effort in their own session and
never break an investigation. `GET /api/v1/ai/usage?days=N` (1–31, `platform.dashboard.read`) aggregates it; the SOC
console shows it as *AI Usage* with an explicit "estimate, reconcile with Google Cloud billing" note.
**Alternatives:** PostgreSQL advisory lock per cache key (holds a connection for the whole model call; rejected);
shipping usage over the event bus (lost on restart). **Security:** no prompt/alert content stored; read needs an
authenticated role. **Migration:** additive table, safe downgrade (drops only usage history). **Retention:** not
automatic; proposed default 90 days via an operator job (owner decision).

### ADR-35 — Circuit-breaker state machine, untrusted-data hardening, epistemic split, usage RBAC · 2026-11-28 · PROPOSED (uncommitted)
**Context (independent review of marathon v2):** (a) the breaker had no half-open state — after the cooldown every
concurrent caller probed the provider at once — and one global counter for all providers; the "global daily" token
limit summed the in-memory record list, which ADR-34 bounded to 10 000 entries and never reset per day. (b) The prompt
sanitizer missed full-width/zero-width/spaced/JSON-escaped delimiters; the compact and fast-triage prompts left
host/IP/rule fields unsanitized; v3 evidence id/origin/class were not sanitized; the model could set
`requires_approval=false` / `requires_human_review=false` on its own output. (c) `ContextEvidence.to_dict()` keeps
`origin` in `metadata`, so the analyst's `authoritative_knowledge`/`correlations` were always empty in the pipeline, and
every vector hit (curated or not) was called authoritative. (d) `/api/v1/ai/usage` loaded up to 50 000 ORM rows into
Python and returned per-alert rows to roles without `alert.read`; `POST /api/ai/cache/invalidate` with an empty body
wiped the whole cache for any authenticated user.
**Decision:** (1) AI-06: breaker per provider family (`breaker_family`; the router's `deterministic_offline` answer is
attributed to Gemini) with CLOSED → OPEN (cooldown) → HALF_OPEN; HALF_OPEN admits exactly one probe, taken only after
every other budget check passed, released by the probe's outcome or after `circuit_breaker_probe_timeout_seconds`
(120 s). Global daily limit = per-UTC-day counter. (2) PI-02: NFKC + invisible-character removal before delimiter
escaping; every alert field of every prompt version sanitized; AI recommendations always `requires_approval=True` and
results always `requires_human_review=True` (approval itself is still decided by the deterministic rule engine).
(3) RAG-03: `_epistemic_category` derives the category from origin (top level or metadata) — never from a label in
the evidence — and `AnalystResult.retrieved_inferences` (additive field) holds unverified retrieval; v3 evidence lines
state `category=`. (4) AI-05 follow-up: usage aggregated in SQL (positional `GROUP BY`, UTC day via
`timezone('UTC', …)` on PostgreSQL, p95 by `OFFSET`); per-call rows only with `alert.read` (`recent_redacted`
otherwise); SEC-06: cache invalidation needs `system.configure`.
**Contract impact:** additive response fields only (`retrieved_inferences`, `recent_redacted`); no schema/migration
change; `BudgetConfig.circuit_breaker_probe_timeout_seconds` added with a default. **Residual:** breaker state is per
process (API and worker each have one); per-model breakers were not introduced because a direct call may fall back
between models inside one attempt.

### ADR-36 — Evidence-based incident correlation; approval decisions are final in the database · 2026-11-28 · PROPOSED (uncommitted)
**Context:** (a) correlation existed only as a brute-force counter; the console had no incident or attack-chain view.
(b) Each API process keeps its own in-memory `ApprovalStore`; the persistence layer wrote `soar_approvals.status`
(PostgreSQL) / the review JSON (SQLite) unconditionally, so two approvers in two processes could both see PENDING and
the last writer silently replaced the first decision, and any stale review payload could move APPROVED back to PENDING.
**Decision:** (1) COR-01: `soar/incident_correlation.py` links alerts that share a source IP, user or host within a
sessionised window (default 30 min); every link records entity and Δt; `source_mode` is part of the key, so synthetic
and live data never correlate; hub entities (> `hub_threshold`, default 50 alerts) do not link and are reported;
the attack chain uses only `rule.mitre.tactic` reported by the detection, ordered by the ATT&CK tactic sequence
(FORWARD / NON_MONOTONIC / SINGLE_STAGE / UNMAPPED); the incident risk is a sum of named factors with evidence ids
(heuristic priority, not a probability). `GET /api/v1/incidents` (`alert.read`, hours 1–720, window 1–1440 min,
limit ≤ 2000 recommendations) and the console view *Incidents & Attack Chains* (L1 and L2 workspaces). Read-only:
nothing triggers a playbook. (2) APR-01: `guard_decision_transition` (soar/approval_store.py) — a persisted terminal
decision (APPROVED/REJECTED/EXPIRED) is immutable; a different decision or decider raises
`ApprovalAlreadyDecidedError`; a non-terminal payload keeps the stored decision. PostgreSQL takes
`SELECT … FOR UPDATE` on the approval row, SQLite `BEGIN IMMEDIATE`. The decision API answers **409** and resyncs
the process's in-memory record.
**Contract impact:** new endpoint; `POST /api/v1/approvals/{id}/decision` may now return 409 (previously a false 200);
no schema change. **Residual:** correlation reads at most 2000 recent recommendations per request (reported as
`record_limit_reached`); entities are exact-match only (no CIDR/user aliasing); hub threshold is global.

### ADR-37 — Operator CLI is an API client of the console; lazy `soar` package exports · 2026-11-29 · ACCEPTED
**Context:** the existing CLI read the database directly (no RBAC, no Four-Eyes, no audit identity), printed fixed
integration values (`status`: "24 chunks", "195 nodes"), and every `python -m soar` call took ~3 s because
`soar/__init__.py` imported the whole AI pipeline (Gemini SDK, LangChain, graph RAG).
**Decision:** (1) CLI-01: new console commands (`soar login|whoami|overview|alerts …|approvals …|watch|health`) in
`soar/cli_console.py` call the same endpoints with the same bodies as `soc_dashboard/web/soc1.html`, authenticated with
the session's Bearer token (CSRF guard not involved). Authorization stays in the backend; the CLI only adds the
console's input rules (reason ≥ 5 characters, confirmation before a decision). Session token stored 0600 under
`~/.config/soar-cli`; passwords are never accepted as arguments. stdlib only (`urllib`), no new dependency; `watch`
polls `view=summary&limit=50` (no WebSocket client library on the host). (2) `soar/cli_ubuntu.py`: read-only
`services` (systemctl show), `logs` (journalctl), `completion bash` generated from the parser;
`deploy/ubuntu/soar-cli.sh` installed as `/usr/local/bin/soar` by `deploy.sh`. (3) `soar/__init__.py` resolves its
public names lazily (PEP 562); `from soar import X` and `soar.X` keep working; `--help` 3.0 s → 0.2 s.
(4) `status` reports only measured values; `doctor` probes `/api/v1/system/readiness`; `deploy-check` reads the real
Alembic head. **Contract impact:** none (no endpoint, schema or env-name change; new optional client-side env names
`SOAR_API_URL`, `SOAR_CA_FILE`, `SOAR_TOKEN`, `SOAR_CLI_CONFIG_DIR`). **Residual:** the legacy maintenance commands
(`doctor`, `status`, `db`, `queue`, `cases`, `triage`, `replay`) still read the database directly and need the service
environment.

### ADR-38 — Least privilege for the analyst roles; system roles synchronised exactly (RBAC-LP-01) · 2026-11-29 · ACCEPTED
**Context:** SOC_ANALYST_L1 held 31 and SENIOR_SOC_ANALYST 44 grants. Through them (and two widening aliases:
`knowledge.read` → `graph.query`/`rag.view`, `platform.health.read` → `telemetry.view`) analysts could inject synthetic
alerts (`/alerts/simulate` checked `case.create`), probe Neo4j live, run dataset dry-runs, read AI cost data and the
SOAR configuration. Role seeding only ever added grants, so narrowing the catalog never reached an existing database.
**Decision:** (1) each analyst role reaches exactly the endpoints of its screens (L1: queue, investigation, cases,
incidents, OSG, RAG lookup; L2: the same + approvals decisions + audit view); job permissions no endpoint uses for an
admin/engineering function are kept. (2) `/api/v1/alerts/simulate` requires `telemetry.replay` (administrator,
developer, break-glass). (3) The two widening aliases are removed; roles that relied on them declare the permission
explicitly (no change for them). (4) `seed_permissions_and_roles` revokes grants missing from the catalog for SYSTEM roles
on every start; custom roles are untouched. (5) The console derives the workspaces from the roles `/api/v1/auth/me`
returns (SUPER_ADMIN: all; otherwise exactly its own; no mapped role or no answer: none) — navigation only, the API
authorises every call. **Contract impact:** permission sets of two system roles and of one endpoint; tests
`tests/test_rbac_lp01_least_privilege.py` compare the enforced permissions found in the code with the allow-list.
Legacy roles (TIER1/TIER2, SOC_MANAGER, SOAR_OPERATOR, AUDITOR) are unchanged.

### ADR-39 — Administrator account management; delete = remove or retire (IAM-DEL-01) · 2026-11-29 · ACCEPTED
**Decision:** `DELETE /api/v1/iam/users/{id}` (`user.delete`, administrator only). An account that never acted is
removed; an account with history (IAM audit as actor, or any row in a table whose foreign key to `iam_users` is
`ON DELETE SET NULL`: audit log, approvals, cases, playbooks) is RETIRED — disabled, roles and sessions removed — because
the SOAR audit log is append-only (PostgreSQL trigger) and the approval rows are the Four-Eyes evidence. Nobody deletes
or disables their own account; the last active SUPER_ADMIN cannot be deleted. `PATCH` accepts `password` (admin reset,
sessions revoked); role names must exist (unknown names were silently dropped). The console Accounts view offers
create (with role) / edit / delete / unlock only when the server granted the permission.

### ADR-40 — Governed playbooks and knowledge releases are the data the pipeline uses (PB-GOV-01, KB-GOV-01) · 2026-11-29 · ACCEPTED
**Context:** governance actions were stored but had no effect: the registry started empty, the pipeline read only the
YAML files, disabling a playbook changed nothing, the "test" step passed any content, and a knowledge import kept 5
sample records and discarded the rest. **Decision:** (1) `soar/governance/playbook_registry.py`: the playbooks reviewed in
git are imported at API start (WAF approved → PUBLISHED + ENABLED; EDR → DRAFT); a changed file becomes a DRAFT version,
never auto-activated; a playbook an administrator disabled is never re-enabled. (2) The orchestrator asks the registry:
ENABLED → the active version's content shapes the recommendation; disabled/invalid → no steps and no playbook-driven
containment proposal (`PLAYBOOK_DISABLED`); no registry entry → repository file, labelled UNGOVERNED; registry outage →
UNGOVERNED (triage never blocks). 10 s cache, invalidated by every governance change. (3) The test step validates the
content (YAML, identity, name, steps, advisory-only). (4) A knowledge release keeps every record (≤ 5000); the newest
RELEASED release of each active source is indexed by the BM25 retriever as `unverified_knowledge` (never outranks alert
evidence, never licenses MITRE/playbook IDs; prompt-injection records quarantined); a rollback re-exposes the target
release; all processes re-check within 30 s. **Contract impact:** no schema change; `playbook_recommendation.governance`
added; audit endpoint adds `total_records`. **Residual:** the Gemini path may still name a disabled playbook in its own
analysis text (the containment proposal and steps follow the registry).

### ADR-41 — Documentation v2: one current set, history in git (DOC-02) · 2026-11-29 · ACCEPTED
**Decision:** the canonical set (CLAUDE.md, AGENTS.md, README.md, docs/{PROJECT,STATE,TASKS,HANDOFF}.md, architecture/,
operations/, security/, integrations/, decisions/, infrastructure/tailscale/) is the only documentation. `docs/archive/`
(1,008 files) and the finished review files are deleted; the tracked part stays in git history, the untracked part in the
owner's local backup. Code comments that cited archived files now cite this register.

### ADR-42 — Lab detection contract drives triage for the lab rules (LAB-01) · 2026-11-29 · ACCEPTED
**Context:** the partner's detection contract (S1, S2, S4–S8; 13 rules, level ≥ 10 pushed) did not match the numbering
the heuristics assumed: 9 of 13 lab rules were misclassified (port scan → "web scanner" risk 85; firewall policy
violations → "HTTP flood"/"directory traversal" with an internal host proposed for blocking; AD brute force → web login;
level-12 privileged group change → generic HIGH). An older lab export (`datatest.zip`) used 100201–100206 for WAF classes.
**Decision:** `playbooks/lab/detection_catalog.yaml` (no IP ranges) is authoritative for a rule id **and** one of its
expected `rule.groups` (so the older numbering keeps the heuristics). It sets attack type, severity, risk, playbook
(WAF-001/002/009, LAB-WAF-BLOCK, NET-001/002, AD-001/002/003 — new playbooks in `playbooks/lab/`, imported by the registry)
and the proposed action: BLOCK only for an external source; DMZ/Internal sources are investigated, never blocked;
S8 targets the acting account (`win.eventdata.subjectUserName`); MONITOR for the WAF-block companion and S5.
`SOAR_INTERNAL_CIDRS` (optional, `.env` only) marks internal sources for the non-S6 rules — RFC 1918 cannot, because the
lab's simulated WAN is private. Code-only patches now carry `playbooks/` (runtime data).

### ADR-43 — List-view projection, split console assets, role-bound UI fixes (PERF-01, MAINT-01) · 2026-11-29 · ACCEPTED
**Decision:** `list_recommendations(summary=True)` returns list-view columns only (SQLite `json_extract`, PostgreSQL JSON
paths); the endpoint output is byte-identical to the previous path (test). `soc1.html` is split into markup
(`soc1.html`), `soc1.css` and `soc1.js`, served by the asset route with `Cache-Control: no-cache`; CSP unchanged.
`[hidden]` always hides; favicon answered with 204. The AI analysis no longer names a playbook the registry disabled.
CLI adds `incidents`, `graph`, `audit`.

### ADR-44 — Timestamp-bound webhook signature and server-side case workflow guard (W-05, WF-01) · 2026-11-29 · ACCEPTED
**Context:** v1 HMAC signed only the body, so a captured request stayed valid with any fresh `X-SOC-Timestamp`.
`update_status` accepted every status from any analyst: an L1 could close an escalated case whose approval was still
PENDING (bypassing the L2 decision) or forge pipeline statuses; case tasks accepted any status and unknown task ids.
**Decision:** `X-SOC-Signature-V2: v2=HMAC-SHA256(key, timestamp "." body)` (key = secret, else token); a present v2 is
always verified; `SOAR_WEBHOOK_HMAC_V2_REQUIRED=true` refuses v1-only requests and makes the timestamp mandatory; the
repository sender sends v1 + v2 (backward compatible). Status API: pipeline-only statuses ⇒ 400; `ESCALATED` case with a
human-requested PENDING approval ⇒ 409 until the approval is decided (Four-Eyes endpoint); task status vocabulary
`PENDING/OPEN/IN_PROGRESS/COMPLETED/SKIPPED`, unknown task ⇒ 404. Nginx login limit 10/min per IP; HSTS documented but
off until a publicly trusted certificate is used. No schema, queue, fingerprint or env-name change (new env var only).

### ADR-45 — Active-response contract from lab evidence (EDR-AR-01) · 2026-11-29 · ACCEPTED (code); live use pending
**Context:** the lab probed Wazuh 4.14.11 (PUT /active-response, TEST-NET IP): the script reads the target from
`alert.data.srcip` and ignores `arguments`; error:0 only means "sent", and rule 651 fires even when the script failed;
`!<script>` bypasses the `<command>`/`<active-response>` configuration (no timeout, duplicated firewall rules on repeat);
Wazuh RBAC restricts `active-response:command` by agent id/group only, never by command; the API has no delete command.
SOAR's `soar/edr` client sent the IP in `arguments` (would have blocked nothing) and marked error:0 as SUCCEEDED/executed.
Wazuh reports `os.platform` as the distribution (`ubuntu`), so Linux agents were refused every capability.
**Decision:** body `{"command", "arguments": [], "alert": {"data": {"srcip": ip}}}`; command allowlist enforced by SOAR
(`SOAR_EDR_AR_ALLOWED_COMMANDS`, default `firewall-drop,netsh`; `!` commands always refused, even if listed); a live call
ends in `SUBMITTED` with `executed=false` until `verify()` records an observed effect (651 is not evidence); no repeated
block of the same IP on the same agent inside `SOAR_EDR_BLOCK_TTL_S` (= manager AR timeout, 900 s); `unblock_ip` cannot be
requested through Wazuh (removal by AR timeout); OS platform normalised to its family. Still off by default and not wired to
the console; using it live changes the "advisory only" claim for S4/S7 and needs the owner's decision.
**EDR-AR-02 addendum (lab bodies of 651/652/100150, 2026-11-29):** the lab pushes these rules through a second
`<integration>` block filtered by `rule_id`. `soar/edr/ar_telemetry.py` classifies them (651+srcip = agent-reported block;
651 without srcip or 100150 = failure, no IP, matched to the single SUBMITTED block on that agent within 120 s, otherwise
only annotated; 652 = timeout removal). The orchestrator returns `RESPONSE_TELEMETRY` before ingestion: no triage, AI,
recommendation or approval (a "Host Blocked" alert would otherwise propose blocking the same IP again); the webhook answers
202 and the raw alert stays durable in the ingest queue. 651+srcip is the agent's own report (`independent: false`),
never an independent observation of the firewall state.
**EDR-AR-03 addendum (dc01/netsh, lab commit 98d7245, 2026-12-01):** 651/652 only match `firewall-drop` (web01). For
`netsh` on dc01 (agent 002, Windows Firewall In+Out rules) the lab added children of the generic rule 657: 100151 = block
(as 651, also its no-srcip failure companion), 100152 = unblock (as 652). 100150 is shared by both agents and lost the
`web` group; SOAR never filtered on groups or descriptions. Lab rule ids (1001xx) do not need the decoder check; 657 itself
stays out (it also covers e.g. `restart-wazuh.exe`). Only `alert.timestamp` (UTC) is used; the dc01 AR log line is local
time (UTC+7). Duplicate calls reset the 900 s timer on both agents; SOAR keeps refusing a repeat inside the TTL.

### ADR-46 — Operational console shows live data only; "new" means new today (LIVE-01, NEW-01) · 2026-11-30 · ACCEPTED
**Context:** owner review on the staging host: lab-test and simulation records were mixed with live Wazuh alerts, the
lab simulator was reachable, every untouched alert stayed "NEW" for days (the New filter equalled All), the console was
English-only and showed the model id.
**Decision:** `SOAR_CONSOLE_LIVE_ONLY` (default true; hermetic tests and the Windows demo set false): the recommendation
list, summary totals, overview KPIs (SQLite + PostgreSQL, approvals through their alert), approvals, incidents, OSG
overview and CLI show `source_mode=live` only, and `/api/v1/alerts/simulate` is refused (403); non-live records stay in
the database (nothing deleted). The console derives BACKLOG for a stored NEW alert of an earlier local day (display and
filter only; stored status and workflow unchanged); a Vietnamese display layer (I18N-01) keeps API values English; the AI
card no longer shows the model id; the active-response contract was checked against the lab's real curl samples.

### ADR-47 — Controlled execution through Four-Eyes for S4/S7, off by default (EDR-LIVE-01) · 2026-11-30 · ACCEPTED
**Context:** the owner and the lab closed the active-response contract (real curl samples, 651/652/100150 bodies). The
thesis now states "controlled execution through Four-Eyes, off by default" for S4 (web01) and S7 (dc01) instead of
"advisory only"; every other scenario stays advisory.
**Decision:** `soar/edr/live_bridge.py` runs an APPROVED BLOCK through the existing `ResponseGateway` only when
`SOAR_EDR_LIVE_RESPONSE_ENABLED` and `WAZUH_API_ENABLED` are true, the requester is a human (escalation) distinct from the
L2 approver, the alert is live, its rule id is in `SOAR_EDR_RULE_IDS`, its agent in `SOAR_EDR_AGENTS`, and the IP is not
protected (`SOAR_EDR_NEVER_BLOCK`: wazuh01, the SOAR host, the VMware host's management IP, the four fw01 gateways —
values in `.env` only; kali01 deliberately not listed — plus `SOAR_INTERNAL_CIDRS`), and no block of the same IP on the
agent was submitted within `SOAR_EDR_BLOCK_TTL_S` (persisted check). Strict TLS transport (stdlib, lab root CA in
`WAZUH_API_CA_FILE`). The outcome is persisted in `analyst_review.response_execution` (the approval keeps the decision
and `executed: false`); 651/652/100150 are folded into it from any process. Refusals are recorded with their rule.
`SOAR_WEBHOOK_HMAC_V2_REQUIRED` is turned on only after the lab confirms the v2 sender.

### ADR-48 — Agent Core: four role agents on one governed runtime (AGENT-01) · 2026-12-01 · ACCEPTED
**Context:** owner mission 2026-12-01: a role-aware assistant for SOAR Dev, SOC L1, SOC L2 and Admin, backed by real
data, with Four-Eyes and advisory-only behaviour intact. Nothing of the kind existed (only the bounded L1 tool registry).
**Decision:** package `soar/agents/` — `profiles.py` (4 profiles: mission, system instruction, roles, tool allowlist,
context policy, task templates, evaluation criteria, handoff kind/target), `tools.py` (governed read-only tools over the
live stores; each declares its own permission; denial = profile check then permission check; timeout, redaction, size
bound), `analytics.py` (shared deterministic engine: FACT / HYPOTHESIS / GAP findings citing tool refs, confidence capped
at 0.85, unobserved tactics listed as not observed, response plan with rollback), `runtime.py` (resolve agent from the
caller's DB roles + new permission `agent.chat` → deterministic planner → tools → analysis → optional Gemini phrasing via
`model_router` with guards: unknown IP or execution claim → deterministic answer; AI_DEGRADED on 429/503/no key), and
`store.py` (sessions, messages, tool calls, handoffs; migration `f6b2c8d4e0a1`, new head). API
`/api/v1/agent/{profile,chat,sessions,handoffs}` (`soc_dashboard/routes/agent_routes.py`): always authenticated, 20
requests/min per user, sessions private (404 for others), handoffs rebuilt server-side from the persisted answer and
decided only by another person of the target role (API + DB CHECK `ck_soar_agent_handoffs_four_eyes`). Console panel
`soc1-agent.js` (bridge `window.SOC_CONSOLE`). The LLM never selects tools and no agent tool writes or contacts Wazuh.
**Consequences:** `agent.chat` granted to SOAR_DEVELOPER, SOAR_ADMINISTRATOR, SENIOR_SOC_ANALYST, SOC_ANALYST_L1,
SUPER_ADMIN (RBAC-LP-01 test reviewed). New Alembic head → the code-only patch path refuses this release; the VM needs a
full release with `alembic upgrade head` (owner approval, DEPLOYMENT.md). Model id is stored per message, never shown.
**QA addendum (2026-12-01):** independent QA (5 agents) found 34 defects, all fixed: handoff compare-and-set decision,
`UNIQUE(message_id)`, CHECK `ck_soar_agent_handoffs_decider`; knowledge hits are reference context, never facts; DQL
values escaped; secrets redacted before any title/draft/prompt; the migration also creates three model indexes that no
migration had created (IF NOT EXISTS). Entries F-056..F-070 in `docs/quality/FAILURE_KB.md`.

### ADR-49 — Persisted L1 triage review and evidence-grounded L1→L2 handoff (HF-01/03/04) · 2026-12-01 · ACCEPTED
**Context:** Agent Core stored the AI response and handoff, but did not persist an L1 decision independently or require
the alert, recommendation, case and saved AI result to agree before escalation.
**Decision:** reuse `analyst_review_json` and the existing case records; persist one immutable `ACCEPTED`, `MODIFIED`
or `REJECTED` review, with authenticated analyst identity and a hash/reference to the original session message. Matching
retries are idempotent; a conflicting second decision returns a conflict. The triage API rejects client-supplied
identity/privileged fields and validates bounded revisions. Escalation packages are rebuilt server-side from the
persisted recommendation, alert, analysis and review; facts require successful tool evidence references, while
hypotheses and gaps remain separately labelled. Validate the alert/recommendation/case links before persistence.
Related-alert references require same provenance, a bounded time window, incident correlation and at least two
independent shared entity types; a source-IP-only match is not enough. Serialize writes and preserve the triage review
and case link when generic recommendation updates use stale snapshots.
**Consequences:** no table or migration is added. Existing authentication, RBAC, handoff Four-Eyes and database
constraints remain authoritative; recommendations remain advisory (`executed=false`). SQLite hermetic and isolated
PostgreSQL tests pass. No live Gemini, RAG-store, browser or production verification is claimed.

### ADR-50 — Persist handoff state and success audit in one transaction · 2026-12-01 · ACCEPTED
**Context:** handoff state previously committed before its IAM success audit, so an audit failure could return HTTP 500
while leaving an unaudited handoff or decision.
**Decision:** `AgentStore.create_handoff` and `AgentStore.decide_handoff` write the handoff mutation and its
`AGENT_HANDOFF_CREATE` / `AGENT_HANDOFF_DECIDE` success event through the same SQLAlchemy session and commit. Any
audit-write failure rolls back the state mutation; denial audit events remain separate because no state transition
occurs.
**Consequences:** no schema or migration is needed because both records use the same PostgreSQL database/session
factory. This does not make SQLite-backed L1 review persistence atomic with its separate IAM audit transaction.

### ADR-51 — Deliver SQLite L1 review audits through a durable outbox · 2026-12-01 · ACCEPTED
**Context:** the recommendation store and IAM audit store are separate SQLite databases in the hermetic/compatibility
path. A review could commit before the IAM audit transaction failed.
**Decision:** persist the immutable review and a snapshot of its audit event in an outbox table in the same SQLite
transaction. Deliver with the existing IAM audit store using a deterministic event ID, then remove the outbox row only
after the event is confirmed. The Starlette app lifespan runs a bounded retry worker; failed deliveries are logged and
retained for retry. The API returns an error if its required event remains pending. PostgreSQL continues to write the
review and IAM event in one transaction.
**Consequences:** one SQLite outbox table is created by the existing store initializer; no new database or Alembic/
production migration is introduced. Failure/recovery, store re-instantiation, and app lifespan startup are tested.
SQLite cross-database atomicity is still impossible, but a process crash or failed attempt leaves durable retry work;
prolonged IAM unavailability can accumulate pending rows.

### ADR-52 — Shared grounding guard on both Gemini paths (G-1) · 2026-12-01 · ACCEPTED
**Context:** the pipeline AI Analyst authorised any MITRE ID written in any evidence text, including unverified vector
chunks (probe: a chunk mentioning T1021 let Gemini tag a brute-force alert with lateral movement); it had no IP/host/user
check; the Agent Core only blocked new IPs.
**Decision:** `soar/grounding_guard.py` is a security boundary used by both paths. Allowlist = original alert data +
evidence whose `knowledge_class` is verified (operational_log, curated_knowledge, curated_static_mapping) and not
injection-flagged; MITRE IDs come from the alert and Hybrid RAG `supported_mitre_ids` (carried in
`ContextResult.supported_mitre_ids`). Pipeline: list items with unsupported IP/host/user/MITRE claims are removed, scalar
text blanked, observations without a valid evidence reference demoted to inferences; a post-condition re-scan must find
nothing. Agent Core: an ungrounded answer is rejected (`GUARDED`) and the deterministic answer returned. Any guard error
fails closed (pipeline: deterministic result, `ERROR`, `grounding_guard_failed_closed`, mode `ai_guarded`; agent:
`GUARDED`). Metrics per evaluated output: `ungrounded_claims_detected`, `ungrounded_claims_blocked`,
`grounding_guard_triggered`; blocked values only in labelled metadata, never in analyst-facing text.
**Consequences:** no schema change. Known limits: IPv6 not extracted; plain alphabetic hostnames only with a keyword and
delimiter; false positives cause a safe fallback, never an unsafe pass.

### ADR-53 — L2 continuation from an accepted handoff and persisted L2 investigation report (G-3) · 2026-12-01 · ACCEPTED
**Context:** L2 chat accepted only an alert id and L2 results lived only in agent messages (FND-04/FND-08).
**Decision:** `POST /api/v1/agent/chat` accepts `context.handoff_id`; the API verifies the handoff is ACCEPTED, addressed
to soc_l2 and matches the alert, then supplies the persisted L1 package as `analysis.l1_handoff` (kept apart from L2
findings). `POST /api/v1/agent/investigation-reports` (soc_l2 entitlement + `case.update`) builds the report server-side
from the persisted L2 assistant result and appends it to `analyst_review.case_file.investigations` of `CASE-<alert>`
(append-only, report id = uuid5(message id), idempotent, conflicting rewrite = 409; L1 `ai_triage_review` untouched).
PostgreSQL: row lock, case row, `soar_audit_logs` and IAM audit in one transaction. SQLite: audit after commit with a
deterministic id; on failure HTTP 503 and the identical retry completes it. `GET` lists reports for an alert.
**Consequences:** no migration; reports live in the existing JSON case file (the stale-snapshot protection of ADR-49/
QA-02 covers them). Handoff↔case workflow state synchronisation (HF-05) is still not implemented.


**ADR-52 amendment (2026-12-01, from G-4 live run):** a plain word after "user/account" counts as a username claim only
with a delimiter or when it is a commonly invented account name (root, admin, …); names with digits/./_/-/\/@ are always
checked. Outbound pseudonyms `user_1..user_N` produced by `llm_data_policy` for the same prompt are grounded. Reason: the
live run showed 11 of 12 detections were false positives that removed valid analysis text.

### ADR-54 — Agents read the pipeline's fused evidence (G-2) · 2026-12-01 · ACCEPTED
**Decision:** `knowledge.search` takes the alert id; when the recommendation holds a Hybrid RAG result it returns that
fused evidence (evidence_id, origin, knowledge_class, verified flag, provenance, per-retriever status, conflicts) instead
of a separate BM25 search. The L1/L2 analysers keep retrieved knowledge as CONTEXT (never FACT), cite evidence ids, and
turn degraded retrievers, INSUFFICIENT_EVIDENCE and log/knowledge conflicts into GAPs. Without an alert or fusion result
the governed BM25 fallback is used and labelled `governed_bm25`.

### ADR-55 — Handoff state mirrored into the case file (HF-05) · 2026-12-01 · ACCEPTED
**Decision:** each handoff transition (OPEN → AWAITING_L2, ACCEPTED → case IN_PROGRESS / owner L2, RETURNED → case OPEN /
owner L1 with the reason, L2 report → L2_REPORTED) is applied to `analyst_review.case_file` (PostgreSQL: also
`soar_cases.status/owner_label`) idempotently per (handoff, status) under the row lock. The recommendation status and the
approval record are NOT changed (they drive the approval requester); a CLOSED case keeps its status. The handoff decision
is committed and audited first; a failed sync returns `case_sync: PENDING` and every later read of that handoff
(continuation, case view) reconciles. The earlier contract "a handoff decision changes nothing in the recommendation"
now excludes only the case file.

### ADR-56 — Measured evaluation harness for the AI investigation path (G-4) · 2026-12-01 · ACCEPTED
**Decision:** `soar/evaluation/g4.py` runs pipeline stages 2–4 on ten labelled synthetic scenarios for a deterministic
baseline and, on explicit request, live Gemini; metrics: verdict accuracy, unsafe dismissals, abstention
precision/recall, MITRE precision/recall, forbidden MITRE/entities in analyst text, poisoned-document authorisation,
guard detections, grounded-statement ratio, retrieval hit@5, conflicts, latency, tokens. A model answer counts as Gemini
only when the analyst reports `llm_succeeded`. Results in `reports/evaluation/g4/` are per run, not a benchmark.

### ADR-57 — L1 requests, L2 decides; escalation reason kept; L2 inbox; one session per browser tab · 2026-12-01 · ACCEPTED
**Context:** owner review on the VM: L2 did not learn that L1 escalated a case, could not see why, and the L2 screen
offered "Escalate to L2" / "Request approval"; several accounts could not be used side by side in one browser.
**Decision:**
- Escalating needs a reason (≥ 10 chars, HTTP 400 otherwise). Each escalation is appended to
  `analyst_review.escalations[]` (by, user id, time, note, previous status) under the store's row lock; the overwritable
  `decision_note` is no longer the only copy.
- An escalated case belongs to L2: a status change by an account without `approval.approve` is refused (403, checked
  before WF-01); L1 can still add notes. L2 (or the admin) decides the proposal in the investigation view (approve/reject,
  Four-Eyes unchanged) and, when the EDR bridge is live (ADR-47), approval sends the Wazuh active response.
- Agent handoffs publish `handoff-updated` (ids/state only) and keep the L1 note, L1 review decision and the analysis'
  escalation criteria in `case_file.escalation` across transitions.
- The console bell shows "Waiting for L2" (escalated cases + OPEN handoffs, with the reason) from server state.
- TAB-01: the session identity lives in `sessionStorage` (per tab); a tab without its own sign-in goes to
  `/login?fresh=1`; per-tab sign-out revokes that tab's session and removes the shared cookie only if it is that session.
**Consequences:** contract change — escalation without a reason and L1 status changes on escalated cases are refused
(tests updated). Recommendation detail exposes `edr_live_response`. No schema change.

### ADR-58 — Measured MTTA/MTTI and "top attacking IP" in the role agents · 2026-12-01 · ACCEPTED
**Context:** the overview always showed "— (not measured)" (the API returned `mtta`/`mtti` = null by construction) and
the role agents could not answer "which IP attacks the most?"; the assistant button showed only an icon on laptops.
**Decision:** KPI-01 — the stores stamp `analyst_review.timeline.acknowledged_at` (first status leaving NEW) and
`closed_at` (first RESOLVED/DISMISSED) once, under the row lock; `soar/soc_metrics.py` computes MTTA, MTTI, SLA-15m ratio,
alerts waiting and the oldest wait; records changed before the stamps count as `approximate`. ASK-01 — read-only tool
`alert.top_sources` (permission `alert.view`, live-only aware) and a "top attacking IP" task for the L1, L2 and admin
agents; the assistant button keeps its label down to 1100 px.
**Consequences:** no schema change; overview values are measured or explicitly empty, never constants.

### ADR-59 — The L2 decision window starts at the human request; honest approval views · 2026-12-02 · ACCEPTED
**Context:** owner on the VM: L2 approved an escalated case and got HTTP 400 "already in state EXPIRED". The pipeline
creates its proposal with a 30-minute expiry at ingestion; L1 escalated ~1.5 h later, so L2 received a request that could
no longer be decided, while the console still offered "Duyệt ứng phó" and locked the case on it. The bell kept decided
cases, the approvals list put expired proposals first, and the agent missed questions typed without diacritics.
**Decision:** (1) escalating opens the window from the human request: `SOAR_ESCALATION_APPROVAL_TTL_MINUTES`
(default 480 = one shift, bounded 5..1440); a still-open proposal gets the L1 requester and an extended expiry; an
expired one is re-issued as a NEW approval id (`renewed_from`, old record kept in `analyst_review.approval_history`,
audit `renew_expired_approval_on_escalation`). APPROVED/REJECTED are never reopened (APR-01). (2) An escalated case whose
proposal expired is re-sent by the L1 (reason ≥ 10 chars, appended to `escalations` with `re_request: true`); Four-Eyes
is unchanged (requester L1, decider L2). (3) Console reads the effective status everywhere (`aprEff`); the L2 bell lists
only work L2 still owes; the approvals list shows decidable proposals first with proposed / deadline / decided times.
(4) Agent planner folds diacritics (ASK-02); an unrecognised question says so and suggests questions.
**Consequences:** new env variable (documented in `.env.example`); no schema change (new approval rows use the existing
`soar_approvals` table, verified on PostgreSQL 18). The pipeline's own 30-minute proposal is unchanged.

### ADR-60 — Pinned exception to the RFC 5280 strict profile for the lab's Wazuh root CA · 2026-12-02 · ACCEPTED (owner)
**Context:** the Manager API (55000) certificate is valid for `<wazuh-tailnet-fqdn>` and chains to the lab root CA
(wazuh-certs-tool; SHA-256 fingerprint `1C:48:2D:F7:…:B9:65`, verified with the partner out of band). That root has
`BasicConstraints CA:TRUE` but no Key Usage; SOAR's strict profile (`VERIFY_X509_STRICT`, ADR-31) refuses it ("CA cert
does not include key usage extension"), while openssl's default verification accepts the chain. Re-issuing the lab PKI
(API, Indexer, Dashboard, Filebeat) just before the defence was judged riskier.
**Decision (owner):** `soar/edr/live_bridge.py` (`api_tls_context`): default unchanged (strict). Only when
`WAZUH_API_CA_PIN_SHA256` is set AND equals the SHA-256 of the single certificate in `WAZUH_API_CA_FILE` (no key, no
bundle) the strict *profile* flag is cleared for the Manager API context. Still enforced: CERT_REQUIRED, chain to that
pinned root only (no partial chain), signatures, validity, hostname, TLS ≥ 1.2. A malformed or mismatching pin refuses the
connection. The Indexer client keeps the strict profile (pull still BLOCKED; same decision can be applied there later).
**Consequences:** new env variable; real-TLS tests (`tests/test_adr60_wazuh_api_pinned_ca.py`, mutation-checked).
Recommended follow-up for the lab after the defence: re-issue the root CA with `keyUsage=critical,keyCertSign,cRLSign`
and remove the pin.


### ADR-61 — Agent intent learned from the system's data; domain answers from Hybrid RAG + MITRE/Neo4j · 2026-12-03 · ACCEPTED (owner)
**Context:** the owner rejected recognising questions with added sample questions ("đừng thêm câu mẫu, dựa vào dữ liệu,
tri thức, LLM, Neo4j, Chroma"). The ADR-48 planner matched hand-written keyword phrases; a question worded differently, or
a domain question ("sql injection là gì"), fell to the default task. Gemini on the Free Tier key cannot be fine-tuned.
**Decision:** (1) `soar/agents/intent.py`: each profile trains, at first use, a pure-Python TF-IDF retrieval classifier
(diacritic-folded words, bigrams, character n-grams for long words; time windows removed as arguments) from task
metadata, the descriptions of the governed tools each task runs, and — for tasks marked `knowledge` — every chunk of the
governed Hybrid RAG corpus (WAF playbooks, curated knowledge, RELEASED imports, ChromaDB chunks) plus the SKG MITRE
mapping. Retrained when the corpus index changes. Sample questions (`examples`) are never training data; the examples
added on 2026-12-02 were removed and the "not understood" hint lists the agent's tasks instead. (2) Below HIGH confidence
(`INTENT_CONFIDENT_SCORE` 0.30 / margin 0.10) the runtime asks Gemini to choose ONE of the profile's task ids (enum
schema, question delimited as untrusted); an unknown or foreign id is ignored, 429/503 keeps the model's plan
(AI_DEGRADED). The LLM still never chooses a tool and every tool still checks the caller's permission. (3) New L1/L2 task
`knowledge`: `knowledge.search` with the question itself + `mitre.lookup` (technique typed, named as an attack in the SKG
mapping, or cited by the retrieved passages); `mitre.lookup` adds the live Neo4j SKG (technique, tactics, Security-Datasets
scenarios; READ session, fixed Cypher) only when the deployment enables the live graph. Answers cite `[K#]` passages with
source, class and verified/unverified; Gemini phrasing is told to use only those passages and stays under the G-1 guard.
**Consequences:** no new dependency, no schema/env change. Evaluation (held-out, 30 questions in the tests, 50 + 18
off-topic in the lead's scratch set): all routed correctly; off-topic ≤ 0.135 vs weakest genuine 0.15 — thin, which is
why every non-HIGH question also goes to Gemini. Known limit: a single shared word can still mislead the model
("kể chuyện" ~ "chuyển L2"). Response field `task.route` shows how the question was understood.

## ADR-62 — No exposed citations; L2 EDR preflight/status; admin manages every role (2026-12-03)
**Context:** owner rules after ADR-61: (1) the assistant must not expose citations; (2) L2 operations on EDR must be
improved; (3) the administrator adds, locks and deletes accounts of every other role; (4) this is the final update for
connection and handover.
**Decision:**
- CITE-01: answers carry no `[F#]/[K#]/[E#]` markers, no document titles/ids or source names and no verbatim chunks.
  The deterministic knowledge answer is prose built from the explanatory sections of the governed passages (procedural
  playbook sections are skipped); Gemini is told not to cite and any marker it still writes is stripped
  (`strip_citations`). The API returns `analysis.knowledge_summary` (counts) instead of `knowledge`/`knowledge_context`,
  also when a session is re-opened; full provenance stays server-side (stored message, tool-call log, audit). The
  investigation view's "Evidence provenance" panel (alert evidence, not assistant citations) is unchanged.
- EDR-L2-01: `GET /api/v1/recommendations/{id}` adds `edr_preflight` for roles holding `approval.approve` — what
  approving this BLOCK does, computed by `live_bridge.preflight` with the execution's own rules (scope, protected
  target, block in force, live switch); no Wazuh call. A real block asks an explicit confirmation naming IP/agent/rule.
  `GET /api/v1/edr/status[?probe=1]` (`response.approve`, as the approval decision): switches, scope, count (never the list) of never-block
  ranges, recent executions; `probe` = read-only Manager API health + in-scope agents, no error detail returned.
- ADM-01: a lock set by the administrator (`status=LOCKED`, `locked_until` NULL) is permanent until an unlock by
  another person; locking revokes the account's sessions at once; the console has Lock / Unlock / Enable per row and
  the edit dialog keeps LOCKED. Previously a manual LOCKED was auto-cleared at the next login (security defect).
**Consequences:** no schema, env or dependency change (code-only patch). Early manual unblock is still not offered:
the Wazuh `firewall-drop` removes the block itself after `SOAR_EDR_BLOCK_TTL_S`.

## ADR-63 — EDR execution scope widened to every lab detection rule (2026-12-04, owner)
**Context:** live blocking was ON for S4 (100120) and S7 (100301) only; the owner approved an S2 (100103) case and SOAR
refused it by scope. Owner: "thêm hết vào đi để chặn".
**Decision:** `SOAR_EDR_RULE_IDS` on the VM lists every rule of `playbooks/lab/detection_catalog.yaml` (100101, 100103,
100110, 100120, 100201–100206, 100301, 100304, 100305). Set in `.env` by the owner (not in git). All other guards are
unchanged: Four-Eyes with a human requester, agent scope `SOAR_EDR_AGENTS` (web01, dc01 — alerts of fw01/wazuh01 are
still refused), never-block/internal ranges, one block per IP per agent per TTL (15 min, then Wazuh removes it).
**Consequences:** S1/S2/S4 from kali on web01 can now be blocked, which also stops the attacker for the following lab
scenarios for 15 min — the lab partner is told before a rehearsal. Rollback: restore `.env.bak.rules`.

## ADR-64 — Graduation submission package outside the canonical set (2026-12-04, owner)
**Context:** the owner asked for a final release with a complete graduation package (system report, defence script, Q&A,
installation guide, acceptance matrix, release report, four Word files). ADR-41 keeps one canonical documentation set.
**Decision:** the package is a dated snapshot, not canonical documentation: `docs/FINAL_GRADUATION_REPORT.md`,
`docs/DEFENSE_DEMO_SCRIPT.md`, `docs/DEFENSE_QA.md`, `docs/FINAL_ACCEPTANCE_MATRIX.md`, `docs/DEPLOYMENT_RUNBOOK.md`,
`docs/FINAL_RELEASE_REPORT.md` and `docs/final_submission/` (DOCX built by `docs/final_submission/tools/build_docx.py` from
those Markdown files; Mermaid rendered by `render_mermaid.py`; Word fields by `update_fields.ps1`). When they disagree with
STATE/ARCHITECTURE/code, the canonical documents and the code win (CLAUDE.md §2). Network identifiers stay placeholders;
screenshots come from the isolated demo environment and are labelled as such.

## ADR-65 — SKG = full MITRE ATT&CK Enterprise v20.1 from STIX; Neo4j TLS never downgraded (2026-12-04, owner)
**Context:** Aura held 221 nodes / 325 relationships: only the techniques used by Security-Datasets scenarios, with
placeholder titles ("ATT&CK Technique Txxxx") and no descriptions, plus 12 tactic edges those scenarios assigned in their
own context (e.g. T1047 → Lateral Movement) that the retriever stated as "MITRE ATT&CK" facts. While loading, the Neo4j
clients were found to retry with `neo4j+ssc://` (no certificate verification) on any TLS error. Owner: "tối ưu với đồ án
bảo vệ thì nên làm".
**Decision:** `scripts/ingest_attack_stix.py` loads the official bundle (`mitre-attack/attack-stix-data`,
`enterprise-attack-20.1.json`, sha256 `539a843a…10b5`): 15 tactics, 706 techniques/sub-techniques with real name and
cleaned description, 44 mitigations, 178 groups, 842 software; `HAS_TACTIC`, `SUBTECHNIQUE_OF`, `MITIGATES`,
`USES_TECHNIQUE`, `USES_SOFTWARE`; revoked IDs already in the graph get their real name, `attack_status` and
`REVOKED_BY`; tactic edges of active techniques that ATT&CK does not have are deleted. Every node carries `source`,
`attack_version`, `stix_id`. Dry-run by default; writing needs `--apply --confirm-live-neo4j` and exports a JSON backup
first. The retriever reads the asked technique and its parent only (no sibling sub-techniques), exact match first, and
adds the ATT&CK description and up to 3 mitigations once per technique. `soar/neo4j_tls.py` replaces the `+ssc` retry:
on a certificate error it retries with `TrustCustomCAs(certifi)` (still encrypted and verified); `+ssc` URIs are refused.
ATT&CK v20 renamed TA0005 to "Stealth" and added TA0112 "Defense Impairment"; both map to the Defense Evasion step in
incident correlation.
**Alternatives:** keep the scenario subset (rejected: placeholder titles, wrong tactic claims); add campaigns, detection
strategies and analytics (deferred: not read by any code path yet).
**Consequences:** 1,939 nodes / 20,670 relationships (≈1 % / 5 % of the AuraDB Free limits). Aura is shared with the VM:
until the VM runs this code, its old query (`STARTS WITH` + unordered `LIMIT 5`) can return sibling sub-techniques.
Rollback: re-create the graph from `D:/soar-backups/neo4j/neo4j-before-attack-stix-20261203T204410Z.json`.

## ADR-66 — Knowledge channel optimisation: ATT&CK in BM25, anchored licensing, measured on holdout (2026-12-04, owner)
**Context:** owner: "tối ưu hết đi" (Neo4j, Chroma, BM25). Measured first (`scripts/evaluate_knowledge_context.py`,
80 independent + 51 real lab alerts, thresholds chosen on dev/val only). Before (commit `0b5dc9f`): the BM25 corpus had
182 chunks (WAF playbooks, 18 curated, 24 Chroma); lab playbooks and ATT&CK were absent; alerts the classifier did not
recognise got no query; dict alerts were read as empty (`getattr` on a dict) so a level-10 alert with MITRE fell into
"routine background telemetry"; any curated chunk hit licensed every MITRE ID it mentioned (a BITS-jobs alert was
licensed T1059.004 by a WAF command-injection playbook). The VM has no outbound DNS, so the semantic Chroma path and Aura
never run there: BM25 is the production path. Chroma holds 24 chunks (no duplicates); nothing to tune in it.
**Decision:** (1) corpus adds `playbooks/lab` (with catalog MITRE/summary) and a compact ATT&CK v20.1 reference
(`soar/knowledge_data/attack_enterprise_v20.1.jsonl`, 706 techniques, generated by `ingest_attack_stix.py
--export-reference`, ships with the code-only patch; revoked IDs listed under their replacement); exact-content duplicates
dropped. (2) BM25 with an inverted index, k1 = 1.2, English/Vietnamese stopwords, `Txxxx.yyy` also indexed as `Txxxx`.
(3) Queries carry the alert's rule description, groups, process and command line in every class; dict and object alerts
are read the same way; an alert with MITRE IDs is never the "benign" class. (4) Unclassified alerts are queried with a
stricter BM25 threshold (12.0, chosen on tune splits). (5) ATT&CK chunks are returned only when they match the alert's
anchor (alert MITRE, classifier mapping, graph): the same ID, its parent, or a child of an anchored parent — never a
sibling, never without an anchor; such a chunk carries only its own ID as an entity. (6) In fusion, a retrieved chunk
(vector/BM25) licenses a MITRE ID only if that ID or its parent is anchored (F-086).
**Results (test splits, as received / label-blind):** knowledge hit@5 independent 0.29 → 1.00 / 0.17 → 0.50; real lab
0.30 → 1.00 / 0.30 → 0.30; hit@1 independent 0.25 → 0.96; retrieval-induced unsupported licensing 7.5 % / 61.5 % → 0 %;
benign alerts receiving technique context 6.25 % (independent test). 4N.32 ranking metric unchanged for Recall@1, MRR
and false attribution; exact-ID Precision@3 on holdout 0.90 → 0.57 (family-level 0.96 → 0.90) because parent-technique
context is now ranked; accepted. Latency p95 < 3 ms per alert. Evidence: `data/evaluation/knowledge_context_eval_rag_opt01.json`.
**Alternatives:** re-embedding ATT&CK into Chroma (rejected: needs Gemini quota, writes the real Chroma store, and the
VM cannot embed queries); returning ATT&CK for unanchored alerts (rejected: benign-alert noise 6 % → 75 %).
**Consequences:** label-blind recall stays limited by the classifier — retrieval no longer guesses techniques. The VM needs
the code-only patch (SKG-02 also covers this).

## ADR-67 — L2 deep investigation trace; one-off scripts and stray files removed (2026-12-07, owner)
**Context:** owner: "kiểm thử dự án, loại bỏ các file code không cần thiết, sửa code nếu cần, giữ nguyên logic, cải thiện
AI agent, phát triển truy vết với điều tra sâu". The L2 agent saw one hop only: `alert.related` (same IP/host/rule) and
`incident.correlate` (union-find components). It could not answer "where did the attacker go": an entity found on a
related alert (a user on the web host) was never followed to the alerts it appears in elsewhere.
**Decision:** (1) New read-only tool `investigation.trace` (permission `investigation.execute`, L2 profile only):
breadth-first pivot over persisted alerts from the selected alert's `src_ip`/`host`/`user`, 1–3 hops (default 2),
±1–168 h (default 72), at most 150 alerts and 2,000 scanned. Each reached alert records the entity it was reached
through, the alert that discovered it and `link_strength` (strong = shares ≥ 2 entity types with what was already traced,
weak = 1). An entity seen in more than 25 alerts is a hub: listed, never pivoted through (a busy WAF host must not pull
the whole store in). Output: pivots, timeline, kill chain (only tactics the detections reported, ordered by first
seen), affected hosts, earliest alert and span, open/dismissed counts, DQL follow-up queries for each newly found entity
(analyst runs them; the agent never queries Wazuh), limitations. (2) New L2 task `trace` ("Truy vết điều tra sâu"):
links, chain and hosts are FACTs; "multi-stage attack", "spread to other hosts" and "same incident over a weak link" are
HYPOTHESES; a multi-host trace without a Lateral Movement detection says so instead of claiming movement. Recommendations
keep `executed: false`; containment only through Four-Eyes. Console: "Truy vết sâu" section and follow-up chip.
(3) Removed tracked files that are not part of the product and broke project rules: `deploy_to_vm.bat` (DEPLOYMENT.md
already forbade it), three root `COPILOT_*` reports (ADR-41: one documentation set; they stay in git history), and 12
one-off mission scripts with no reference anywhere, nine of which opened the `.env` database or Neo4j without the
`ephemeral` guard (`check_nodes`, `extract_ids`, `inspect_cols`, `inspect_soc1_structure`, `update_db_model_to_25`,
`inspect_remaining_live`, `inspect_provenance_mission4n24a_2`, `audit_mission_4n14_status`,
`remediate_gemini_model_settings`, `remediate_data_provenance_mission4n24a_2`, `verify_ui_dom_structure`,
`inspect_demo_alerts`). Runtime modules were all referenced and kept; `graph_rag.py` is used by the pipeline;
the legacy Streamlit entry points (`app.py`, `soc_ui.py`, `base_rag.py`, `ingest_log_chroma.py`) are covered by tests and
kept. `datatest.zip` is the provenance source of `data/evaluation/real_alert_dataset_4n33.jsonl` and kept.
**Alternatives:** extending `incident.correlate` (rejected: changes the correlation contract the handoff and HF-04-CORR
rules rely on); pivoting through every entity (rejected: one shared WAF host links hundreds of unrelated alerts).
**Consequences:** no schema, API or permission-catalog change; code-only patch path. Real Gemini phrasing of the trace
answer is NOT VERIFIED (tests run with `SOAR_AGENT_LLM_ENABLED=false`); browser rendering of the new section NOT VERIFIED.

## ADR-68 — Worker processing deadline: a hung handler never blocks the ingest queue (2026-12-07, owner)
**Context:** AR S4 retest on the VM (2026-12-07): the three alerts were accepted (202, durable, distinct `ingress_id`,
pairs verified in `soar_ingest_queue`) but stayed QUEUED with attempts 0 behind one item that was PROCESSING for 11+
minutes; the heartbeat kept extending its lease, so neither this worker nor a recovery could move on (F-091).
**Decision:** `SoarEventWorker` runs `process_raw_alert` in a daemon thread and waits at most
`SOAR_WORKER_MAX_PROCESSING_SECONDS` (new env variable, default 300, floor 10; observed normal processing is seconds,
≈ 12.5 s worst case under the 616-alert burst). Past it: heartbeat stopped, item marked FAILED with
`PROCESSING_TIMEOUT` through the fenced `mark_failed` (retry after one full deadline so a late abandoned run does not race
the retry; DEAD_LETTER after `max_attempts`), `timeout_count` / `abandoned_threads_alive` in the worker stats, next item
claimed. An abandoned run's result is discarded (it never touches the queue row); if it persisted a recommendation
before the retry, the retry dedups on the fingerprint (F-028 rule unchanged).
**Alternatives:** killing the hung call (rejected: Python threads cannot be killed safely; a process-per-item worker is a
larger change); only shortening the lease (rejected: the heartbeat renews it regardless).
**Consequences:** code-only patch (no schema/requirements change); `.env` needs no change (default applies). The hung call
itself is NOT identified yet: needs `journalctl -u soar-worker` around 15:54–16:06 (+07) on 2026-12-07. A permanently
hanging dependency now produces timeouts + DLQ entries instead of a frozen queue — visible in `pipeline.status`.

## ADR-69 — Queue health with head-of-line detection, multi-process worker, investigate reads the trace (2026-12-07, owner)
**Context:** owner: "cải thiện agent đi, vì đây là trọng tâm của dự án … và hàng đợi xử lý nữa". During the AR S4
retest the admin agent and `/api/v1/system/health` would only have said "backlog": the existing rule called a queue
stalled only when nothing was in flight, while the real failure was one in-flight item blocking six (F-091). One worker
process also bounds a burst of hundreds of alerts to one alert at a time.
**Decision:** (1) QH-01: `soar.durable_queue.assess_queue_health` is the single classification used by `/health`, the
admin agent (`system.health`) and the SOAR Dev agent (`pipeline.status`): `stalled_suspected` (pending, oldest ≥ 600 s,
nothing in flight — unchanged), new `head_blocked` (pending, oldest ≥ 300 s, items in flight, nothing finished in the last
300 s), `backlog` (oldest ≥ 120 s — unchanged), `ok`. `get_metrics()` adds `processed_last_window` (PROCESSED/DUPLICATE
rows updated in the last 300 s); metrics without it are classified as before. The agents report the verdict as a FACT
with the operator action. (2) QW-02: `SOAR_WORKER_PROCESSES` (1..8, default 1 = unchanged): the worker CLI supervises N
child workers (`--worker-id <base>-<i>`), restarts a child that exits (5 s pause) and forwards SIGTERM/SIGINT. Processes,
not threads: the orchestrator keeps per-process state; concurrent workers are the model the queue already guarantees
(SKIP LOCKED, fencing tokens, unique fingerprint). (3) TRACE-02: the L2 `investigate` task also runs
`investigation.trace` and reports only what the 30-min incident correlation misses — hosts reached beyond the incident
and the earliest linked alert; an isolated alert gets no extra text.
**Alternatives:** worker threads (rejected: orchestrator/AI single-flight state is per process); a claim-time column for
an exact in-flight age (rejected: schema change, needs a full release).
**Consequences:** code-only patch; no `.env` change needed (defaults keep current behaviour). Raising
`SOAR_WORKER_PROCESSES` on the VM is an owner decision and multiplies outbound calls (Gemini quota, Wazuh API).

## ADR-70 — Measured pipeline optimisation after the live S7/S8 run: warm-up, Gemini cooldown, lab-contract anchors, acceptance report (2026-12-07, owner)
**Context:** live S7/S8 run on the VM (2026-12-07 18:31–18:33, 3 alerts, all PROCESSED at attempt 1). Stored stage
timings showed: the first alert after a worker restart spent 10.8 s in INGESTION and 8.2 s in GRAPH_ENRICHMENT (the next
ones < 4 s and ~10 ms); Google answered 503 to 4 of 5 Gemini calls and every alert called the failing primary again; the
lab rules 100304/100305 carry no `rule.mitre`, so the graph channel returned NOT_FOUND and both S8 alerts ended
INSUFFICIENT_EVIDENCE; collecting the acceptance figures needed hand-written SQL on the VM. Owner: optimise the queue
and agent knowledge, make the figures easy to accept, remove what is not needed, deploy on both sides.
**Decision:** (1) WARM-01: `SOAROrchestrator.warm_up()` builds the BM25 index, imports the entity/LLM modules and (live
enrichment only) opens the verified Neo4j drivers; the worker runs it once before the first claim. Every step is
independent and never raises; `SOAR_WORKER_WARMUP=0` disables it. (2) GEM-CD-01: `ModelRouter` skips a model that
answered 503/timeout for `SOAR_GEMINI_UNAVAILABLE_COOLDOWN_SECONDS` (default 30, 0 = off): the next alert goes straight
to the verified fallback, or degrades to AI_DEGRADED at once when both cool down. 429 starts no cooldown (unchanged
quota rule); a success clears it; the skipped attempt is recorded (`skipped: cooldown`). (3) KB-LAB-01: when Wazuh
tagged no MITRE ID, the partner contract's IDs (`detection_catalog.yaml`, ADR-42) are retrieval anchors for the graph
query, the BM25 query (+ playbook id) and MITRE licensing; they are stored as `contract_mitre_ids`, never as
`alert_mitre_ids` (observed telemetry). (4) REPORT-01: `soar report pipeline --since … [--format table|json|csv]`
prints the event→ingress pairing, queue status/attempts, end-to-end and per-stage times, triage, knowledge status,
Gemini outcome and approval state, plus a summary (p50/p95/max, stuck > 2 min, DLQ, degraded AI, executed actions).
(5) CLEAN-02: 481 unused imports removed (ruff F401); 8 imports another module re-uses are kept with `noqa`.
**Alternatives:** keep calling the primary on every alert (rejected: measured 1–5 s lost per alert during an outage);
teach `classify_alert` the lab rules (rejected: changes WAF playbook mapping for every alert; the contract already
applies after retrieval); let the agent write knowledge (rejected by the owner 2026-12-07: knowledge is added by the
lead through the governed pipeline, agents stay read-only).
**Consequences:** two new optional env variables (defaults safe, `.env` needs no change). The VM needs a FULL release
(HEALTH-01 changed `requirements.txt`: `langchain-chroma` is missing on the VM, which is why `vector_rag` was DEGRADED on
every alert). `SOAR_WORKER_PROCESSES=2` on the VM is chosen by the owner's standing authorisation: worker RSS 265 MB,
1.36 GB available, Gemini concurrency still bounded by `SOAR_GEMINI_MAX_CONCURRENCY` per process.

## ADR-71 — SQL injection rule from live payloads, L2 reasoning, standard deep-investigation procedures scored ≥ 9/10 (2026-12-07, owner)
**Context:** live web01 alerts (2026-12-07 16:32–16:37): Wazuh rule 31151 ("multiple 400 errors", groups web_scan/recon)
carrying sqlmap payloads was triaged as reconnaissance (WAF-008) because the SQLi keywords were matched on the
percent-encoded URL; the stored `attack_type` was Gemini's free text (`sql_injection`, `sql_injection_scan`, …). On a
live S8 alert the L2 assistant mixed English, repeated gaps and gave no concrete next step (AGENT-02, another session).
Both agents ended with generic advice ("kiểm tra trên Wazuh…"). Owner: "đảm bảo agent được cải thiện đưa ra kiến nghị
điều tra sâu, … các nghiệp vụ phải chuẩn hoá chấm điểm đạt 9.0 / 10".
**Decision:** (1) SQLI-02: `sqli_payload_signature` decodes the URL twice and matches SQL syntax in the query string only
(tautology, UNION, CASE subquery, time/error based, stacked, comment terminator, schema probe); a match is a strong
`request_payload` signal ahead of the rule groups (the overridden recon group stays in `conflicts`). The stored
`attack_type` is the lab contract label, then the classifier's canonical name (`ATTACK_DISPLAY_NAME`), and only then the
model's label. (2) AGENT-02: detection facts (actor/object/member, contract techniques as HYPOTHESIS only), Vietnamese
limitations, gaps listed once, answer split into Sự thật / Giả thuyết / Bước tiếp theo. (3) AGENT-03:
`soar/agents/investigation.py` holds one standard procedure per attack class (sqli, web_attack, web_scan, web_bruteforce,
ad_bruteforce, host_bruteforce, account_created, priv_group_change, port_scan, zone_violation, waf_block, generic). Each
step = what to check, why, the Wazuh query pre-filled with the alert's IP/host/actor/member, the time window around the
alert, the evidence to collect, and the decision rule. L1 gets the first two checks and puts the full plan in the L2
escalation package; every L2 task with an alert (investigate, trace = "điều tra sâu", hunt, response plan) carries the
full plan; the console shows it with copyable queries. Recommendations from the plan are read-only checks; containment
stays `requires_approval: true`, `executed: false`. Unknown entities are reported as missing, never filled in.
(4) `soar/agents/quality.py`: an eight-criterion rubric (grounding 15, separation 10, depth 20, scenario 20,
governance 15, gaps 5, language 10, escalation 5) computed from the answer only, no model judging.
**Evidence:** `tests/test_agent03_investigation_quality.py` runs S1, S2, S4–S8, 31151 sqlmap, 31151 Hydra and 5710 SSH
through the hermetic pipeline, L1 triage + L2 deep investigation (22 answers): 9.85/10 overall (L1 9.93, L2 9.77, lowest
answer 9.5); the same rubric with the procedures removed scores 5.96. The rubric is ours (self-assessment), so the test
also checks the structural rules directly (read-only steps, Four-Eyes containment, no invented entities).
**Alternatives:** let Gemini write the investigation steps (rejected: not reproducible, can invent Event IDs and
entities); a free-text checklist per playbook YAML (rejected: no entity pre-filling, not testable per scenario).
**Consequences:** code-only; no schema, env or contract change. The quality suite is a regression guard: a procedure
change that drops below 9.0 overall or 8.0 for one answer fails CI.

## ADR-72 — Block first, investigate after, from HIGH severity up (2026-12-07, owner, live S4 run)
**Context:** live S4 run (2026-12-07 21:06–21:30 +07): of ~100 alerts from the attacker only rule 100120 proposed BLOCK;
the Hydra rule 31151 (HIGH) and the WAF companions proposed INVESTIGATE/MONITOR, so the owner approved INVESTIGATE
proposals three times expecting a block, and the console said "EDR thực thi thật: duyệt sẽ gửi lệnh…" on those too.
Owner: "tất cả mức độ high trở lên đều được chặn hết kể cả khuyến nghị của ai là giám sát hay điều tra đều có thể chặn
trước rồi điều tra sau".
**Decision:** `SOAR_BLOCK_MIN_SEVERITY=HIGH|CRITICAL` (unset = off, previous behaviour). From that severity up, an alert
whose source IP is blockable (`protected_reason` is None: valid, not `SOAR_EDR_NEVER_BLOCK`, not `SOAR_INTERNAL_CIDRS`)
gets a BLOCK proposal of that IP even when the contract/AI said MONITOR or INVESTIGATE; the reason starts with "Chặn
trước, điều tra sau". The EDR gateway accepts such a case although its rule is outside `SOAR_EDR_RULE_IDS`. Unchanged:
the agent scope (`SOAR_EDR_AGENTS`), Four-Eyes (a human requester — L1 escalation — and a different approver), the
900 s AR timeout, `executed: false` until the gateway runs it. The console now states on a non-BLOCK proposal that
approving sends no block.
**Alternatives:** let an approved INVESTIGATE execute a block (rejected: the approver would not know they block);
widen `SOAR_EDR_RULE_IDS` by hand per rule (rejected: does not change the proposal, misses new rules).
**Consequences:** more BLOCK proposals during an attack (one per HIGH alert of the source); the investigation plan of
AGENT-03 still follows the block. Tests: `tests/test_block_first01_policy.py` (8).

## ADR-73 — Every role can ask its assistant about the alert on screen; admin agent reads alert context (2026-12-08, owner)
**Context:** owner: "thêm vào tất cả các vai trò 1 nút truy vấn với Agent, thì sẽ chọn được alert nào được chọn làm
ngữ cảnh". The L1/L2 assistants used an alert only through the Actions shortcuts or the last pick; the administrator's
assistant (ADR-48/ADR-38) had `context_policy.alerts = False` and silently dropped the alert id, so the same button would
have answered without the alert. The owner chose to open read-only alert context to the admin agent.
**Decision:** a "Hỏi trợ lý về alert này" button in the analyst actions of every workspace, shown only when `/auth/me`
grants `agent.chat` and `alert.view`; it opens the role's assistant bound to that alert (a conversation about another
alert is kept in Lịch sử) and sends nothing. The admin profile gets `alerts: True`, the read-only tools `alert.get`,
`alert.related`, `knowledge.search` and the task `alert_review` (L1 triage evidence rules, no handoff draft). Each tool
keeps its own permission check: SUPER_ADMIN reads the alert, SOAR_ADMINISTRATOR (no `alert.view`) is refused
(`AGENT_TOOL_DENIED`, `INSUFFICIENT_DATA`). A governance question with an alert in context still runs its governance task.
**Alternatives:** keep the admin agent alert-blind and explain on click (rejected by the owner); give SOAR_ADMINISTRATOR
`alert.view` (rejected: widens the role, ADR-38 — not needed for SUPER_ADMIN).
**Consequences:** code-only; no schema, env or API contract change; executed stays false and the admin agent cannot
send an escalation. Tests: `tests/test_adr73_admin_alert_context.py`, `tests/test_ask_agent01_button.py`,
`tests/test_agent_core.py` (policy assertions updated); browser `D:/soar-tools/qa_ui/ask_agent_btn_v1.py`.
