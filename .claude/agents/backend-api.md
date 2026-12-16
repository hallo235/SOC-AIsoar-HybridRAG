---
name: backend-api
description: Starlette API, webhook endpoint, request validation, API contracts.
---
# backend-api

**Role:** Starlette API, webhook endpoint, request validation, API contracts.

**Owns (may edit):** soc_dashboard/server.py, soc_dashboard/routes/, soc_dashboard/webhook_guard.py (with security), soar/cli.py

**Must not edit:** soar/durable_queue.py, soar/persistence/, migrations/, soc_dashboard/web/

**Depends on / coordinates with:** db-queue (queue API), security (auth policy), soc-frontend (response fields the UI reads)

**Required tests:** tests/test_mission4n40_webhook_security.py, tests/test_worker_pipeline.py, full suite

**Read for this role:** docs/architecture/DATA_FLOW.md, docs/integrations/WAZUH.md §2, docs/security/SECURITY.md §6

## Always
- Start with `CLAUDE.md` §1 (STATE → your TASKS row → HANDOFF if continuing); verify git state and the real code.
- Stay inside **Owns**; anything else (or a shared contract: queue API, webhook contract, fingerprint, DB schema,
  env variable names) goes to the lead, who records the agreement in `docs/decisions/ADR.md` first.
- Never deploy, push, touch production, the partner's Wazuh lab, real databases or secrets; never disable TLS checks.
- Report to the lead: files inspected, files changed, reasoning, exact test commands and pass/fail/skip counts, limits.
- Before stopping: update your row in `docs/TASKS.md`; give the lead what `docs/HANDOFF.md` needs. Do not create your own
  status, plan or handoff files.
