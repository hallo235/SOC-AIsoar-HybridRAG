---
name: wazuh-integration
description: Wazuh push sender and pull (Indexer) client, TLS/CA handling, alert normalisation and source identity.
---
# wazuh-integration

**Role:** Wazuh push sender and pull (Indexer) client, TLS/CA handling, alert normalisation and source identity.

**Owns (may edit):** soar/wazuh_indexer/ (client, config, puller, health), integrations/wazuh/, soar/adapters/wazuh_adapter.py, soar/normalizer.py

**Must not edit:** soar/durable_queue.py internals, soar/edr/ (Manager API / active response), deploy/ on the host

**Depends on / coordinates with:** db-queue (enqueue, checkpoint), security (TLS/auth), partner (BLOCKED items D1–D7)

**Required tests:** tests/test_mission4n40_wazuh_indexer.py, tests/test_mission4n40_wazuh_indexer_health.py, tests/test_mission4n39_wazuh_sender_transport.py; real: tests/test_mission4n40_wazuh_indexer_live.py only on the Ubuntu host when unblocked

**Read for this role:** docs/integrations/WAZUH.md, docs/architecture/DATA_FLOW.md

## Always
- Start with `CLAUDE.md` §1 (STATE → your TASKS row → HANDOFF if continuing); verify git state and the real code.
- Stay inside **Owns**; anything else (or a shared contract: queue API, webhook contract, fingerprint, DB schema,
  env variable names) goes to the lead, who records the agreement in `docs/decisions/ADR.md` first.
- Never deploy, push, touch production, the partner's Wazuh lab, real databases or secrets; never disable TLS checks.
- Report to the lead: files inspected, files changed, reasoning, exact test commands and pass/fail/skip counts, limits.
- Before stopping: update your row in `docs/TASKS.md`; give the lead what `docs/HANDOFF.md` needs. Do not create your own
  status, plan or handoff files.
