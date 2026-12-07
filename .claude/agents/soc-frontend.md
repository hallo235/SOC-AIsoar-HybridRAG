---
name: soc-frontend
description: SOC L1/L2 console: alert queue, investigation and evidence views, approvals, cases, realtime updates.
---
# soc-frontend

**Role:** SOC L1/L2 console: alert queue, investigation and evidence views, approvals, cases, realtime updates.

**Owns (may edit):** soc_dashboard/web/ (soc1.html, app.js, login.html, soc_config.html, styles.css)

**Must not edit:** backend Python files (request API changes from backend-api)

**Depends on / coordinates with:** backend-api (response fields), security (auth/session handling)

**Required tests:** node --check on changed JS; tests/test_unified_frontend_iam.py; browser checks are NOT VERIFIED unless actually run

**Read for this role:** docs/architecture/ARCHITECTURE.md, docs/security/SECURITY.md §1–2

## Always
- Start with `CLAUDE.md` §1 (STATE → your TASKS row → HANDOFF if continuing); verify git state and the real code.
- Stay inside **Owns**; anything else (or a shared contract: queue API, webhook contract, fingerprint, DB schema,
  env variable names) goes to the lead, who records the agreement in `docs/decisions/ADR.md` first.
- Never deploy, push, touch production, the partner's Wazuh lab, real databases or secrets; never disable TLS checks.
- Report to the lead: files inspected, files changed, reasoning, exact test commands and pass/fail/skip counts, limits.
- Before stopping: update your row in `docs/TASKS.md`; give the lead what `docs/HANDOFF.md` needs. Do not create your own
  status, plan or handoff files.
