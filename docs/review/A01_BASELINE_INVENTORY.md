# A-01 baseline inventory — runtime files outside git

**Generated:** 2026-11-28 by the lead agent (W-07) from `git status --porcelain --untracked-files=all` on branch `docs/documentation-consolidation` @ `8eacc1f` and a static AST import closure of the runtime entry points (`soc_dashboard/server.py`, `soar/worker.py`, `soar/wazuh_indexer/puller.py`, `soar/cli.py`, `soar/__main__.py`, `soar/iam/cli.py`, `migrations/env.py`, all migrations, `alembic.ini`, `requirements.txt`). **Status: INVENTORY ONLY — nothing was staged or committed; owner decision A-01.**

Columns: *Runtime* = in the import closure (needed to start API/worker/puller/migrations). *Change origin* separates work that existed before 2026-11-27 ("pre-existing", author/date unknown — never overwritten) from W-06/W-07 (timestamp fix, raw webhook envelope, M1 fix). *Flags* are heuristic pattern hits (credential-like literal, infrastructure identifier, local path, generated data) — a hit means *inspect before committing*, not a confirmed secret; no secret values are reproduced here. gitleaks on the 118 runtime/W-06 files: no leaks (2026-11-28).

## Summary

| Group | Files listed | Runtime | Untracked | Modified |
|---|---|---|---|---|
| A. Core application | 31 | 28 | 6 | 11 |
| B. API and dashboard | 22 | 14 | 8 | 13 |
| C. Persistence and migrations | 18 | 16 | 13 | 2 |
| D. Worker, queue and orchestration | 18 | 18 | 8 | 7 |
| E. AI and Hybrid RAG | 28 | 24 | 20 | 7 |
| F. Integrations and deployment | 94 | 12 | 88 | 1 |
| G. Tests | 86 | 0 | 75 | 11 |
| H. Documentation | 15 | 0 | 11 | 4 |
| I. Generated / local artifacts | 36 | 0 | 35 | 1 |

Runtime closure: **112** files — **54 untracked**, **31 modified**, 27 committed and clean. A clean checkout of any existing commit cannot start the API (verified 2026-11-27: `ImportError: SYSTEM_REQUESTER` from `soar/approval_store.py` at `274bd76`).

## A. Core application (31)

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `.dockerignore` | untracked | no | ============================================================================== | A |  | none found | pre-existing untracked |
| `.gitignore` | modified | no | Python | A |  | none found | pre-existing only (+10/-0) |
| `requirements.txt` | modified | yes | SOC-AIsoar-HybridRAG — runtime dependencies | A |  | none found | pre-existing only (+32/-17) |
| `soar/__init__.py` | tracked-clean | yes | SOAR event pipeline. | A | ai_analyst, analyst_schemas, approval_store, ingestion +4 | none found | unchanged |
| `soar/audit.py` | tracked-clean | yes | — | A | schemas | none found | unchanged |
| `soar/canonical_event.py` | untracked | yes | soar/canonical_event.py | A | timestamps | infra identifier | pre-existing untracked file + W-06/W-07 (+3/-3) |
| `soar/config_store.py` | modified | yes | soar/config_store.py | A | db | none found | pre-existing only (+62/-13) |
| `soar/cypher_guard.py` | tracked-clean | yes | soar/cypher_guard.py | A | — | none found | unchanged |
| `soar/dataset_loader.py` | tracked-clean | yes | soar/dataset_loader.py | A | normalizer, orchestrator | none found | unchanged |
| `soar/iam/__init__.py` | tracked-clean | yes | soar/iam | A | bootstrap, db, models, permission_catalog +1 | none found | unchanged |
| `soar/iam/audit_logger.py` | tracked-clean | yes | soar/iam/audit_logger.py | A | models | none found | unchanged |
| `soar/iam/auth_service.py` | tracked-clean | yes | soar/iam/auth_service.py | A | models | none found | unchanged |
| `soar/iam/authorization_service.py` | untracked | yes | soar/iam/authorization_service.py | A | models, permission_catalog, rbac_service | none found | pre-existing untracked |
| `soar/iam/bootstrap.py` | modified | yes | Idempotent IAM schema check and permission/role catalog bootstrap. | A | db, permission_catalog | none found | pre-existing only (+6/-107) |
| `soar/iam/cli.py` | modified | yes | soar/iam/cli.py | A | bootstrap, db, models, rbac_service +2 | none found | pre-existing only (+90/-13) |
| `soar/iam/password_service.py` | tracked-clean | yes | soar/iam/password_service.py | A | — | none found | unchanged |
| `soar/iam/permission_catalog.py` | modified | yes | soar/iam/permission_catalog.py | A | models | none found | pre-existing only (+414/-79) |
| `soar/iam/rbac_service.py` | modified | yes | soar/iam/rbac_service.py | A | models, permission_catalog | none found | pre-existing only (+23/-6) |
| `soar/ingest_envelope.py` | untracked | yes | Raw-ingest envelope for the durable queue (ADR-29). | A | — | none found | new in W-06/W-07 |
| `soar/ingestion.py` | modified | yes | — | A | schemas, workflow | none found | MIXED: pre-existing (+2/-2) + W-06/W-07 (+14/-3) |
| `soar/integration_health.py` | tracked-clean | yes | soar/integration_health.py — Mission 4N.39: evidence-based integration health for external SOC sources. | A | __init__ | infra identifier | unchanged |
| `soar/normalizer.py` | modified | yes | soar/normalizer.py | A | schemas | none found | pre-existing only (+17/-1) |
| `soar/recommendation_engine.py` | untracked | no | soar/recommendation_engine.py | A | analyst_schemas, hybrid_rag, investigation_planner | none found | pre-existing untracked |
| `soar/schemas.py` | modified | yes | — | A | — | none found | MIXED: pre-existing (+77/-8) + W-06/W-07 (+3/-1) |
| `soar/simulator/__init__.py` | tracked-clean | yes | — | A | — | none found | unchanged |
| `soar/simulator/wazuh_simulator.py` | tracked-clean | yes | soar/simulator/wazuh_simulator.py | A | — | infra identifier | unchanged |
| `soar/system_health.py` | modified | yes | soar/system_health.py | A | config_store, gemini_models, db, orchestrator +1 | none found | pre-existing only (+41/-2) |
| `soar/timestamps.py` | untracked | yes | Shared, Python-version-independent timestamp parsing for ingested alerts. | A | — | none found | new in W-06/W-07 |
| `soc_knowledge/__init__.py` | tracked-clean | yes | Controlled cybersecurity knowledge-source catalog and dry-run tooling. | A | — | none found | unchanged |
| `soc_knowledge/catalog.py` | tracked-clean | yes | — | A | — | none found | unchanged |
| `soc_knowledge/dry_run.py` | tracked-clean | yes | — | A | — | none found | unchanged |

## B. API and dashboard (22)

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `app.py` | modified | no | app.py | B | base_rag, gemini_models | none found | pre-existing only (+11/-2) |
| `soc_dashboard/__init__.py` | tracked-clean | yes | Mock-first services for the two-dashboard SOC demo. | B | — | none found | unchanged |
| `soc_dashboard/core.py` | modified | yes | — | B | ingestion | none found | pre-existing only (+32/-1) |
| `soc_dashboard/iam_guard.py` | modified | yes | soc_dashboard/iam_guard.py | B | authorization_service, db, models, rbac_service | none found | pre-existing only (+101/-10) |
| `soc_dashboard/iam_routes.py` | modified | yes | soc_dashboard/iam_routes.py | B | break_glass_service, db, models, rbac_service +1 | none found | pre-existing only (+153/-26) |
| `soc_dashboard/routes/__init__.py` | untracked | yes | soc_dashboard/routes/__init__.py | B | approvals, graph, integrations, operational +1 | none found | pre-existing untracked |
| `soc_dashboard/routes/ai_routes.py` | untracked | yes | soc_dashboard/routes/ai_routes.py | B | ai_cache, model_router, token_budget, iam_guard | none found | pre-existing untracked |
| `soc_dashboard/routes/approvals.py` | untracked | yes | soc_dashboard/routes/approvals.py | B | — | none found | pre-existing untracked |
| `soc_dashboard/routes/governance.py` | untracked | yes | soc_dashboard/routes/governance.py | B | knowledge_service, playbook_service, authorization_service, db +4 | none found | pre-existing untracked |
| `soc_dashboard/routes/graph.py` | untracked | yes | soc_dashboard/routes/graph.py | B | — | none found | pre-existing untracked |
| `soc_dashboard/routes/integrations.py` | untracked | yes | soc_dashboard/routes/integrations.py | B | — | none found | pre-existing untracked |
| `soc_dashboard/routes/operational.py` | untracked | yes | soc_dashboard/routes/operational.py | B | — | none found | pre-existing untracked |
| `soc_dashboard/routes/waf_playbooks.py` | untracked | yes | soc_dashboard/routes/waf_playbooks.py | B | — | none found | pre-existing untracked |
| `soc_dashboard/server.py` | modified | yes | Tự động đảm bảo Schema CSDL IAM và tài khoản Quản trị viên | B | approval_store, config_store, durable_queue, entity_extractor +14 | none found | all W-06/W-07 (+53/-14) |
| `soc_dashboard/web/app.js` | modified | no | const state = { catalog: null, lastRun: null, alerts: new Map(), selectedAlertId: null, cursor: 0, reconnectTi… | B |  | none found | pre-existing only (+18/-4) |
| `soc_dashboard/web/index.html` | modified | no | <!doctype html> | B |  | infra identifier | pre-existing only (+181/-1) |
| `soc_dashboard/web/login.html` | modified | no | <!doctype html> | B |  | none found | pre-existing only (+382/-172) |
| `soc_dashboard/web/soc1.html` | modified | no | <!doctype html> | B |  | none found | pre-existing only (+3816/-803) |
| `soc_dashboard/web/soc_config.html` | modified | no | <!doctype html> | B |  | none found | pre-existing only (+240/-9) |
| `soc_dashboard/web/styles.css` | modified | no | * ========================================================================== | B |  | none found | pre-existing only (+1013/-143) |
| `soc_dashboard/webhook_guard.py` | modified | yes | soc_dashboard/webhook_guard.py — kiểm soát đầu vào cho webhook Wazuh (POST /api/webhook/wazuh, POST /api/alert… | B | — | none found | all W-06/W-07 (+30/-9) |
| `soc_ui.py` | modified | no | SOC Level 1 analyst console. | B | base_rag, graph_rag, bootstrap, db +6 | none found | pre-existing only (+81/-39) |

## C. Persistence and migrations (18)

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `alembic.ini` | untracked | yes | A generic, single database configuration. | C |  | none found | pre-existing untracked |
| `migrations/README` | untracked | no | Generic single-database configuration. | C |  | none found | pre-existing untracked |
| `migrations/env.py` | untracked | yes | — | C | db, models | none found | pre-existing untracked |
| `migrations/script.py.mako` | untracked | no | """${message} | C |  | none found | pre-existing untracked |
| `migrations/versions/8b44a0039edf_add_soar_ingest_queue_table.py` | untracked | yes | add_soar_ingest_queue_table | C | — | none found | pre-existing untracked |
| `migrations/versions/8e0e36dd3684_add_soar_operational_persistence.py` | untracked | yes | add SOAR operational persistence | C | — | none found | pre-existing untracked |
| `migrations/versions/a7c3e5d9b1f2_add_four_eyes_check_on_soar_approvals.py` | untracked | yes | add_four_eyes_check_on_soar_approvals | C | — | none found | pre-existing untracked |
| `migrations/versions/b8d4f6a0c2e3_enforce_append_only_audit_logs.py` | untracked | yes | enforce_append_only_audit_logs | C | — | none found | pre-existing untracked |
| `migrations/versions/c158d05cebad_initial_iam_schema.py` | untracked | yes | initial_iam_schema | C | — | none found | pre-existing untracked |
| `migrations/versions/c9e2a4f6b8d1_add_soar_ingest_checkpoints.py` | tracked-clean | yes | add soar_ingest_checkpoints (Wazuh Indexer pull checkpoint, Mission 4N.40) | C | — | none found | unchanged |
| `migrations/versions/e9460b583ab7_add_fencing_token_to_soar_ingest_queue.py` | untracked | yes | add_fencing_token_to_soar_ingest_queue | C | — | none found | pre-existing untracked |
| `migrations/versions/e9c1eb560f5a_add_soar_auth_failure_events_table.py` | untracked | yes | add_soar_auth_failure_events_table | C | — | none found | pre-existing untracked |
| `migrations/versions/f4a91b2c3d4e_add_enterprise_iam_and_governance.py` | untracked | yes | add_enterprise_iam_and_governance | C | — | none found | pre-existing untracked |
| `soar/iam/db.py` | modified | yes | soar/iam/db.py | C | models | none found | pre-existing only (+69/-16) |
| `soar/iam/models.py` | modified | yes | soar/iam/models.py | C | — | none found | pre-existing only (+268/-1) |
| `soar/persistence/__init__.py` | tracked-clean | yes | PostgreSQL persistence for SOAR operational records. | C | — | none found | unchanged |
| `soar/persistence/models.py` | tracked-clean | yes | — | C | models | none found | unchanged |
| `soar/persistence/store.py` | untracked | yes | — | C | db, timestamps | none found | pre-existing untracked file + W-06/W-07 (+16/-8) |

## D. Worker, queue and orchestration (18)

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `soar/__main__.py` | untracked | yes | soar/__main__.py — Execution wrapper for `python -m soar`. | D | — | none found | pre-existing untracked |
| `soar/approval_store.py` | modified | yes | Định danh người yêu cầu cho các approval do pipeline tự sinh (không phải con người). | D | — | none found | pre-existing only (+111/-28) |
| `soar/case_management.py` | tracked-clean | yes | soar/case_management.py | D | schemas | none found | unchanged |
| `soar/cli.py` | tracked-clean | yes | soar/cli.py — Unified Operations Command-Line Interface for SOC-AIsoar-HybridRAG. | D | approval_store, durable_queue, entity_extractor, gemini_models +3 | none found | unchanged |
| `soar/correlation.py` | untracked | yes | soar/correlation.py | D | db, timestamps | none found | pre-existing untracked file + W-06/W-07 (+3/-5) |
| `soar/durable_queue.py` | modified | yes | soar/durable_queue.py | D | db, ingest_envelope, timestamps | none found | all W-06/W-07 (+6/-5) |
| `soar/governance/__init__.py` | untracked | yes | soar/governance/__init__.py | D | — | none found | pre-existing untracked |
| `soar/governance/break_glass_service.py` | untracked | yes | soar/governance/break_glass_service.py | D | models | none found | pre-existing untracked |
| `soar/governance/knowledge_service.py` | untracked | yes | soar/governance/knowledge_service.py | D | models | none found | pre-existing untracked |
| `soar/governance/playbook_service.py` | untracked | yes | soar/governance/playbook_service.py | D | models | none found | pre-existing untracked |
| `soar/orchestrator.py` | modified | yes | Backward compatibility alias for deprecated TheHive integration | D | ai_analyst, analyst_schemas, approval_store, attack_classifier +9 | none found | MIXED: pre-existing (+206/-62) + W-06/W-07 (+18/-1) |
| `soar/playbook_catalog.py` | untracked | yes | soar/playbook_catalog.py | D | — | none found | pre-existing untracked |
| `soar/playbook_engine.py` | modified | yes | soar/playbook_engine.py | D | attack_classifier, knowledge_retriever, schemas | none found | pre-existing only (+45/-6) |
| `soar/recommendation/__init__.py` | tracked-clean | yes | — | D | store | none found | unchanged |
| `soar/recommendation/store.py` | modified | yes | soar/recommendation/store.py | D | db, store | none found | pre-existing only (+89/-7) |
| `soar/rule_engine.py` | modified | yes | soar/rule_engine.py | D | correlation, schemas | infra identifier | pre-existing only (+353/-35) |
| `soar/worker.py` | untracked | yes | soar/worker.py | D | durable_queue, db, orchestrator | none found | pre-existing untracked |
| `soar/workflow.py` | modified | yes | — | D | schemas | none found | pre-existing only (+41/-8) |

## E. AI and Hybrid RAG (28)

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `base_rag.py` | modified | no | base_rag.py | E | gemini_models | none found | pre-existing only (+5/-2) |
| `graph_rag.py` | modified | yes | Graph RAG (Neo4j) + vector context cho chế độ hỏi đáp (Streamlit) và ContextEngine. | E | gemini_models | none found | pre-existing only (+6/-3) |
| `soar/ai_analyst.py` | modified | yes | Ngưỡng abstention tất định (AI_PROJECT_CONTEXT.md §1): confidence < 0.50 -> INSUFFICIENT_EVIDENCE (Mission 4N.… | E | ai_cache, analyst_schemas, attack_classifier, gemini_models +12 | none found | pre-existing only (+651/-43) |
| `soar/ai_cache.py` | untracked | yes | soar/ai_cache.py | E | — | none found | pre-existing untracked |
| `soar/analyst_schemas.py` | modified | yes | — | E | — | none found | pre-existing only (+229/-10) |
| `soar/attack_classifier.py` | modified | yes | soar/attack_classifier.py | E | — | none found | pre-existing only (+80/-3) |
| `soar/context_engine.py` | tracked-clean | yes | Chế độ tra ngữ cảnh đồ thị cho alert: | E | graph_rag, schemas | none found | unchanged |
| `soar/entity_extractor.py` | untracked | yes | soar/entity_extractor.py | E | — | infra identifier | pre-existing untracked |
| `soar/evaluation/__init__.py` | untracked | no | soar/evaluation package | E | evaluator, ground_truth | none found | pre-existing untracked |
| `soar/evaluation/evaluator.py` | untracked | no | soar/evaluation/evaluator.py | E | ground_truth | none found | pre-existing untracked |
| `soar/evaluation/ground_truth.py` | untracked | no | soar/evaluation/ground_truth.py | E | — | none found | pre-existing untracked |
| `soar/gemini_models.py` | untracked | yes | soar/gemini_models.py — the ONE place where Gemini model IDs for operational workloads are decided. | E | — | none found | pre-existing untracked |
| `soar/hybrid_rag.py` | modified | yes | soar/hybrid_rag.py | E | graph_rag, attack_classifier, knowledge_retriever, knowledge_taxonomy | none found | pre-existing only (+220/-20) |
| `soar/investigation_planner.py` | untracked | yes | soar/investigation_planner.py | E | — | none found | pre-existing untracked |
| `soar/knowledge_retriever.py` | modified | yes | soar/knowledge_retriever.py | E | attack_classifier, schemas | infra identifier | pre-existing only (+151/-4) |
| `soar/knowledge_taxonomy.py` | untracked | yes | soar/knowledge_taxonomy.py | E | — | none found | pre-existing untracked |
| `soar/llm_data_policy.py` | untracked | yes | soar/llm_data_policy.py — Mission 4N.33: chính sách dữ liệu gửi ra Gemini (outbound LLM data policy). | E | — | none found | pre-existing untracked |
| `soar/llm_providers/__init__.py` | untracked | yes | soar/llm_providers package | E | base, gemini_provider, mock_provider, openai_provider | none found | pre-existing untracked |
| `soar/llm_providers/base.py` | untracked | yes | soar/llm_providers/base.py | E | — | none found | pre-existing untracked |
| `soar/llm_providers/gemini_provider.py` | untracked | yes | soar/llm_providers/gemini_provider.py | E | gemini_models, base | none found | pre-existing untracked |
| `soar/llm_providers/mock_provider.py` | untracked | yes | soar/llm_providers/mock_provider.py | E | base | credential-like literal — INSPECT | pre-existing untracked |
| `soar/llm_providers/openai_provider.py` | untracked | yes | soar/llm_providers/openai_provider.py | E | base | none found | pre-existing untracked |
| `soar/model_router.py` | untracked | yes | soar/model_router.py — centralized Gemini model router for SOC-AIsoar-HybridRAG. | E | attack_classifier, gemini_models, knowledge_retriever, base +2 | none found | pre-existing untracked |
| `soar/prompts/__init__.py` | untracked | yes | soar/prompts package | E | templates | none found | pre-existing untracked |
| `soar/prompts/investigation_v3.py` | untracked | yes | soar/prompts/investigation_v3.py — Mission 4N.33: prompt điều tra phiên bản 3.0.0 cho AI Analyst. | E | templates | none found | pre-existing untracked |
| `soar/prompts/templates.py` | untracked | yes | soar/prompts/templates.py | E | — | none found | pre-existing untracked |
| `soar/token_budget.py` | untracked | yes | soar/token_budget.py | E | — | none found | pre-existing untracked |
| `soar/tool_registry.py` | untracked | yes | soar/tool_registry.py | E | hybrid_rag, knowledge_retriever, store | none found | pre-existing untracked |

## F. Integrations and deployment (94)

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `Dockerfile` | untracked | no | ============================================================================== | F |  | none found | pre-existing untracked |
| `deploy/nginx/conf.d/soc.conf` | untracked | no | upstream soc_backend { | F |  | none found | pre-existing untracked |
| `deploy/nginx/nginx.conf` | untracked | no | user nginx | F |  | none found | pre-existing untracked |
| `deploy/scripts/backup_postgres.sh` | untracked | no | !/usr/bin/env bash | F |  | credential-like literal — INSPECT | pre-existing untracked |
| `deploy/scripts/restore_postgres.sh` | untracked | no | !/usr/bin/env bash | F |  | credential-like literal — INSPECT | pre-existing untracked |
| `deploy/scripts/vps_health_check.sh` | untracked | no | !/usr/bin/env bash | F |  | none found | pre-existing untracked |
| `deploy/systemd/soc-api.service` | untracked | no | LEGACY (Mission 4N.23). Bộ unit chuẩn được deploy/ubuntu/deploy.sh cài là deploy/ubuntu/soar-*.service (127.0.… | F |  | none found | pre-existing untracked |
| `deploy/systemd/soc-worker.service` | untracked | no | LEGACY (Mission 4N.23). Bộ unit chuẩn: deploy/ubuntu/soar-worker.service (Mission 4N.32). | F |  | none found | pre-existing untracked |
| `deploy/ubuntu/deploy.sh` | untracked | no | !/usr/bin/env bash | F |  | none found | pre-existing untracked |
| `deploy/ubuntu/rollback.sh` | untracked | no | !/usr/bin/env bash | F |  | none found | pre-existing untracked |
| `deploy/ubuntu/soar-worker.service` | untracked | no | [Unit] | F |  | none found | pre-existing untracked |
| `deploy_to_vm.bat` | untracked | no | @echo off | F |  | infra identifier | pre-existing untracked |
| `docker-entrypoint.sh` | untracked | no | !/bin/sh | F |  | none found | pre-existing untracked |
| `integrations/__init__.py` | untracked | no | Wazuh Integrations package. | F | — | none found | pre-existing untracked |
| `integrations/wazuh/__init__.py` | untracked | no | Wazuh integration modules. | F | — | none found | pre-existing untracked |
| `integrations/wazuh/custom-soar-integration` | untracked | no | !/bin/sh | F |  | none found | pre-existing untracked |
| `integrations/wazuh/custom-soar-integration.py` | untracked | no | integrations/wazuh/custom-soar-integration.py | F | — | none found | pre-existing untracked |
| `integrations/wazuh/custom_soar_integration.py` | untracked | no | integrations/wazuh/custom_soar_integration.py | F | — | none found | pre-existing untracked |
| `quick_start.sh` | untracked | no | !/usr/bin/env bash | F |  | none found | pre-existing untracked |
| `scripts/_test_env_guard.py` | untracked | no | scripts/_test_env_guard.py — Mission 4N.38 CRED-01 / DATA-01 safety guard for test, replay and benchmark scrip… | F | db | none found | pre-existing untracked |
| `scripts/audit_chromadb_deep.py` | untracked | no | — | F | — | none found | pre-existing untracked |
| `scripts/audit_code_quality.py` | untracked | no | scripts/audit_code_quality.py | F | — | none found | pre-existing untracked |
| `scripts/audit_neo4j_deep.py` | untracked | no | — | F | entity_extractor | none found | pre-existing untracked |
| `scripts/audit_postgres_provenance_deep.py` | untracked | no | scripts/audit_postgres_provenance_deep.py | F | db | none found | pre-existing untracked |
| `scripts/audit_rag_deep_trace.py` | untracked | no | scripts/audit_rag_deep_trace.py | F | hybrid_rag | none found | pre-existing untracked |
| `scripts/audit_test_suite.py` | untracked | no | scripts/audit_test_suite.py — Mission 4N.32: kiểm toán bộ test bằng phân tích tĩnh (AST), không chạy test. | F | — | none found | pre-existing untracked |
| `scripts/audit_token_and_cache.py` | untracked | no | scripts/audit_token_and_cache.py | F | ai_cache, token_budget | infra identifier | pre-existing untracked |
| `scripts/benchmark_gemini_tasks.py` | untracked | no | scripts/benchmark_gemini_tasks.py — Gemini model migration: repeatable per-task benchmark (LIVE). | F | gemini_provider | none found | pre-existing untracked |
| `scripts/benchmark_mission3_pipeline.py` | untracked | no | scripts/benchmark_mission3_pipeline.py | F | stress_load_test, durable_queue, db, worker +2 | none found | pre-existing untracked |
| `scripts/benchmark_mission4e_endpoints.py` | untracked | no | scripts/benchmark_mission4e_endpoints.py | F | bootstrap, db, models, rbac_service +1 | none found | pre-existing untracked |
| `scripts/benchmark_multiprocess_workers.py` | untracked | no | scripts/benchmark_multiprocess_workers.py | F | durable_queue, db | none found | pre-existing untracked |
| `scripts/benchmark_token_optimization.py` | untracked | no | scripts/benchmark_token_optimization.py | F | ai_cache, hybrid_rag, base, mock_provider +4 | infra identifier | pre-existing untracked |
| `scripts/benchmark_worker_pipeline.py` | untracked | no | scripts/benchmark_worker_pipeline.py | F | durable_queue, db, models, worker +1 | none found | pre-existing untracked |
| `scripts/build_independent_eval_dataset.py` | untracked | no | scripts/build_independent_eval_dataset.py | F | — | infra identifier; local path | pre-existing untracked |
| `scripts/continuous_evaluation.py` | untracked | no | scripts/continuous_evaluation.py | F | ai_analyst, hybrid_rag, templates | none found | pre-existing untracked |
| `scripts/create_recovery_backup.py` | untracked | no | scripts/create_recovery_backup.py | F | — | none found | pre-existing untracked |
| `scripts/diagnose_worker_scaling.py` | untracked | no | scripts/diagnose_worker_scaling.py | F | stress_load_test, durable_queue, worker | none found | pre-existing untracked |
| `scripts/documentation/run_all_checks.py` | untracked | no | scripts/documentation/run_all_checks.py | F | — | none found | pre-existing untracked |
| `scripts/documentation/validate_canonical_docs.py` | untracked | no | scripts/documentation/validate_canonical_docs.py | F | — | none found | pre-existing untracked |
| `scripts/documentation/validate_gemini_catalog.py` | untracked | no | scripts/documentation/validate_gemini_catalog.py | F | base, gemini_provider | none found | pre-existing untracked |
| `scripts/documentation/validate_links.py` | untracked | no | scripts/documentation/validate_links.py | F | — | none found | pre-existing untracked |
| `scripts/documentation/validate_source_references.py` | untracked | no | scripts/documentation/validate_source_references.py | F | — | none found | pre-existing untracked |
| `scripts/execute_restore_drill.py` | untracked | no | scripts/execute_restore_drill.py | F | — | local path | pre-existing untracked |
| `scripts/execute_rollback_drill.py` | untracked | no | scripts/execute_rollback_drill.py | F | durable_queue, server | none found | pre-existing untracked |
| `scripts/extract_ids.py` | untracked | no | — | F | — | none found | pre-existing untracked |
| `scripts/gemini_migration_live_check.py` | untracked | no | scripts/gemini_migration_live_check.py — Gemini model migration: LIVE end-to-end check of the PRODUCTION code … | F | ai_analyst, ingestion, base, model_router | infra identifier | pre-existing untracked |
| `scripts/gemini_model_probe.py` | untracked | no | scripts/gemini_model_probe.py — Gemini model migration: minimal LIVE probe per candidate model. | F | — | infra identifier | pre-existing untracked |
| `scripts/independent_mission4j_benchmark.py` | untracked | no | scripts/independent_mission4j_benchmark.py | F | bootstrap, db, models, rbac_service +1 | none found | pre-existing untracked |
| `scripts/inspect_chromadb.py` | untracked | no | — | F | — | none found | pre-existing untracked |
| `scripts/inspect_cols.py` | untracked | no | — | F | db | none found | pre-existing untracked |
| `scripts/inspect_demo_alerts.py` | untracked | no | — | F | — | none found | pre-existing untracked |
| `scripts/inspect_neo4j_aura.py` | untracked | no | — | F | entity_extractor | none found | pre-existing untracked |
| `scripts/inspect_postgres_schema.py` | untracked | no | — | F | db | none found | pre-existing untracked |
| `scripts/inspect_remaining_live.py` | untracked | no | — | F | db | none found | pre-existing untracked |
| `scripts/inspect_soc1_structure.py` | untracked | no | — | F | — | none found | pre-existing untracked |
| `scripts/manage_staging_processes.py` | untracked | no | scripts/manage_staging_processes.py | F | — | none found | pre-existing untracked |
| `scripts/remediate_gemini_model_settings.py` | untracked | no | scripts/remediate_gemini_model_settings.py | F | db | none found | pre-existing untracked |
| `scripts/replay_wazuh_alerts.py` | untracked | no | scripts/replay_wazuh_alerts.py | F | correlation, durable_queue, evaluator, ground_truth +6 | none found | pre-existing untracked |
| `scripts/scan_secrets.py` | untracked | no | scripts/scan_secrets.py | F | — | none found | pre-existing untracked |
| `scripts/seed_demo_users.py` | untracked | no | Seed default demo/evaluation users for SOC-AIsoar-HybridRAG. | F | bootstrap, db, rbac_service | none found | pre-existing untracked |
| `scripts/stress_load_test.py` | untracked | no | scripts/stress_load_test.py | F | durable_queue, db, models, worker +2 | none found | pre-existing untracked |
| `scripts/tailscale/soar_net_diag.ps1` | untracked | no | < | F |  | infra identifier | pre-existing untracked |
| `scripts/tailscale/soar_net_diag.py` | untracked | no | scripts/tailscale/soar_net_diag.py — Mission 4N.39 connectivity diagnostics for the SOAR <-> partner tailnet. | F | — | infra identifier | pre-existing untracked |
| `scripts/tailscale/ts_readiness_ubuntu.sh` | untracked | no | !/usr/bin/env bash | F |  | none found | pre-existing untracked |
| `scripts/tailscale/validate_policy.py` | untracked | no | scripts/tailscale/validate_policy.py — Mission 4N.39 offline validator for the PROPOSED Tailscale policy. | F | — | none found | pre-existing untracked |
| `scripts/test_critical_ranking_cases.py` | untracked | no | scripts/test_critical_ranking_cases.py | F | hybrid_rag, schemas | none found | pre-existing untracked |
| `scripts/test_hard_negatives_and_security.py` | untracked | no | scripts/test_hard_negatives_and_security.py | F | attack_classifier, hybrid_rag, tool_registry | none found | pre-existing untracked |
| `scripts/test_prompt_model_regression.py` | untracked | no | scripts/test_prompt_model_regression.py | F | ai_analyst, analyst_schemas, templates | none found | pre-existing untracked |
| `scripts/update_db_model_to_25.py` | untracked | no | — | F | db | none found | pre-existing untracked |
| `scripts/verify_live_staging_e2e.py` | untracked | no | scripts/verify_live_staging_e2e.py | F | durable_queue, bootstrap, db, rbac_service +2 | none found | pre-existing untracked |
| `scripts/verify_mission4_e2e_trace.py` | untracked | no | scripts/verify_mission4_e2e_trace.py | F | durable_queue, bootstrap, db, models +3 | none found | pre-existing untracked |
| `scripts/verify_mission4d_live_intelligence.py` | untracked | no | scripts/verify_mission4d_live_intelligence.py | F | entity_extractor, schemas | none found | pre-existing untracked |
| `scripts/verify_postgres_backup_restore.py` | untracked | no | scripts/verify_postgres_backup_restore.py | F | — | local path | pre-existing untracked |
| `scripts/verify_real_browser_workflow_trace.py` | untracked | no | scripts/verify_real_browser_workflow_trace.py | F | db, models, server | none found | pre-existing untracked |
| `scripts/verify_ui_dom_structure.py` | untracked | no | scripts/verify_ui_dom_structure.py | F | — | none found | pre-existing untracked |
| `soar/adapters/__init__.py` | untracked | yes | soar/adapters package | F | base, endpoint_adapter, linux_adapter, waf_adapter +1 | none found | pre-existing untracked |
| `soar/adapters/base.py` | untracked | yes | soar/adapters/base.py | F | canonical_event | none found | pre-existing untracked |
| `soar/adapters/endpoint_adapter.py` | untracked | yes | soar/adapters/endpoint_adapter.py | F | base, canonical_event | none found | pre-existing untracked |
| `soar/adapters/linux_adapter.py` | untracked | yes | soar/adapters/linux_adapter.py | F | base, canonical_event | none found | pre-existing untracked |
| `soar/adapters/waf_adapter.py` | untracked | yes | soar/adapters/waf_adapter.py | F | base, canonical_event | none found | pre-existing untracked |
| `soar/adapters/wazuh_adapter.py` | untracked | yes | soar/adapters/wazuh_adapter.py | F | base, canonical_event | none found | pre-existing untracked |
| `soar/edr/__init__.py` | untracked | no | soar/edr — Mission 4N.33: nền tảng EDR/XDR cho endpoint do Wazuh quản lý. | F | capabilities, inventory, response_gateway, telemetry +2 | none found | pre-existing untracked |
| `soar/edr/capabilities.py` | untracked | no | soar/edr/capabilities.py — Catalog capability EDR có kiểm soát (allowlist; không có lệnh tự do). | F | — | none found | pre-existing untracked |
| `soar/edr/inventory.py` | untracked | no | soar/edr/inventory.py — Endpoint inventory có provenance theo từng trường. | F | — | none found | pre-existing untracked |
| `soar/edr/response_gateway.py` | untracked | no | soar/edr/response_gateway.py — Cổng đáp ứng endpoint có quản trị (policy -> quyền -> Four-Eyes -> thực thi -> … | F | capabilities, inventory, wazuh_client | none found | pre-existing untracked |
| `soar/edr/telemetry.py` | untracked | no | soar/edr/telemetry.py — Danh mục nguồn telemetry EDR từ Wazuh + phân loại sự kiện. | F | — | none found | pre-existing untracked |
| `soar/edr/wazuh_client.py` | untracked | no | soar/edr/wazuh_client.py — Cổng tích hợp Wazuh (port) + adapter HTTP + mock cho contract test. | F | — | none found | pre-existing untracked |
| `soar/edr/xdr_correlation.py` | untracked | no | soar/edr/xdr_correlation.py — Đồ thị incident XDR truy ngược được bằng chứng. | F | — | none found | pre-existing untracked |
| `soar/wazuh_indexer/__init__.py` | tracked-clean | yes | soar.wazuh_indexer — Wazuh Indexer pull (Path A, Mission 4N.40). | F | — | none found | unchanged |
| `soar/wazuh_indexer/checkpoint.py` | tracked-clean | yes | soar/wazuh_indexer/checkpoint.py — checkpoint pull bền vững trong PostgreSQL (bảng soar_ingest_checkpoints, 4N… | F | db | none found | unchanged |
| `soar/wazuh_indexer/client.py` | tracked-clean | yes | soar/wazuh_indexer/client.py — client đọc (read-only) cho Wazuh Indexer (OpenSearch API) qua HTTPS (Mission 4N… | F | — | none found | unchanged |
| `soar/wazuh_indexer/config.py` | tracked-clean | yes | soar/wazuh_indexer/config.py — cấu hình Wazuh **Indexer** pull (Mission 4N.40). | F | — | infra identifier | unchanged |
| `soar/wazuh_indexer/health.py` | tracked-clean | yes | soar/wazuh_indexer/health.py — chẩn đoán phân tầng kết nối Wazuh Indexer (Mission 4N.40). | F | durable_queue, db | none found | unchanged |
| `soar/wazuh_indexer/puller.py` | modified | yes | soar/wazuh_indexer/puller.py — vòng pull gia tăng Wazuh Indexer -> durable queue (Mission 4N.40). | F | durable_queue, timestamps | none found | all W-06/W-07 (+3/-2) |

## G. Tests (86)

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `tests/conftest.py` | modified | no | tests/conftest.py — cô lập bộ test (hermetic by default). Xem docs/archive/TEST_ISOLATION_REPORT.md. | G | graph_rag, db, models, rbac_service +2 | none found | pre-existing only (+51/-2) |
| `tests/iam_test_support.py` | untracked | no | — | G | — | none found | pre-existing untracked |
| `tests/test_ai_endpoints_api.py` | untracked | no | tests/test_ai_endpoints_api.py | G | server | none found | pre-existing untracked |
| `tests/test_continuous_event_simulation.py` | untracked | no | tests/test_continuous_event_simulation.py | G | durable_queue, server | none found | pre-existing untracked |
| `tests/test_data_provenance_governance.py` | untracked | no | tests/test_data_provenance_governance.py | G | canonical_event, durable_queue, db, store +1 | none found | pre-existing untracked |
| `tests/test_durable_ingestion_queue.py` | untracked | no | tests/test_durable_ingestion_queue.py | G | durable_queue, server | infra identifier | pre-existing untracked |
| `tests/test_end_to_end_offline.py` | modified | no | — | G | ai_analyst, ingestion | none found | pre-existing only (+1/-1) |
| `tests/test_gemini_catalog_remediation.py` | untracked | no | tests/test_gemini_catalog_remediation.py | G | base, gemini_provider, mock_provider, model_router +1 | credential-like literal (test fixture) | pre-existing untracked |
| `tests/test_gemini_model_migration.py` | untracked | no | Gemini model migration (2026-11-26): centralized routing, verified fallback, quota/outage degradation, structu… | G | ai_analyst, ai_cache, gemini_models, base +4 | credential-like literal (test fixture); infra identifier | pre-existing untracked |
| `tests/test_hybrid_rag_enrichment.py` | untracked | no | tests/test_hybrid_rag_enrichment.py | G | knowledge_retriever, schemas | none found | pre-existing untracked |
| `tests/test_iam_api_guards.py` | modified | no | tests/test_iam_api_guards.py | G | db, models, rbac_service, server | none found | pre-existing only (+17/-17) |
| `tests/test_iam_core.py` | modified | no | tests/test_iam_core.py | G | bootstrap, models, permission_catalog, rbac_service | credential-like literal (test fixture); infra identifier | pre-existing only (+30/-0) |
| `tests/test_iam_db_config.py` | untracked | no | — | G | db | none found | pre-existing untracked |
| `tests/test_iam_security_hardening.py` | untracked | no | tests/test_iam_security_hardening.py | G | server | none found | pre-existing untracked |
| `tests/test_mission3_live_staging_integration.py` | untracked | no | tests/test_mission3_live_staging_integration.py | G | durable_queue, bootstrap, db, rbac_service +2 | credential-like literal (test fixture) | pre-existing untracked |
| `tests/test_mission4a_replay_evaluation.py` | untracked | no | tests/test_mission4a_replay_evaluation.py | G | durable_queue, evaluator, ground_truth, normalizer +2 | infra identifier | pre-existing untracked |
| `tests/test_mission4b_detection_safety.py` | untracked | no | tests/test_mission4b_detection_safety.py | G | correlation, ground_truth, bootstrap, db +6 | credential-like literal (test fixture); infra identifier; local path | pre-existing untracked |
| `tests/test_mission4c_distributed_correlation.py` | untracked | no | tests/test_mission4c_distributed_correlation.py | G | __init__, custom_soar_integration, ai_analyst, correlation +8 | credential-like literal (test fixture); infra identifier | pre-existing untracked |
| `tests/test_mission4d_live_intelligence_graph.py` | untracked | no | tests/test_mission4d_live_intelligence_graph.py | G | ai_analyst, entity_extractor, hybrid_rag, bootstrap +8 | credential-like literal (test fixture); infra identifier; local path | pre-existing untracked |
| `tests/test_mission4e_operational_acceptance.py` | untracked | no | tests/test_mission4e_operational_acceptance.py | G | entity_extractor, db, server | none found | pre-existing untracked |
| `tests/test_mission4l_e2e_simulation.py` | untracked | no | tests/test_mission4l_e2e_simulation.py | G | ai_analyst, attack_classifier, durable_queue, entity_extractor +4 | none found | pre-existing untracked |
| `tests/test_mission4n11_cross_database_consistency.py` | untracked | no | tests/test_mission4n11_cross_database_consistency.py | G | durable_queue, db, orchestrator | infra identifier | pre-existing untracked |
| `tests/test_mission4n11_database_reliability.py` | untracked | no | tests/test_mission4n11_database_reliability.py | G | durable_queue, db | none found | pre-existing untracked |
| `tests/test_mission4n11_security_under_load.py` | untracked | no | tests/test_mission4n11_security_under_load.py | G | approval_store, db, models, server | none found | pre-existing untracked |
| `tests/test_mission4n11_worker_stress.py` | untracked | no | tests/test_mission4n11_worker_stress.py | G | durable_queue, db | none found | pre-existing untracked |
| `tests/test_mission4n12_adapters.py` | untracked | no | tests/test_mission4n12_adapters.py | G | base, endpoint_adapter, waf_adapter, wazuh_adapter +1 | infra identifier | pre-existing untracked |
| `tests/test_mission4n12_ai_safety.py` | untracked | no | tests/test_mission4n12_ai_safety.py | G | ai_analyst, approval_store, canonical_event, hybrid_rag +1 | none found | pre-existing untracked |
| `tests/test_mission4n12_hybrid_rag.py` | untracked | no | tests/test_mission4n12_hybrid_rag.py | G | attack_classifier, canonical_event, entity_extractor, hybrid_rag +1 | infra identifier | pre-existing untracked |
| `tests/test_mission4n12_security_failures.py` | untracked | no | tests/test_mission4n12_security_failures.py | G | endpoint_adapter, waf_adapter, wazuh_adapter, ai_analyst +5 | credential-like literal (test fixture) | pre-existing untracked |
| `tests/test_mission4n12_workspaces.py` | untracked | no | tests/test_mission4n12_workspaces.py | G | bootstrap, db, models, server | none found | pre-existing untracked |
| `tests/test_mission4n16_linux_adapter.py` | untracked | no | tests/test_mission4n16_linux_adapter.py | G | base, linux_adapter, canonical_event | infra identifier | pre-existing untracked |
| `tests/test_mission4n1_crash_recovery.py` | untracked | no | tests/test_mission4n1_crash_recovery.py | G | durable_queue, orchestrator, schemas | none found | pre-existing untracked |
| `tests/test_mission4n24a_2_adversarial_rag.py` | untracked | no | tests/test_mission4n24a_2_adversarial_rag.py | G | ai_analyst, hybrid_rag, schemas | infra identifier | pre-existing untracked |
| `tests/test_mission4n25_investigation_planner.py` | untracked | no | tests/test_mission4n25_investigation_planner.py | G | ai_analyst, analyst_schemas, investigation_planner, schemas +1 | infra identifier | pre-existing untracked |
| `tests/test_mission4n26_evaluation_and_calibration.py` | untracked | no | tests/test_mission4n26_evaluation_and_calibration.py | G | continuous_evaluation, ai_analyst, ai_cache, hybrid_rag +1 | none found | pre-existing untracked |
| `tests/test_mission4n27_evidence_and_playbook_governance.py` | untracked | no | tests/test_mission4n27_evidence_and_playbook_governance.py | G | analyst_schemas, attack_classifier, hybrid_rag, investigation_planner +4 | infra identifier | pre-existing untracked |
| `tests/test_mission4n2_rollback_verification.py` | untracked | no | tests/test_mission4n2_rollback_verification.py | G | durable_queue, db, models, worker +1 | none found | pre-existing untracked |
| `tests/test_mission4n2_shadow_security.py` | untracked | no | tests/test_mission4n2_shadow_security.py | G | __init__, approval_store, durable_queue, hybrid_rag +9 | credential-like literal (test fixture) | pre-existing untracked |
| `tests/test_mission4n2_ui_acceptance.py` | untracked | no | tests/test_mission4n2_ui_acceptance.py | G | — | none found | pre-existing untracked |
| `tests/test_mission4n31_zero_trust_security.py` | untracked | no | tests/test_mission4n31_zero_trust_security.py | G | knowledge_service, hybrid_rag, db, models +6 | credential-like literal (test fixture) | pre-existing untracked |
| `tests/test_mission4n32_agent_tools.py` | untracked | no | tests/test_mission4n32_agent_tools.py | G | hybrid_rag, store, tool_registry | none found | pre-existing untracked |
| `tests/test_mission4n32_dashboard_integrity.py` | untracked | no | tests/test_mission4n32_dashboard_integrity.py | G | store, server | none found | pre-existing untracked |
| `tests/test_mission4n32_deploy_bundle.py` | untracked | no | tests/test_mission4n32_deploy_bundle.py | G | server | none found | pre-existing untracked |
| `tests/test_mission4n32_four_eyes_e2e.py` | untracked | no | tests/test_mission4n32_four_eyes_e2e.py | G | approval_store, db, models, store +1 | none found | pre-existing untracked |
| `tests/test_mission4n32_gemini_only_guard.py` | untracked | no | tests/test_mission4n32_gemini_only_guard.py | G | — | none found | pre-existing untracked |
| `tests/test_mission4n32_ssrf_edge_cases.py` | untracked | no | tests/test_mission4n32_ssrf_edge_cases.py | G | knowledge_service | infra identifier | pre-existing untracked |
| `tests/test_mission4n32_web_security.py` | untracked | no | tests/test_mission4n32_web_security.py | G | iam_routes, server | none found | pre-existing untracked |
| `tests/test_mission4n33_ai_hardening.py` | untracked | no | Mission 4N.33 — Khóa hồi quy cho các lỗi tìm thấy khi chạy Gemini THẬT trên alert THẬT: | G | ai_analyst, attack_classifier, ingestion, knowledge_retriever +7 | credential-like literal (test fixture) | pre-existing untracked |
| `tests/test_mission4n33_edr_xdr_contract.py` | untracked | no | Mission 4N.33 — Contract test EDR/XDR (soar/edr). Dùng MockWazuhApi / transport giả: KHÔNG phải tích hợp Wazuh… | G | __init__ | infra identifier | pre-existing untracked |
| `tests/test_mission4n33_soar_workflow_e2e.py` | untracked | no | Mission 4N.33 — SOAR workflow end-to-end bằng ALERT THẬT (lab Wazuh 4.8.2) qua HTTP API (offline, hermetic): | G | server | none found | pre-existing untracked |
| `tests/test_mission4n34_cli.py` | untracked | no | tests/test_mission4n34_cli.py — Comprehensive Unit & Integration Test Suite for SOAR CLI. | G | — | none found | pre-existing untracked |
| `tests/test_mission4n38_audit_append_only_pg.py` | untracked | no | tests/test_mission4n38_audit_append_only_pg.py | G | — | none found | pre-existing untracked |
| `tests/test_mission4n38_script_guards.py` | untracked | no | tests/test_mission4n38_script_guards.py | G | — | none found | pre-existing untracked |
| `tests/test_mission4n38_write_authz.py` | untracked | no | tests/test_mission4n38_write_authz.py | G | server | none found | pre-existing untracked |
| `tests/test_mission4n39_adapter_probe.py` | untracked | no | tests/test_mission4n39_adapter_probe.py | G | __init__, base | infra identifier | pre-existing untracked |
| `tests/test_mission4n39_integration_health.py` | untracked | no | tests/test_mission4n39_integration_health.py | G | __init__, custom_soar_integration, server | infra identifier | pre-existing untracked |
| `tests/test_mission4n39_tailscale_package.py` | untracked | no | tests/test_mission4n39_tailscale_package.py | G | — | infra identifier | pre-existing untracked |
| `tests/test_mission4n39_wazuh_sender_transport.py` | untracked | no | tests/test_mission4n39_wazuh_sender_transport.py | G | __init__, custom_soar_integration | infra identifier | pre-existing untracked |
| `tests/test_mission4n40_webhook_security.py` | modified | no | Mission 4N.40 — webhook Wazuh: xác thực bắt buộc sau proxy, giới hạn kích thước, replay window, xử lý reverse … | G | durable_queue, db, models, server +1 | credential-like literal (test fixture) | all W-06/W-07 (+7/-5) |
| `tests/test_mission4n4_wazuh_adaptation.py` | untracked | no | tests/test_mission4n4_wazuh_adaptation.py | G | ai_analyst, durable_queue, normalizer, rule_engine +3 | infra identifier; local path | pre-existing untracked |
| `tests/test_mission4n9_ai_response_safety.py` | untracked | no | tests/test_mission4n9_ai_response_safety.py | G | ai_analyst, schemas | none found | pre-existing untracked |
| `tests/test_mission4n9_audit_integrity.py` | untracked | no | tests/test_mission4n9_audit_integrity.py | G | db, models, server | none found | pre-existing untracked |
| `tests/test_mission4n9_breakglass_ttl.py` | untracked | no | tests/test_mission4n9_breakglass_ttl.py | G | db, models, server | none found | pre-existing untracked |
| `tests/test_mission4n9_four_eyes_backend.py` | untracked | no | tests/test_mission4n9_four_eyes_backend.py | G | approval_store, db, models, server | none found | pre-existing untracked |
| `tests/test_mission4n9_playbook_governance.py` | untracked | no | tests/test_mission4n9_playbook_governance.py | G | playbook_service, db, models, server | none found | pre-existing untracked |
| `tests/test_mission4n9_role_adversarial_access.py` | untracked | no | tests/test_mission4n9_role_adversarial_access.py | G | authorization_service, db, models, server | none found | pre-existing untracked |
| `tests/test_mission4n9_staging_data_integrity.py` | untracked | no | tests/test_mission4n9_staging_data_integrity.py | G | seed_mission4n8_1_synthetic_dataset, server | none found | pre-existing untracked |
| `tests/test_mission_4n6_security_suite.py` | untracked | no | tests/test_mission_4n6_security_suite.py | G | break_glass_service, knowledge_service, playbook_service, authorization_service +4 | credential-like literal (test fixture) | pre-existing untracked |
| `tests/test_multi_node_worker_verification.py` | untracked | no | tests/test_multi_node_worker_verification.py | G | durable_queue, db | none found | pre-existing untracked |
| `tests/test_operational_resilience.py` | modified | no | tests/test_operational_resilience.py — Mission 3 (security hardening, live readiness, webhook security). | G | graph_rag, ai_analyst, hybrid_rag, knowledge_retriever +5 | infra identifier | MIXED: pre-existing (+10/-3) + W-06/W-07 (+2/-1) |
| `tests/test_phase2_knowledge_and_playbooks.py` | modified | no | tests/test_phase2_knowledge_and_playbooks.py | G | knowledge_retriever, orchestrator, playbook_engine, store +3 | none found | pre-existing only (+15/-5) |
| `tests/test_phase3_ai_analyst.py` | modified | no | ── Mission 4N.32: ngưỡng abstention tất định ở backend ───────────────────────── | G | ai_analyst, schemas | none found | pre-existing only (+33/-2) |
| `tests/test_postgres_persistence_integration.py` | untracked | no | — | G | config_store, db, models, store | none found | pre-existing untracked |
| `tests/test_raw_wazuh_webhook_ingestion.py` | untracked | no | Raw Wazuh webhook ingestion (ADR-29): native Wazuh alert JSON is accepted, stored unchanged inside a queue env… | G | durable_queue, db, models, ingest_envelope +4 | credential-like literal (test fixture); infra identifier | new in W-06/W-07 |
| `tests/test_raw_wazuh_webhook_pg.py` | untracked | no | Raw Wazuh webhook ingestion (ADR-29) on a real, ISOLATED PostgreSQL — JSONB storage of the envelope, idempoten… | G | durable_queue, worker, server, webhook_guard +1 | none found | new in W-06/W-07 |
| `tests/test_real_wazuh_scenarios.py` | modified | no | tests/test_real_wazuh_scenarios.py | G | ai_analyst, analyst_schemas, orchestrator, playbook_engine +2 | none found | pre-existing only (+3/-1) |
| `tests/test_soar_orchestrator_pipeline.py` | modified | no | — | G | approval_store, orchestrator, rule_engine, schemas | infra identifier | pre-existing only (+1/-1) |
| `tests/test_token_optimization_budget.py` | untracked | no | tests/test_token_optimization_budget.py | G | token_budget | none found | pre-existing untracked |
| `tests/test_token_optimization_cache.py` | untracked | no | tests/test_token_optimization_cache.py | G | ai_cache | none found | pre-existing untracked |
| `tests/test_token_optimization_compression.py` | untracked | no | tests/test_token_optimization_compression.py | G | hybrid_rag | none found | pre-existing untracked |
| `tests/test_token_optimization_end_to_end.py` | untracked | no | tests/test_token_optimization_end_to_end.py | G | benchmark_token_optimization | none found | pre-existing untracked |
| `tests/test_token_optimization_prompts.py` | untracked | no | tests/test_token_optimization_prompts.py | G | templates | none found | pre-existing untracked |
| `tests/test_token_optimization_router.py` | untracked | no | tests/test_token_optimization_router.py | G | base, mock_provider, model_router | none found | pre-existing untracked |
| `tests/test_unified_frontend_iam.py` | modified | no | tests/test_unified_frontend_iam.py | G | db, models, rbac_service, server | none found | pre-existing only (+9/-8) |
| `tests/test_w07_envelope_trust_boundary.py` | untracked | no | W-07 (fix for review finding M1): the ingest envelope is untrusted content. Only the queue record decides live… | G | durable_queue, db, models, ingest_envelope +3 | none found | new in W-06/W-07 |
| `tests/test_wazuh_timestamp_parsing.py` | untracked | no | Wazuh timestamp parsing (production HTTP 500: `ValueError: Invalid isoformat string: '2026-11-27T17:59:28.760+… | G | canonical_event, correlation, durable_queue, db +5 | none found | new in W-06/W-07 |

## H. Documentation (15)

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `README.md` | modified | no | 🛡️ SOC-AIsoar-HybridRAG | H |  | none found | pre-existing only (+136/-330) |
| `docs/HANDOFF.md` | modified | no | HANDOFF — cross-session / cross-agent continuity | H |  | none found | all W-06/W-07 (+15/-0) |
| `docs/TASKS.md` | modified | no | TASKS — single task registry | H |  | infra identifier | all W-06/W-07 (+1/-0) |
| `docs/decisions/ADR.md` | modified | no | ADR — architectural decision record | H |  | none found | all W-06/W-07 (+25/-0) |
| `docs/infrastructure/tailscale/CONNECTIVITY_RUNBOOK.md` | untracked | no | RUNBOOK KẾT NỐI (Mission 4N.39) | H |  | none found | pre-existing untracked |
| `docs/infrastructure/tailscale/DEVICE_INVENTORY.md` | untracked | no | DANH MỤC THIẾT BỊ (Mission 4N.39) | H |  | infra identifier | pre-existing untracked |
| `docs/infrastructure/tailscale/FRIEND_INFRASTRUCTURE_ONBOARDING.md` | untracked | no | ONBOARDING HẠ TẦNG ĐỐI TÁC — checklist cho cả hai chủ hạ tầng (Mission 4N.39) | H |  | infra identifier | pre-existing untracked |
| `docs/infrastructure/tailscale/NETWORK_ARCHITECTURE.md` | untracked | no | KIẾN TRÚC MẠNG — SOAR ↔ hạ tầng SOC đối tác qua Tailscale (Mission 4N.39) | H |  | infra identifier; local path | pre-existing untracked |
| `docs/infrastructure/tailscale/NETWORK_FLOW_MATRIX.md` | untracked | no | MA TRẬN LUỒNG MẠNG (Mission 4N.39) | H |  | none found | pre-existing untracked |
| `docs/infrastructure/tailscale/ROLLBACK_PLAN.md` | untracked | no | KẾ HOẠCH ROLLBACK (Mission 4N.39) | H |  | none found | pre-existing untracked |
| `docs/infrastructure/tailscale/SECURITY_REQUIREMENTS.md` | untracked | no | YÊU CẦU BẢO MẬT (Mission 4N.39) | H |  | infra identifier | pre-existing untracked |
| `docs/infrastructure/tailscale/SUBNET_ROUTER_DESIGN.md` | untracked | no | THIẾT KẾ SUBNET ROUTER (Model B) — ĐÁNH GIÁ, KHÔNG ĐƯỢC CHỌN | H |  | infra identifier | pre-existing untracked |
| `docs/infrastructure/tailscale/TAILSCALE_ACCESS_POLICY.hujson` | untracked | no | SOC-AIsoar-HybridRAG — PROPOSED Tailscale policy for the dedicated lab tailnet (Mission 4N.39). | H |  | none found | pre-existing untracked |
| `docs/infrastructure/tailscale/network_flows.json` | untracked | no | { | H |  | none found | pre-existing untracked |
| `integrations/wazuh/README.md` | untracked | no | Wazuh Manager Custom Integration Guide: SOC-AIsoar-HybridRAG | H |  | none found | pre-existing untracked |

## I. Generated / local artifacts

| Path | Git status | Runtime | Function | Group | Uncommitted deps | Flags | Change origin |
|---|---|---|---|---|---|---|---|
| `scripts/audit_knowledge_4n33.py` | untracked | no | scripts/audit_knowledge_4n33.py — Mission 4N.33 Phase 3: kiểm toán NỘI DUNG tri thức Neo4j + ChromaDB. | I | — | infra identifier | pre-existing untracked |
| `scripts/audit_mission_4n14_status.py` | untracked | no | — | I | db | none found | pre-existing untracked |
| `scripts/benchmark_api_isolated_4n32.py` | untracked | no | scripts/benchmark_api_isolated_4n32.py — Mission 4N.32: đo độ trễ API trên PostgreSQL CÔ LẬP (không bao giờ là… | I | db, models, rbac_service, server | none found | pre-existing untracked |
| `scripts/benchmark_baseline_performance_4n28.py` | untracked | no | scripts/benchmark_baseline_performance_4n28.py | I | attack_classifier, hybrid_rag, db, models +4 | infra identifier | pre-existing untracked |
| `scripts/benchmark_capacity_4n2.py` | untracked | no | scripts/benchmark_capacity_4n2.py | I | durable_queue, db, orchestrator | none found | pre-existing untracked |
| `scripts/benchmark_mission4n11_load.py` | untracked | no | scripts/benchmark_mission4n11_load.py | I | bootstrap, db, models, rbac_service +1 | none found | pre-existing untracked |
| `scripts/benchmark_mission4n12_pipeline.py` | untracked | no | scripts/benchmark_mission4n12_pipeline.py | I | endpoint_adapter, waf_adapter, wazuh_adapter, canonical_event +3 | none found | pre-existing untracked |
| `scripts/benchmark_mission4n8_performance.py` | untracked | no | scripts/benchmark_mission4n8_performance.py | I | db, server | none found | pre-existing untracked |
| `scripts/benchmark_stress_and_resilience_4n28.py` | untracked | no | scripts/benchmark_stress_and_resilience_4n28.py | I | approval_store, attack_classifier, hybrid_rag, db +5 | infra identifier | pre-existing untracked |
| `scripts/build_real_alert_dataset_4n33.py` | untracked | no | scripts/build_real_alert_dataset_4n33.py — Mission 4N.33 Phase 2: Real Alert Evaluation Dataset. | I | — | infra identifier | pre-existing untracked |
| `scripts/capture_mission_4n10_screenshots.py` | untracked | no | scripts/capture_mission_4n10_screenshots.py | I | seed_mission4n8_1_synthetic_dataset, db, server | local path | pre-existing untracked |
| `scripts/capture_mission_4n11_screenshots.py` | untracked | no | scripts/capture_mission_4n11_screenshots.py | I | seed_mission4n8_1_synthetic_dataset, bootstrap, db, models +1 | local path | pre-existing untracked |
| `scripts/capture_mission_4n12_screenshots.py` | untracked | no | scripts/capture_mission_4n12_screenshots.py | I | seed_mission4n8_1_synthetic_dataset, bootstrap, db, models +1 | local path | pre-existing untracked |
| `scripts/capture_mission_4n13_screenshots.py` | untracked | no | scripts/capture_mission_4n13_screenshots.py | I | seed_mission4n8_1_synthetic_dataset, bootstrap, db, models +1 | local path | pre-existing untracked |
| `scripts/capture_mission_4n8_1_screenshots.py` | untracked | no | scripts/capture_mission_4n8_1_screenshots.py | I | seed_mission4n8_1_synthetic_dataset, db, server | local path | pre-existing untracked |
| `scripts/capture_mission_4n8_screenshots.py` | untracked | no | scripts/capture_mission_4n8_screenshots.py | I | db, server | local path | pre-existing untracked |
| `scripts/evaluate.py` | modified | no | scripts/evaluate.py | I | base_rag, graph_rag, gemini_models | none found | pre-existing only (+2/-1) |
| `scripts/evaluate_ai_analyst_12_cases.py` | untracked | no | — | I | ai_analyst, hybrid_rag, schemas, token_budget | infra identifier | pre-existing untracked |
| `scripts/evaluate_ai_analyst_live_4n33.py` | untracked | no | scripts/evaluate_ai_analyst_live_4n33.py — Mission 4N.33 Phase 3–5: đánh giá AI Analyst bằng Gemini THẬT | I | graph_rag, ai_analyst, hybrid_rag, ingestion +1 | none found | pre-existing untracked |
| `scripts/evaluate_confidence_calibration.py` | untracked | no | scripts/evaluate_confidence_calibration.py | I | ai_analyst, hybrid_rag, schemas | none found | pre-existing untracked |
| `scripts/evaluate_fp_fn_tradeoff.py` | untracked | no | scripts/evaluate_fp_fn_tradeoff.py | I | ai_analyst, hybrid_rag | none found | pre-existing untracked |
| `scripts/evaluate_grounded_metrics.py` | untracked | no | — | I | hybrid_rag | none found | pre-existing untracked |
| `scripts/evaluate_grounded_rag.py` | untracked | no | — | I | hybrid_rag | none found | pre-existing untracked |
| `scripts/evaluate_knowledge_expansion.py` | untracked | no | scripts/evaluate_knowledge_expansion.py | I | hybrid_rag, knowledge_taxonomy | none found | pre-existing untracked |
| `scripts/evaluate_playbook_governance.py` | untracked | no | scripts/evaluate_playbook_governance.py | I | playbook_catalog | none found | pre-existing untracked |
| `scripts/evaluate_rag_holdout_4n32.py` | untracked | no | scripts/evaluate_rag_holdout_4n32.py — Mission 4N.32: đánh giá truy xuất Hybrid RAG OFFLINE, tách theo partiti… | I | hybrid_rag | none found | pre-existing untracked |
| `scripts/evaluate_rag_strategies.py` | untracked | no | scripts/evaluate_rag_strategies.py | I | hybrid_rag | none found | pre-existing untracked |
| `scripts/evaluate_tp_fp_intelligence.py` | untracked | no | scripts/evaluate_tp_fp_intelligence.py | I | analyst_schemas, attack_classifier, hybrid_rag, investigation_planner +1 | none found | pre-existing untracked |
| `scripts/execute_isolated_rollback_4n2.py` | untracked | no | scripts/execute_isolated_rollback_4n2.py | I | durable_queue, db, models, worker +1 | none found | pre-existing untracked |
| `scripts/gemini_live_probe_4n33.py` | untracked | no | scripts/gemini_live_probe_4n33.py — Mission 4N.33 Phase 1. | I | ai_analyst, gemini_provider | credential-like literal — INSPECT | pre-existing untracked |
| `scripts/inspect_provenance_mission4n24a_2.py` | untracked | no | — | I | db | none found | pre-existing untracked |
| `scripts/remediate_data_provenance_mission4n24a_2.py` | untracked | no | scripts/remediate_data_provenance_mission4n24a_2.py | I | db | none found | pre-existing untracked |
| `scripts/score_ai_eval_4n33.py` | untracked | no | scripts/score_ai_eval_4n33.py — Mission 4N.33: chấm điểm kết quả Gemini thật (inference_results.jsonl). | I | — | none found | pre-existing untracked |
| `scripts/seed_mission4n8_1_synthetic_dataset.py` | untracked | no | scripts/seed_mission4n8_1_synthetic_dataset.py | I | store | none found | pre-existing untracked |
| `scripts/verify_mission4n11_disaster_recovery.py` | untracked | no | scripts/verify_mission4n11_disaster_recovery.py | I | — | local path | pre-existing untracked |
| `scripts/verify_mission4n2_frontend.py` | untracked | no | scripts/verify_mission4n2_frontend.py | I | — | none found | pre-existing untracked |

Untracked content not listed per file (directory → file count). Recommendation: decide per directory whether it is evidence to keep in git, or add it to `.gitignore`; none of it is needed at runtime.

| Directory | Untracked files | Suggested handling |
|---|---|---|
| `docs/archive` | 918 | history (ADR-28); `AGENTS_v2.2.0.md` must never be committed (Neo4j host) |
| `artifacts/gemini_migration` | 147 | generated evidence — keep out of git or commit selected reports |
| `artifacts/mission_4n33` | 35 | generated evidence — keep out of git or commit selected reports |
| `artifacts/mission_4n12` | 29 | generated evidence — keep out of git or commit selected reports |
| `artifacts/mission_4n11` | 28 | generated evidence — keep out of git or commit selected reports |
| `artifacts/mission_4n10` | 27 | generated evidence — keep out of git or commit selected reports |
| `artifacts/mission_4n13` | 24 | generated evidence — keep out of git or commit selected reports |
| `reports/academic` | 20 | generated evidence — keep out of git or commit selected reports |
| `reports/gemini-model-migration` | 19 | generated evidence — keep out of git or commit selected reports |
| `data/evaluation` | 18 | data — review licence/size before committing |
| `artifacts/mission_4n8_1` | 15 | generated evidence — keep out of git or commit selected reports |
| `reports/logs` | 15 | generated evidence — keep out of git or commit selected reports |
| `reports` | 5 | generated evidence — keep out of git or commit selected reports |
| `artifacts/mission_4n9` | 2 | generated evidence — keep out of git or commit selected reports |
| `data` | 2 | data — review licence/size before committing |
| `data/replay` | 2 | data — review licence/size before committing |
| `.github/workflows` | 1 | review |
| `artifacts/token_optimization` | 1 | generated evidence — keep out of git or commit selected reports |
| `docker-compose.staging.yml` | 1 | review |
| `docker-compose.vps.yml` | 1 | review |
| `playbooks/endpoint` | 1 | review |
| `scripts` | 1 | review |
| `soar.bat` | 1 | review |

## Flag review (manual, values not reproduced)

| File | Flag | Finding |
|---|---|---|
| `soar/llm_providers/mock_provider.py` | credential-like literal | mock placeholder value (contains "mock"/"test") — false positive |
| `deploy/scripts/backup_postgres.sh`, `deploy/scripts/restore_postgres.sh` | credential-like literal | `PGPASSWORD` is an environment reference (`${POSTGRES_PASSWORD:-}` shape) — false positive |
| files flagged "infra identifier" | private/tailnet address or `.ts.net` pattern | mostly RFC 1918 example addresses in code/tests; `deploy_to_vm.bat`, `scripts/tailscale/*` and docs name real hosts — owner decides before any push (CLAUDE.md §3) |
| `docs/archive/AGENTS_v2.2.0.md` | Neo4j host | must never be committed |

## Mixed files — how to stage the pre-existing part without touching the working tree

The pre-session content of every mixed file was reconstructed by reversing only the W-06/W-07 replacements
(scratchpad `review/pre/`, all files parse). Origin of the pre-existing content (author, date, mission) is **not recorded in
git** — the owner must confirm it is intended before it becomes a baseline commit.

| File | Pre-existing (HEAD → pre) | W-06/W-07 (pre → now) | Stage pre-existing part with |
|---|---|---|---|
| `soar/orchestrator.py` | +201/−57 | +18/−1 | `git apply --cached PREEXISTING_soar_orchestrator.py.patch` |
| `soar/schemas.py` | +77/−8 | +3/−1 | `git apply --cached PREEXISTING_soar_schemas.py.patch` |
| `soar/ingestion.py` | +2/−2 | +14/−3 | `git apply --cached PREEXISTING_soar_ingestion.py.patch` |
| `tests/test_operational_resilience.py` | +10/−3 | +2/−1 | `git apply --cached PREEXISTING_tests_test_operational_resilience.py.patch` |
| `soar/persistence/store.py` (untracked) | whole file | +16/−8 | `git update-index --add --cacheinfo 100644,$(git hash-object -w pre/soar/persistence/store.py),soar/persistence/store.py` |
| `soar/correlation.py` (untracked) | whole file | +3/−5 | same technique with `pre/soar/correlation.py` |
| `soar/canonical_event.py` (untracked) | whole file | +3/−3 | same technique with `pre/soar/canonical_event.py` |

Afterwards the W-06/W-07 part is staged with `git apply --cached W06_*.patch` (patches regenerated after W-07; the
orchestrator patch then also contains the M1 fix). Never use `git add -A` / `git add .`.

## Proposed commit order (dependency-driven)

Baseline (A-01, owner approval; pre-existing content only):
1. **C** persistence + migrations (`soar/iam/db.py`, `soar/iam/models.py`, `soar/persistence/*`, `alembic.ini`,
   `migrations/env.py`, `migrations/versions/*`) — everything else imports these.
2. **A** core (schemas, normalizer, ingestion, canonical event, config, IAM services, `requirements.txt`).
3. **E** AI and Hybrid RAG (`soar/gemini_models.py`, `llm_providers/*`, `prompts/*`, `model_router.py`, …) — check that
   `llm_providers/openai_provider.py` is unreachable (Gemini-only rule) before committing it.
4. **D** worker, queue, orchestration (`soar/worker.py`, `soar/__main__.py`, `orchestrator.py`, `governance/*`, …).
5. **F** integrations and deployment (`integrations/wazuh/*`, `soar/adapters/*`, `soar/edr/*`, `deploy/*`).
6. **B** API and dashboard (`soc_dashboard/routes/*`, `iam_*`, `core.py`, `web/*`).
7. **G** tests that exercise the baseline.
8. **Gate:** `git archive HEAD` into an empty folder → import `soc_dashboard.server`, `soar.worker`,
   `soar.wazuh_indexer.puller`; `alembic heads`; full test suite. Only then continue.

Changes from 2026-11-27/28 (already reviewed):
9. `feat(webhook)`: raw Wazuh envelope (ADR-29) + W-07 trust-boundary fix.
10. `fix(ingestion)`: Python-version-independent timestamps (ADR-30) — after 9, because its tests read `payload["raw"]`.
11. **H** documentation (ADR-29/30 stay PROPOSED until approved; TASKS, HANDOFF, this inventory).
12. **I** artifacts/reports: separate decision (keep out of git, or commit selected evidence).
