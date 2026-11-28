# Test Isolation Report

> Ngày: 2026-11-07 (Mission 3). Commit: `c2ab3dc` (guard đầu tiên) → `970d6a0` (isolation chặt) → `96d62df` (fixture LLM).
> Kết quả cuối: **200 passed, 1 skipped, 0 failed** (9.5 s); 0 kết nối ra ngoài; dữ liệu thật không đổi.

## 1. Vấn đề ban đầu

| Vấn đề | Bằng chứng | Hậu quả |
|---|---|---|
| `tests/test_real_wazuh_scenarios.py` dùng `live_enrichment_enabled=True` | Plugin chặn mạng độc lập: 34 lần thử kết nối (Gemini API, Neo4j cloud) | Gọi Gemini có chi phí; kết nối Neo4j production; `chroma_db/` bị ghi |
| Guard v1 (`c2ab3dc`) chặn mạng nhưng code nuốt exception → test vẫn PASS | Full suite báo "blocked 40 attempts" nhưng 0 fail | Vi phạm bị che, không ai phải sửa |
| Mặc định `allow_live=True` ở `PlaybookEngine.run`, 16 `execute()`, `KnowledgeRetriever.retrieve_for_alert` | Guard v2: 7 test khác (`test_phase2_knowledge_and_playbooks` ×5, `test_waf_playbooks`, `test_phase1…fallback`) tạo Neo4j driver thật | Bất kỳ caller nào quên tham số → truy vấn Neo4j production |
| Import side effect: `RecommendationStore()` singleton khởi tạo lúc import | Trace import: mọi `import soar.*` mở `data/recommendations.db` (rw) và chạy CREATE/ALTER | Test/UI/health check chạm DB thật chỉ vì import |
| Webhook test (`TestClient(app)`) dùng store singleton → DB thật | Bản ghi `test-idempotency-001` (2026-11-04) nằm trong DB thật | Dữ liệu test lẫn vào DB vận hành |
| `app.py` (UI cũ) tạo Neo4j driver + DNS lúc import; `base_rag` tạo Gemini client lúc import | Trace import | Không test nào import `app.py`; ghi nhận, không sửa |

## 2. Thiết kế cô lập (`tests/conftest.py`)

Mặc định **offline** cho mọi test:
1. **Env trước mọi import:** `SOAR_RECOMMENDATION_DB` → SQLite tạm của phiên; `CHROMA_DB_DIR` → thư mục không tồn tại; `SOAR_ENABLE_LIVE_ENRICHMENT=false`.
2. **Mạng:** chặn DNS/connect ra ngoài loopback → `LiveServiceBlocked`.
3. **Neo4j:** `neo4j.GraphDatabase.driver` bị thay → `LiveServiceBlocked`.
4. **Dữ liệu thật:** `sqlite3.connect` tới `data/recommendations.db` / `chroma_db/` ở chế độ ghi và `chromadb.PersistentClient` trên `chroma_db/` → `LiveServiceBlocked`. Đọc `mode=ro` được phép.
5. **Fail rõ ràng:** fixture autouse ghi nhận mọi vi phạm của test (kể cả khi code bắt exception) → `pytest.fail("Offline test attempted live/real-data access: …")`.
6. **Bằng chứng quan sát:** snapshot mtime/size + digest nội dung (đọc ro) của DB thật và `chroma_db/` đầu/cuối phiên; khác nhau → phiên test thất bại. Dòng tổng kết `[isolation] …` in mỗi lần chạy.

Fixture dùng lại: `tmp_store`, `tmp_chroma_dir`, `mock_gemini` (FakeLLM đếm lượt gọi), `mock_embeddings` (embedding xác định), `mock_neo4j_driver` (driver giả ghi lại query/params/access mode, có thể ném lỗi; `execute_write` luôn fail). Dọn dẹp qua `tmp_path`/`monkeypatch`.

Sửa mã nguồn để cô lập được:
- Singleton store lazy (`_LazyRecommendationStore`) — import không mở DB (test `test_recommendation_store_singleton_is_lazy_and_does_not_open_db_on_import`, chạy subprocess).
- Mặc định `allow_live=False` (test `test_knowledge_retriever_default_is_offline`).
- Test cũ chuyển sang mock: `test_real_wazuh_scenarios` (stub ContextEngine + AIAnalyst không LLM + Neo4j giả `ServiceUnavailable`), `test_phase1…fallback` (Neo4j giả), 3 file patch `lookup_indicator`.

## 3. Phân loại test (marker tự gán theo file)

| Loại | Marker | Số test | File |
|---|---|---|---|
| Unit | `unit` | 12 | test_waf_playbooks, test_two_dashboard_core |
| Mock | `mock` | 36 (gồm 1 live) | test_knowledge_base_dry_run, test_knowledge_base_mock_import, test_phase2_context_engine, test_phase3_ai_analyst, test_real_wazuh_scenarios |
| Offline integration | `offline_integration` | 124 | test_phase1_*, test_phase2_knowledge_and_playbooks, test_hybrid_rag_and_grounding, test_knowledge_base_offline_evaluation, test_soar_orchestrator_pipeline, test_two_dashboard_api, test_wazuh_dataset_replay, test_operational_resilience |
| End-to-end offline | `e2e` | 29 | test_end_to_end_offline, test_soc_l1_workflow (pipeline + AppTest UI) |
| Live | `live_gemini`, `live_neo4j` | 1 (`test_live_gemini_integration_smoke`) | — |

Chạy theo loại: `pytest -m unit`, `pytest -m "not e2e"`, …

## 4. Cổng cho live test
Live test chỉ chạy khi **tất cả** đúng; nếu không → SKIP kèm lý do:
1. `SOAR_LIVE_TESTS=1`
2. `SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY` (xác nhận mọi ghi dữ liệu chỉ vào môi trường test)
3. Gemini: có `GOOGLE_API_KEY`/`GEMINI_API_KEY`. Neo4j: `SOAR_TEST_NEO4J_URI/USERNAME/PASSWORD/DATABASE` của **DB test riêng** (không dùng `NEO4J_*` production)
4. Test có marker `live_gemini` / `live_neo4j`

Đã kiểm chứng: mặc định → skip; chỉ `RUN_GEMINI_INTEGRATION=1` (cờ cũ) → vẫn skip; `SOAR_LIVE_TESTS=1` thiếu xác nhận → skip "cần SOAR_LIVE_TEST_CONFIRM…". Khi bật live mode, các guard (mạng/Neo4j/dữ liệu thật) được gỡ cho toàn phiên — chỉ chạy `-m "live_gemini or live_neo4j"`.

## 5. Bằng chứng quan sát (độc lập với conftest)

Script ngoài tiến trình (`observe_run.py`, scratchpad) chạy full suite và quan sát:

| Lớp | Phương pháp | Kết quả |
|---|---|---|
| Hệ điều hành | `netstat -ano` lấy mẫu mỗi 200 ms, lọc theo cây process pytest | **0** kết nối TCP ra ngoài (50 mẫu) |
| Socket | Plugin `netblock` nạp bằng `-p` (độc lập conftest) | **0** lời gọi lọt xuống socket |
| File | mtime/size `data/recommendations.db`, `chroma_db/chroma.sqlite3`, HNSW `*.bin`; digest nội dung bảng recommendations (đọc ro) | **không đổi**; 11 bản ghi, 24 chunk |
| Conftest | `[isolation]` | 0 lần truy cập live / dữ liệu thật |

Đối chứng dương tính: cùng plugin `netblock` trên code trước khi sửa ghi nhận 34 lần thử (Gemini API, Neo4j cloud).

## 6. Thay đổi số lượng test
Baseline 167 passed / 1 skipped → **200 passed / 1 skipped**: +32 (`test_operational_resilience.py`), +1 (`test_recommendation_store_singleton_is_lazy…`); test hermetic cũ được viết lại thành `test_suite_isolation_guards_block_live_access_and_real_data` (cùng số lượng). Không test nào bị xóa hay bị nới assertion.
