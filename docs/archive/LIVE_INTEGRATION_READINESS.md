# Live Integration Readiness — Gemini · Neo4j · Embedding

> Ngày: 2026-11-07 (Mission 3). **Live integration vẫn TẮT và CHƯA được kiểm chứng.** Tài liệu này mô tả thiết kế đã
> rà soát, các thay đổi đã làm (offline, có test) và kế hoạch kiểm chứng live có kiểm soát.

## 1. Gemini

| Hạng mục | Hiện trạng |
|---|---|
| Cấu hình | `GOOGLE_API_KEY`/`GEMINI_API_KEY`, `GEMINI_MODEL`; chỉ tạo client khi `SOAR_ENABLE_LIVE_ENRICHMENT=true` |
| Vòng đời client | AIAnalyst: 1 client / instance orchestrator. `graph_rag`: LLM khởi tạo lazy (`get_llm`), chỉ dùng cho tab Knowledge Q&A và chế độ legacy |
| Timeout / retry | AIAnalyst `timeout=20s, max_retries=1`; graph_rag `timeout=5s, max_retries=1` + 1 fallback model |
| Rate limit | Không có hàng đợi/limiter phía client. Lỗi 429 được **phân loại** `rate_limit` (`classify_llm_error`), alert vẫn có kết quả deterministic, trạng thái `ERROR` (không giả thành công) |
| Lỗi | Phân loại `rate_limit / timeout / auth / unavailable / other`; fallback deterministic grounded (`analysis_mode=deterministic_fallback_after_llm_error`) |
| Theo dõi token / chi phí | **Mới:** `model_metadata` ghi `llm_calls`, `input_tokens`, `output_tokens`, `total_tokens`, `llm_latency_ms` (nếu SDK trả `usage_metadata`); được lưu vào `analysis` của recommendation |
| Prompt injection | Alert/evidence đặt trong `<<<UNTRUSTED_DATA>>>`; evidence nghi injection bị loại; **mới:** trường văn bản của alert (description, url, user_agent, full_log) được quét và gắn cờ `alert:<field>` |

### 1.1 Phân tích "3 lượt Gemini / alert"

Luồng live cũ (đo bằng mock, `test_legacy_llm_cypher_mode_costs_two_extra_llm_calls`):

| # | Lời gọi | Mục đích | Có cần không? |
|---|---|---|---|
| 1 | `ContextEngine` → `query_graph_rag` → LLM sinh Cypher | Câu hỏi chứa `ip=<giá trị từ alert>` | **Không an toàn**: dữ liệu attacker vào prompt sinh truy vấn; thay được bằng template |
| — | `query_vector_database` → embedding | vector context cho câu trả lời | **Lãng phí** (kết quả chỉ dùng cho lượt 2) |
| 2 | LLM viết câu trả lời | `answer` | **Lãng phí**: `ContextEngine.enrich` chỉ dùng `graph_data`, `answer` chỉ được kiểm tra chuỗi "[LỖI" |
| 3 | AIAnalyst | Phân tích có cấu trúc | Cần |

**Đã làm (commit `96d62df`):** `ContextEngine` mặc định dùng **template Cypher tham số hóa** (`ip`, `process`; giá trị chỉ đi vào `$value`), không LLM, không embedding. Chế độ cũ giữ dưới dạng opt-in `SOAR_CONTEXT_ENGINE_MODE=llm_cypher`.
Kết quả (mock, `test_live_path_makes_exactly_one_gemini_call_per_alert_in_template_mode`): **1 lượt Gemini / alert**; replay alert trùng → 0 lượt mới.
Độ chính xác: lượt 1 cũ sinh truy vấn không xác định từ câu hỏi chung chung; template truy vấn đúng thực thể IP/process theo schema → không làm mất thông tin đã dùng (graph_data). Chưa so sánh được trên graph thật (graph từng được báo cáo là rỗng).
Chống gọi lặp: UI Streamlit không gọi Gemini khi rerun (chỉ nút "Phân tích" của Knowledge Q&A, chỉ chạy ở lần bấm); orchestrator dedup theo fingerprint bền vững → không phân tích lại alert trùng. Cache kết quả theo nội dung không cần thêm (dedup đã phủ trường hợp này).

## 2. Neo4j

| Hạng mục | Hiện trạng |
|---|---|
| Kết nối | `KnowledgeRetriever`: driver singleton (pool của driver), `connection_timeout`, `max_connection_lifetime=300`. `graph_rag.run_read_only_cypher`: driver theo lượt (đóng sau mỗi lần) |
| Read-only | `graph_rag`: guard tĩnh + `execute_read` + `default_access_mode=READ`. **Mới:** `KnowledgeRetriever` cũng dùng `default_access_mode="READ"` (trước: session mặc định WRITE) |
| Timeout truy vấn | `Query(timeout=…)` ở cả hai đường (**mới** cho KnowledgeRetriever) |
| Cypher validation | `soar/cypher_guard.py` (chặn CREATE/MERGE/DELETE/SET/CALL/LOAD CSV/apoc/nhiều statement; LIMIT ≤ 50) |
| Parameterization | KnowledgeRetriever + template ContextEngine: 100% tham số; giá trị IP được validate định dạng trước khi truy vấn (`test_template_lookup_rejects_injected_ip_value_without_querying`) |
| Cypher từ LLM | Chỉ còn ở Knowledge Q&A (câu hỏi do analyst gõ) và chế độ legacy; luôn qua guard + READ (`test_llm_generated_write_cypher_is_blocked_before_neo4j`) |
| Lỗi | Unavailable → mapping tĩnh, Graph RAG `DEGRADED`; sai credential → lỗi `AuthError` được báo, không che |
| Mặc định | `allow_live=False` ở mọi API retriever/playbook |

## 3. Embedding

| Hạng mục | Hiện trạng |
|---|---|
| Model | `EMBEDDING_MODEL` (mặc định `models/gemini-embedding-001`) cho `graph_rag`; `base_rag`/`ingest_log_chroma`/`scripts/ingest_knowledge.py` dùng `gemini-embedding-2` rồi fallback `-001` |
| Số chiều index | Collection `langchain`: **3072**, 24 chunk |
| Danh tính model trong index | **Không được ghi** (không có `embedding_model` trong collection metadata) → **không xác minh được** vector cũ do model nào tạo; trộn model khác không gian vector sẽ cho kết quả sai **im lặng** |
| Timeout / lỗi | Semantic lỗi → BM25 lexical, `vector_rag DEGRADED` (`test_embedding_unavailable_degrades_to_lexical_and_is_not_success`) |
| Health | **Mới:** System Health hiển thị `dim=[3072]` và cảnh báo thiếu metadata model |

Không thay model, không rebuild `chroma_db/` (chưa có backup + đánh giá tương thích).

## 4. Kế hoạch kiểm chứng live có kiểm soát

Điều kiện chung: môi trường/DB **test** riêng; chỉ chạy bằng tay; ghi kết quả vào `TEST_REPORT.md`.

1. **Chuẩn bị:** backup `chroma_db/` (copy thư mục khi dịch vụ dừng) và `data/recommendations.db`; tạo Neo4j instance/DB **test**; đặt `SOAR_TEST_NEO4J_*`.
2. **Gemini smoke:** `SOAR_LIVE_TESTS=1 SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY pytest -m live_gemini -rs` — ghi lại token usage/latency từ `model_metadata`.
3. **Neo4j read-only:** viết test `@pytest.mark.live_neo4j` dùng `SOAR_TEST_NEO4J_*`: `RETURN 1`, template `ip`/`process`, xác nhận `execute_write` không được dùng, đo latency.
4. **Embedding identity:** gọi `embed_query` với từng model ứng viên, so khớp số chiều 3072 và độ tương đồng với vector đã lưu của 1–2 chunk đã biết; chỉ khi khớp mới bật semantic search. Ghi `embedding_model` vào collection metadata khi ingest lại (sau backup).
5. **End-to-end:** khởi động một instance Starlette **riêng** với `SOAR_RECOMMENDATION_DB=<db test>` + `SOAR_ENABLE_LIVE_ENRICHMENT=true` + `SOAR_WEBHOOK_TOKEN`, gửi 8 alert `datatest.zip`, kiểm tra 1 lượt Gemini/alert, Hybrid RAG `SUCCESS` khi graph live trả dữ liệu, `executed=false`.
6. **Chỉ sau đó** cập nhật cột "integration verified" và tài liệu; không bật live trên dịch vụ vận hành trước khi các bước trên đạt.
