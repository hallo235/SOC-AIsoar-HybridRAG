# SOC L1 Workflow — SOC-AIsoar-HybridRAG

> Cập nhật 2026-11-07 (commit `dd9519a`, `c2ab3dc`). Mô tả quy trình **đang chạy trong code**, không phải mong muốn.
> Số liệu thời gian: đo thật trên 8 alert `datatest.zip`, chế độ offline (live tắt), store SQLite tạm.

## 1. Quy trình làm việc của SOC L1 trên console

```
Mở console (http://127.0.0.1:8501)
  └─ KPI strip: Total / Critical / High / Medium-Low / Pending / AI analyzed (Gemini) / Escalated / System health
      └─ Tab "Alert Queue & Investigation"
          1. Queue đã sắp: alert mở trước → Priority (P1..P4) → Severity → mới nhất
          2. Lọc: Severity · Status · Rule ID · Time window (event time) · Search (IP, rule, URL/payload, CRS msg, log)
          3. Chọn 1 dòng → Investigation Workspace mở ngay bên dưới (cùng tab)
          4. Đọc theo thứ tự 1→15 (tóm tắt → severity → tài sản → mạng → log → rule → MITRE → AI → evidence
             → Hybrid RAG → playbook → bước điều tra → escalation → audit)
          5. Làm checklist bước điều tra của playbook (trong phiên), ghi chú kết quả bằng "Lưu ghi chú"
          6. Quyết định: Acknowledge / Escalate to L2 / Mark false positive / Approve recommendation (not executed) / Resolve
```

- **Priority** (tính từ dữ liệu): P1 = CRITICAL, hoặc HIGH + tấn công có thể thành công (HTTP 2xx); P2 = HIGH; P3 = MEDIUM; P4 = LOW hoặc đã đóng.
- **Escalation guidance** là hướng dẫn, hệ thống **không tự escalate**:
  - `ESCALATE` khi có tiêu chí MET: HTTP 2xx với payload tấn công · CRITICAL / Wazuh level ≥ 12 · rule tương quan (`group=correlation` hoặc `rule.frequency`) · lớp RCE/webshell/upload · tri thức đề xuất playbook khác phân loại log · thiếu bằng chứng trên alert HIGH+.
  - `REVIEW` khi alert HIGH+ còn tiêu chí UNKNOWN/REVIEW (vd lệch MITRE giữa tag Wazuh và tri thức).
  - `L1_CONTINUE` khi không có tiêu chí nào; điều kiện `[Playbook]` (vd "response body chứa lỗi SQL") luôn UNKNOWN vì không có trong alert — L1 phải tự kiểm tra.
  - `rule.firedtimes` là bộ đếm tích lũy của Wazuh manager (mọi nguồn) → chỉ hiển thị, **không** dùng làm căn cứ "lặp lại".
- **Ba trạng thái playbook tách biệt**: AI/engine recommendation · Analyst approved (ghi case note `[RECOMMENDATION_APPROVED]`, không bị ghi đè bởi thao tác sau) · Action executed (luôn `No` — advisory only).
- **Bản ghi cũ** (tạo trước engine hiện tại): workspace đánh giá lại bằng `pipeline_trace` (dry-run, không ghi DB) và cảnh báo nếu playbook đã lưu khác engine hiện tại. Trên DB hiện tại: 3/11 bản ghi lệch (100206, 100210, 100203 — đúng 3 lỗi phân loại cũ đã sửa ở `2c50f0d`).

## 2. Pipeline xử lý alert (orchestrator)

Luồng thực tế: `Wazuh alert → INGESTION (validation + normalization + dedup) → GRAPH_ENRICHMENT (Hybrid RAG: log + vector + graph → fusion) → RULE_EVALUATION → AI_REASONING → PLAYBOOK_EXECUTION → ACTION_DISPATCH (approval request) → RECOMMENDATION_GENERATION (SQLite) → Human review (UI) → Case/Audit`.

Không thêm stage mới. Thay đổi trong phiên: mỗi stage có `duration_ms`; trạng thái được chuẩn hóa sang thang SUCCESS / DEGRADED / SKIPPED / FAILED / NOT_RUN (`normalized_status`); kết quả phân tích, pipeline stages và audit trail được lưu kèm recommendation (trong `playbook_json`, không đổi schema).

| Stage | Input → Output | Thời gian (median / max) | Lỗi & trạng thái | Retry | Idempotency | Logging / trace |
|---|---|---|---|---|---|---|
| INGESTION | raw JSON → `NormalizedAlert` + fingerprint | 1.10 / 2.65 ms | Schema lỗi → `FAILED`, pipeline dừng, trả `status=ERROR`; trùng → `DUPLICATE` (=SKIPPED) | Không (lỗi dữ liệu, retry vô ích) | Fingerprint (sha256 các trường ổn định) + alert_id, kiểm tra trong bộ nhớ **và** SQLite → replay sau restart vẫn `DUPLICATE` (đo: 1.3 ms, 1 SELECT) | Audit `ingest_and_normalize` |
| GRAPH_ENRICHMENT (Hybrid RAG) | NormalizedAlert → evidence đã fuse + `hybrid_status` + trạng thái từng retriever | 0.94 / 98.96 ms (lần đầu dựng index BM25) | Exception → `FAILED`; retriever lỗi → hybrid `DEGRADED`; không phân loại được → `INSUFFICIENT_EVIDENCE`. Stage ghi `hybrid_status` và `retrievers` | Graph live: fallback mapping tĩnh (ghi rõ `DEGRADED`); semantic lỗi → BM25 | Thuần hàm, không ghi | Audit `retrieve_graph_context` |
| RULE_EVALUATION | alert + evidence → verdict, severity, risk_score, confidence (heuristic) | 0.39 / 0.96 ms | Deterministic | — | Thuần hàm | Audit `evaluate_rule` |
| AI_REASONING | alert + context → AnalystResult | 4.79 / 5.26 ms (offline) | Live tắt → `SKIPPED` (Gemini không gọi) **và** sinh phân tích deterministic, lưu với `mode=deterministic_offline`. Live lỗi → `FAILED` | LLM: `max_retries=1`, timeout 5 s (graph_rag) | — | Audit `analyze_threat` |
| PLAYBOOK_EXECUTION | alert → playbook (classifier trước, matcher cũ fallback) + steps advisory | 0.22 / 0.28 ms | Exception → `FAILED` | — | Thuần hàm | Audit `execute_playbook` |
| ACTION_DISPATCH | verdict → approval request `PENDING` | 0.10 / 0.13 ms | Không thực thi hành động | — | — | Audit `create_approval_request` |
| RECOMMENDATION_GENERATION | tất cả → bản ghi SQLite | 18.75 / 19.10 ms | Exception lan ra ngoài (không che) | — | `save_recommendation` kiểm tra id / fingerprint / alert_id trước khi INSERT | Audit `create_recommendation` |

End-to-end offline: median **26.5 ms**, max 126.1 ms (n=8).

## 3. Hiệu năng — kiểm tra có bằng chứng

| Câu hỏi | Kết quả đo | Quyết định |
|---|---|---|
| UI bị treo do xử lý đồng bộ? | Rerun 648 ms, ~632 ms là kiểm tra Neo4j mỗi lần rerun | **Đã sửa**: bỏ kiểm tra tự động; health cache 60 s, Neo4j chỉ probe khi bấm nút → rerun **169 ms** |
| Truy vấn DB lặp lại? | 6 SELECT + 1 INSERT mỗi alert (kiểm tra trùng ở orchestrator và store) | Giữ nguyên: mỗi SELECT < 1 ms, thời gian stage do commit SQLite; tối ưu không có lợi đo được |
| Parse lại log nhiều lần? | UI đánh giá lại mỗi bản ghi 1 lần (~15 ms), cache theo nội dung bản ghi | Giữ cache `st.cache_data` |
| Gọi embedding không cần thiết? | Offline: 0 lần (BM25) | — |
| Gọi Gemini lặp cho cùng dữ liệu? | **Live (chưa kiểm chứng):** mỗi alert = ContextEngine → `query_graph_rag` (LLM sinh Cypher + LLM trả lời) + AI Analyst = **3 lượt Gemini**; câu hỏi sinh Cypher được dựng từ dữ liệu alert (attacker-controlled) | Chưa đổi (không kiểm chứng live được). Đề xuất: ở orchestrator chỉ dùng Cypher tham số hóa của `KnowledgeRetriever`, bỏ đường LLM-Cypher |
| Neo4j truy vấn quá rộng? | Truy vấn tham số hóa có `LIMIT 5`; Cypher từ LLM bị guard `LIMIT ≤ 50`, timeout 5 s, READ tx | — |
| Context quá nhiều? | Fusion giữ tối đa 12 evidence; context LLM cắt 6000 ký tự | — |

## 4. Trạng thái & lỗi

- Thang thống nhất: `SUCCESS` / `DEGRADED` / `SKIPPED` / `FAILED` / `NOT_RUN`. Ánh xạ từ trạng thái orchestrator (`soar/orchestrator.py: STAGE_STATUS_MAP`): COMPLETED/PENDING_APPROVAL → SUCCESS, PARTIAL/NO_CONTEXT → DEGRADED, DUPLICATE/SKIPPED → SKIPPED, FAILED → FAILED, IN_PROGRESS → NOT_RUN.
- Graph RAG tắt: mục 11 của workspace hiển thị `graph_rag SKIPPED` + **tác động** ("thiếu ngữ cảnh đồ thị; MITRE chỉ từ mapping tĩnh"); mục 9 liệt kê ở "Missing information". Không che trạng thái DEGRADED.
- Phân tích offline hiển thị `DETERMINISTIC_ONLY (LLM not called)` thay vì `ERROR` (AIAnalyst trả `ERROR` khi không có client — đó là "không gọi LLM", không phải lỗi phân tích).
- Task TSK-02 của case phản ánh `hybrid_status` thật (không còn COMPLETED cố định).

## 5. System Health

Tab "System Health": 9 thành phần (Streamlit, Starlette, webhook, orchestrator, SQLite, ChromaDB, Neo4j, embedding, Gemini) × 4 mức `reachable / authenticated / operational / integration_verified`, kèm thời điểm kiểm tra, latency, lỗi gần nhất. Quy tắc:
- HTTP 200 chỉ là *reachable*; *operational* cần thao tác đọc thành công (`/api/health` JSON `ready`, `SELECT count`, `RETURN 1`).
- Webhook: GET vào route POST-only, 405 = route tồn tại; **không POST alert** (sẽ ghi DB).
- SQLite/Chroma mở `mode=ro`; Gemini/embedding không gọi API (chi phí) → `NOT_CHECKED`; Neo4j probe chỉ khi bấm nút.
- Kết quả hiện tại (2026-11-07): 6/9 OPERATIONAL; Neo4j, embedding, Gemini = NOT_CHECKED (live tắt — chưa kiểm chứng, không phải lỗi).
