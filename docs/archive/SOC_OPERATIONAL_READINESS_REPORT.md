# SOC Operational Readiness Report — SOC-AIsoar-HybridRAG

> Phiên: 2026-11-07 (Mission 2 — SOC L1 experience, workflow & operational readiness).
> Commit nền `2c50f0d` → checkpoint `dd9519a`, `c2ab3dc` + commit tài liệu. **Không push.**
> Mọi số liệu dưới đây là kết quả chạy thật trong phiên; live Gemini/Neo4j **không** được bật.

## 1. Kiến trúc sau tối ưu

```
Wazuh ──webhook──> Starlette (soc_dashboard, :8765) ──┐
datatest.zip / replay ────────────────────────────────┤
                                                      ▼
SOAROrchestrator: INGESTION (validate+normalize+dedup) → GRAPH_ENRICHMENT = Hybrid RAG
  (log evidence + vector BM25/semantic + graph live/static → fusion: injection screen → dedup theo trust
   → ranking + trust cap → conflict → allowlist ID đã xác minh) → RULE_EVALUATION → AI_REASONING
  (Gemini nếu bật; nếu không: deterministic, gắn nhãn) → PLAYBOOK_EXECUTION → ACTION_DISPATCH (approval PENDING)
  → RECOMMENDATION (SQLite; kèm analysis, pipeline_stages+duration, audit_trail, hybrid_rag)
                                                      ▼
Streamlit SOC L1 Console (:8501) — soar/soc_view.py (view-model thuần) + soar/system_health.py
  KPI thật → Alert Queue (ưu tiên/lọc/phân trang) → Investigation Workspace 15 mục → quyết định analyst
  (advisory only; không có nút thực thi block/isolate/kill)
```

## 2. Vấn đề UX/UI phát hiện (chi tiết: `SOC_L1_UX_AUDIT.md`)
- Queue và điều tra tách tab; một alert rải trên 5 sub-tab (≥ 3 thao tác/alert).
- Giá trị bịa: port `443`, host `localhost`, playbook `WAF-001`, FP "Low…", "tri thức được truy xuất từ Vector Store & Neo4j" khi không có.
- Confidence của rule_engine trình bày như của AI; output offline gọi là "AI Analyst".
- Nút "Simulate Block" ghi "IP … blocked" — ngụ ý đã thực thi.
- Sidebar "🟢 Ready" cố định; kiểm tra Neo4j ở mỗi rerun (632 ms).
- 11 bản ghi lưu từ bộ phân loại cũ hiển thị không cảnh báo (3 bản sai playbook).
- Payload log render bằng markdown (rủi ro tải tài nguyên ngoài trong trình duyệt analyst).
- Simulator có lựa chọn `"rce"` không tồn tại → bấm không có tác dụng.

## 3. Thay đổi giao diện
- KPI strip 8 chỉ số từ dữ liệu thật: Total, Critical, High, Medium/Low, Pending, AI analyzed (**chỉ Gemini**), Escalated, System health (x/9 OPERATIONAL). Empty state khi không có dữ liệu.
- Alert Queue: Priority, Severity, Event time, Alert ID, Rule ID, Alert name, Source IP, Destination, Host/agent, Category, AI assessment (ghi nguồn), Status; lọc severity/status/rule/time window/search (gồm URL, CRS msg, log); phân trang 25/50/100; chọn dòng → workspace mở ngay bên dưới.
- Investigation Workspace 15 mục theo thứ tự yêu cầu; nhãn `OBSERVED / RETRIEVED / INFERENCE / UNKNOWN`; banner chế độ phân tích; cảnh báo bản ghi cũ lệch engine hiện tại.
- Evidence Viewer: id, loại (Log / Vector RAG / Graph RAG / Playbook), verification (OBSERVED_LOG / CURATED / UNVERIFIED), nguồn, score, method, vị trí, trích đoạn, provenance đầy đủ, alert liên quan, thời điểm.
- Playbook Workspace: id, tên, rule khớp, evidence khớp, lý do, quy trình, expected findings, risk/FP checks, hành động advisory, closure; ba trạng thái **AI recommendation / Analyst approved / Action executed (No)**.
- Escalation guidance với tiêu chí MET / NOT_MET / REVIEW / UNKNOWN; System Health tab; theme tối, màu chỉ cho severity/status; nội dung log luôn escape.

## 4. Thay đổi pipeline
- Mỗi stage có `duration_ms`; trạng thái chuẩn hóa SUCCESS/DEGRADED/SKIPPED/FAILED/NOT_RUN (`STAGE_STATUS_MAP`).
- Lưu `analysis` (`mode=gemini | deterministic_offline | none`), `pipeline_stages`, `audit_trail`, `confidence_source` trong `playbook_json` — **không đổi schema SQLite**.
- Khi Gemini tắt: AI stage vẫn `SKIPPED`, nhưng phân tích deterministic được tạo và gắn nhãn "KHÔNG phải kết quả LLM".
- IP tấn công không còn fallback sang `agent.ip`.
- Đo thật (offline, 8 alert): end-to-end median 26.5 ms; dedup idempotent qua restart (DUPLICATE, 1.3 ms).

## 5. Thay đổi Hybrid RAG (test trước → 4 fail, sau → pass)
- Source trust: `unverified_knowledge` không bao giờ xếp trên bằng chứng log trực tiếp.
- Allowlist MITRE/Playbook chỉ từ evidence đã xác minh.
- `DEGRADED` khi tri thức hỗ trợ chỉ đến từ nguồn chưa xác minh.
- Dedup giữ bản từ nguồn tin cậy nhất.
- Không đổi: provenance, prompt-injection filter, INSUFFICIENT_EVIDENCE, không fallback ngẫu nhiên. Không tự nâng confidence.

## 6. Cải tiến hiệu năng
| Hạng mục | Trước | Sau |
|---|---|---|
| Streamlit rerun (AppTest) | 648 ms | **169 ms** |
| Render lần đầu (AppTest) | 7 316 ms | 3 347 ms (import lazy base_rag/graph_rag/chroma) |
| Full pytest | 25–105 s (dao động do gọi mạng) | **13.8 s** |
| Không tối ưu (có số đo): 6 SELECT/alert (< 1 ms mỗi câu), commit SQLite ~18 ms | — | giữ nguyên |

## 7. Cải tiến bảo mật
- Payload log không bao giờ render thành markdown/HTML (escape; code block; bảng).
- Bỏ nút gây hiểu nhầm "Simulate Block"; không có nút thực thi hành động; `executed=false` mọi bản ghi.
- Health check chỉ đọc: SQLite/Chroma `mode=ro`, webhook probe GET (405) không POST, không gọi Gemini, không trả secret; bỏ password mặc định `"password"`.
- Tri thức chưa xác minh không cấp phép ID và không vượt bằng chứng alert.
- `agent.ip` không còn bị đề xuất làm mục tiêu BLOCK.
- Bộ test kín: chặn kết nối ra ngoài; ngăn test ghi `chroma_db/` và gọi Gemini/Neo4j (có chi phí).
- Không ghi DB thật: `data/recommendations.db` mtime 2026-11-06 20:01 (trước phiên); UI test chạy trên bản sao, hash DB thật không đổi.

## 8. File thay đổi
Sửa: `soc_ui.py`, `soar/hybrid_rag.py`, `soar/orchestrator.py`, `soar/recommendation/store.py`, `soar/schemas.py`, `soar/normalizer.py`, `docs/HYBRID_RAG_ARCHITECTURE.md`, `docs/IMPLEMENTATION_REPORT.md`, `docs/TEST_REPORT.md`.
Mới: `soar/soc_view.py`, `soar/system_health.py`, `.streamlit/config.toml`, `tests/conftest.py`, `tests/test_soc_l1_workflow.py`, `docs/SOC_L1_UX_AUDIT.md`, `docs/SOC_L1_WORKFLOW.md`, `docs/SOC_OPERATIONAL_READINESS_REPORT.md`.

## 9. Kết quả test trước / sau
| | Trước (`2c50f0d`) | Sau |
|---|---|---|
| pytest | 140 passed, 1 skipped, 0 failed | **167 passed, 1 skipped, 0 failed** (13.78 s) |
| Test mới | — | 27 (`tests/test_soc_l1_workflow.py`) |
| AppTest console | 0 exception (UI cũ) | 0 exception, 11 alert, lọc, 3 hành động trên DB tạm, Inspector, Health |
| Nhãn datatest (8 alert) | 8/8 | 8/8 (qua toàn pipeline orchestrator) — không phải benchmark accuracy |

## 10. Trạng thái dịch vụ (health check chỉ đọc, 2026-11-07)
| Thành phần | Trạng thái | Ghi chú |
|---|---|---|
| Streamlit :8501 (PID 25436) | OPERATIONAL | **Vẫn chạy code cũ trong bộ nhớ** — cần restart để nạp console mới |
| Starlette :8765 (PID 28024) | OPERATIONAL | `/api/health` ready; mọi cờ live = false; code cũ trong bộ nhớ |
| Webhook POST /api/webhook/wazuh | OPERATIONAL (route) | Probe GET→405; chưa gửi alert thật (integration NOT_CHECKED) |
| SOAR Orchestrator | OPERATIONAL | advisory only |
| SQLite | OPERATIONAL | 11 recommendations, quick_check ok |
| ChromaDB | OPERATIONAL (đọc) | 24 chunk, 1 collection; semantic search chưa kiểm chứng |
| Neo4j | NOT_CHECKED | Có cấu hình; probe chỉ khi bấm nút; live tắt |
| Embedding service | NOT_CHECKED | Không gọi API |
| Gemini API | NOT_CHECKED | Có API key; không gọi API |

## 11. Nội dung live chưa kiểm chứng
- Gemini (AI Analyst, Cypher generation, Base RAG), Gemini embedding / semantic vector search.
- Neo4j: truy vấn tri thức của pipeline (`KnowledgeRetriever`), Graph RAG Q&A, `RETURN 1` probe (không bấm trong phiên).
- Webhook nhận alert Wazuh thật end-to-end.
- Console mới trên instance của người dùng (đã kiểm tra trên instance tạm :8502 và AppTest).

## 12. Vấn đề chưa xử lý
1. **Live mode gọi Gemini 3 lần/alert** và sinh Cypher từ câu hỏi dựng bằng dữ liệu alert (attacker-controlled) qua `ContextEngine → query_graph_rag`. Có guard read-only, nhưng vẫn là bề mặt prompt-injection và chi phí. Chưa đổi vì không kiểm chứng live được.
2. Conflict detection MITRE nhiễu (T1190 của Wazuh vs T1083/T1059.007 của tri thức) — console xếp vào REVIEW; cần quy tắc theo tactic.
3. Severity giữa rule_engine (level 6 → MEDIUM/HIGH theo pattern) và analyst offline không thống nhất; chưa escalate severity khi `attack_succeeded`.
4. Audit trail chỉ là snapshot lúc ingest + thay đổi trạng thái/ghi chú; `update_status` ghi đè `decision_note` (lịch sử đầy đủ nằm ở case notes).
5. Checklist bước điều tra chỉ lưu trong phiên trình duyệt (không ghi DB) — cần bảng task bền vững.
6. 24 chunk Chroma vẫn thiếu version/license (`unverified_knowledge`); chưa ingest OWASP CRS.
7. Ingest ZIP chưa giới hạn kích thước giải nén.
8. `tests/test_real_wazuh_scenarios.py` vẫn bật `live_enrichment_enabled=True` (giờ bị conftest chặn mạng); nên viết lại thành test offline tường minh.
9. Dashboard HTML của Starlette (`/soc1`) chưa được thiết kế lại theo cùng nguyên tắc.
10. **Thông tin kết nối trong tài liệu cũ (đã commit từ `81bff7b`):** `docs/checkpoint-live-data-pipeline.md`, `docs/phase35-live-validation.md`, `docs/two-dashboard-validation.md` chứa URI host Neo4j Aura và username thật (password/API key trong các file này là placeholder đã che). Không sửa trong phiên này (nội dung có sẵn, lịch sử git vẫn giữ). Cần người dùng quyết định: che trong working tree, đánh giá repo có public không, cân nhắc đổi credential Neo4j.

## 13. Đề xuất bước tiếp theo
1. Restart Streamlit (PID 25436) và Starlette (PID 28024) để nạp code mới (người vận hành thực hiện).
2. Ở orchestrator, live mode chỉ dùng Cypher tham số hóa (`KnowledgeRetriever`); bỏ đường LLM-Cypher của `ContextEngine` cho alert (giảm 2 lượt Gemini/alert và bề mặt injection).
3. Bật live trên môi trường test: `RUN_GEMINI_INTEGRATION=1`, probe Neo4j, gửi 8 alert lab qua webhook vào DB test; cập nhật cột "integration verified".
4. Bảng task điều tra bền vững + lịch sử quyết định append-only.
5. Quy tắc conflict theo tactic; severity escalation khi `attack_succeeded`.
6. Ingest OWASP CRS (đúng phiên bản lab) có provenance; bổ sung version/license cho Chroma.
7. Áp dụng cùng nguyên tắc UI (nhãn nhận thức, không giá trị bịa, escape log) cho dashboard `/soc1`.
