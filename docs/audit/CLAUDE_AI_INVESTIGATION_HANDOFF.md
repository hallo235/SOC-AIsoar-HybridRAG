# Đánh giá kiến trúc đường điều tra AI — bàn giao cho Claude

**Ngày:** 2026-12-01 · **Nhánh:** `release/2026-11-28-baseline` · **HEAD:** `52476f8` (+ thay đổi HF-01/03/04 chưa commit trong worktree)
**Phạm vi:** đọc code thật, chạy test hermetic tập trung, một probe hermetic. Không sửa code, không migration, không deploy/commit/push, không truy cập Ubuntu/Wazuh/Neo4j/Chroma/Gemini thật.
**Bổ sung cho:** `docs/audit/CLAUDE_ENGINEERING_HANDOFF.md` (FND-01..13). Tài liệu này không lặp lại các phát hiện đó trừ khi trạng thái đã đổi.

---

## 1. Phát hiện then chốt: hệ thống có HAI đường AI tách biệt

| | Đường A — Pipeline (worker) | Đường B — Agent Core (chat L1/L2) |
|---|---|---|
| Điểm vào | `soar/worker.py:153` → `SOAROrchestrator.process_raw_alert` | `POST /api/v1/agent/chat` → `AgentRuntime.handle` (`soar/agents/runtime.py:163`) |
| Retrieval | `HybridRAGRetriever.retrieve` (`soar/hybrid_rag.py:867`): log + vector + graph → `fuse_evidence` | tool `knowledge.search` (`soar/agents/tools.py:314`): 2 chỉ mục BM25, không embedding, không Neo4j, không fusion |
| Ai suy luận | Gemini sinh JSON điều tra (`AIAnalyst.analyze`), backend lọc/giới hạn | **Bộ phân tích tất định** (`soar/agents/analytics.py`, `ANALYZERS` dòng 541); Gemini chỉ *diễn đạt lại* kết quả (`_phrase`, runtime.py:241) |
| Điều kiện gọi Gemini | `SOAR_ENABLE_LIVE_ENRICHMENT=true` **và** queue row `source_mode == "live"` (orchestrator.py:321) | `SOAR_AGENT_LLM_ENABLED` (mặc định true) + có API key; lỗi → `AI_DEGRADED` |
| Kết quả lưu | `analysis` + `hybrid_rag` + `evidence` trong recommendation | `soar_agent_messages.result_json` (chỉ message), handoff trong `soar_agent_handoffs` |
| Guard đầu ra | allowlist MITRE, playbook theo manifest/miền, trần confidence khi không grounded, abstention < 0.50 | chặn IP mới, chặn tuyên bố đã thực thi |

Hai đường **không dùng chung** kết quả evidence: Agent chỉ đọc tóm tắt (`rag_status`, `evidence_count`, `ai_classification`) của recommendation qua `t_alert_get` (tools.py:134-165), không đọc từng evidence item/evidence_id.

## 2. Trả lời 12 câu hỏi

**1. SOC_L1 dùng Gemini thật hay fallback?**
Phân loại, FACT/HYPOTHESIS/GAP, confidence, escalation của L1 là **tất định** (`analyze_l1`, analytics.py:97-227). Gemini chỉ viết lại câu trả lời ngắn từ JSON đã kiểm chứng (runtime.py:241-296); khi lỗi/thiếu key → câu trả lời tất định, `status=AI_DEGRADED`. Trên demo/test luôn là `AI_DEGRADED` (`docs/STATE.md` §2: "real Gemini wording never evaluated"). Ở đường A, Gemini chỉ được gọi cho alert `live` khi bật cờ; staging hiện `AI NOT_CONFIGURED` (STATE §1). **Kết luận: Gemini live chưa tham gia vào bất kỳ quyết định L1 nào đã được kiểm chứng.**

**2. Model Gemini cấu hình, có model bị khai tử không?**
Nguồn duy nhất `soar/gemini_models.py`. Mặc định mọi workload = `models/gemini-3.5-flash-lite`, fallback `gemini-3.1-flash-lite` (chỉ cho 503/timeout/404, không cho 429). `gemini-3.8-flash` có sẵn nhưng **không phải mặc định** (503/429 trên Free Tier). Các ID đã khai tử (2.5-flash/pro — tắt 2026-12-01, 2.0, 1.5, 3.5-flash, 3.7-flash…) nằm trong `LEGACY_MODEL_SUCCESSORS` và **bị bỏ qua có cảnh báo** nếu cấu hình. `.env.example` để trống các biến model. Không có model khai tử nào là mặc định. Lưu ý: key là Free Tier (SEC-GM-02) — chỉ gửi dữ liệu tổng hợp/đã ẩn danh.

**3. SOC_L2 có điều tra riêng hay chỉ tiêu thụ handoff?**
L2 chạy công cụ riêng (`incident.correlate`, `alert.related`, `approval.of_alert`, `mitre.lookup`, `hunt.hypotheses`) và `analyze_l2` (analytics.py:273-382) tạo timeline, entities, risk, tactic không quan sát được, kế hoạch ứng phó. **Nhưng** ngữ cảnh chat chỉ nhận `alert_id`/`view` (agent_routes.py chat: lọc context), không nhận `handoff_id`; gói handoff L1 **không được đưa vào** phân tích L2. Vậy: điều tra L2 là riêng biệt nhưng **không nối tiếp** handoff (FND-08 vẫn mở).

**4. Có báo cáo điều tra L2 được lưu không?**
**Không có bản ghi báo cáo.** Kết quả L2 chỉ nằm trong `result_json` của từng message agent. `decide_handoff` (soar/agents/store.py:208-240) chỉ cập nhật bảng handoff + audit, không chạm case/recommendation. HF-01/03 (chưa commit) đã thêm review L1 bất biến và case file `CASE-{alert_id}` trong `analyst_review`, đây là chỗ tự nhiên để gắn báo cáo L2 **không cần migration**. FND-04 vẫn mở.

**5. BM25, ChromaDB, Neo4j được kết hợp thế nào?**
- Đường A (`fuse_evidence`, hybrid_rag.py:704-842): gom evidence từ `log_evidence` (trích trường alert), `vector_rag` (semantic Chroma nếu `allow_semantic`, nếu không thì **BM25 cục bộ** với `LEXICAL_MIN_SCORE`), `graph_rag` (Neo4j tham số hoá nếu live, ngược lại mapping tĩnh). Sau đó: sàng lọc prompt injection → dedup theo hash nội dung, giữ bản tin cậy nhất → thưởng corroboration theo họ MITRE giữa các origin → điểm = trọng số origin × relevance + 0.1×corroboration → **trần cho `unverified_knowledge` dưới mọi bằng chứng log** → phát hiện xung đột MITRE log vs tri thức → allowlist `supported_mitre_ids` chỉ từ evidence đã xác minh. Đây là *trust-weighted fusion*, không phải RRF.
- Đường B: BM25 trên corpus quản trị + BM25 trên chunk đọc từ SQLite của Chroma, nối hai danh sách, điểm không so sánh được, không Neo4j (FND-05 vẫn mở).
- Live: không đường nào có bằng chứng chạy với Chroma embedding/Neo4j thật trên revision hiện tại (STATE: NOT VERIFIED từ 4N.35).

**6. Mỗi nhận định có truy được nguồn không?**
- Đường A: `EvidenceItem` có `evidence_id`, `origin`, `knowledge_class`, `provenance` (source_name, doc/chunk id, sha256, distance/bm25_score). Nhận định của Gemini mang `evidence_refs`; ref không hợp lệ bị lọc (ai_analyst.py:503-540). **Nhưng** nhận định không có ref hợp lệ vẫn được giữ (chỉ đếm `statements_grounded`).
- Đường B: FACT trích mã tool call (`T1`, `T2`…) — truy được tới tool, không tới evidence_id cụ thể; tri thức chỉ là `knowledge_context` kèm `provenance`.

**7. Phân biệt FACT / HYPOTHESIS / GAP?**
- Đường B: rõ ràng, tất định, theo luật trong code (`Findings.add`, analytics.py:34-44); tri thức RAG không bao giờ là FACT (QA-L1-3); tactic chưa quan sát → `not_observed`. HF-04: FACT trong handoff chỉ khi tool call thành công.
- Đường A: phân loại theo *nguồn* (RAG-03 `_epistemic_category`: OBSERVED_FACT / CORRELATION / AUTHORITATIVE_KNOWLEDGE / INFERENCE) cho evidence; `observations` / `inferences` do Gemini tự gán, không được kiểm chứng rằng "observation" thật sự dựa trên evidence log.

**8. Khi retrieval thiếu bằng chứng?**
Fusion trả `INSUFFICIENT_EVIDENCE`/`DEGRADED` kèm `status_reasons` (hybrid_rag.py:808-826). AI Analyst: thiếu confidence → 0.0 và abstain; confidence > 0.5 không grounded → hạ về 0.5; confidence < 0.50 → `INSUFFICIENT_EVIDENCE` + bắt buộc review (ai_analyst.py:762-790). Offline result không gán MITRE/playbook mặc định. Agent: retriever lỗi/không trúng → GAP, mỗi GAP −0.15 confidence (trần 0.85).

**9. Gemini có thể đưa IP/host/MITRE/kết luận không có căn cứ không?** — **Có, ở một số chỗ:**
- **AIG-01 (CONFIRMED, probe):** `_evidence_mitre_ids` (ai_analyst.py:173-180) lấy MITRE ID từ `description` của **mọi** evidence, kể cả `unverified_knowledge`. Probe hermetic: alert T1110 + một chunk vector chưa xác minh chứa "T1059.001… T1021" → allowlist = `['T1021','T1059.001','T1110']`. Allowlist đúng (`supported_mitre_ids`, chỉ evidence đã xác minh, hybrid_rag.py:801-804) đã được tính nhưng **AI Analyst không dùng**. Hệ quả: Gemini có thể gắn T1021 (lateral movement) cho một brute-force chỉ vì một tài liệu tham khảo nhắc tới.
- **AIG-02:** Đường A không có guard IP/host/user trên văn bản tự do (`summary`, `reasoning`, `observations[].statement`, `ai_extensions.attack_chain`, `root_cause_hypothesis`, `affected_entities`).
- **AIG-03:** Đường B chỉ chặn IP mới (runtime.py:290) và tuyên bố thực thi (runtime.py:293); **host, user, MITRE ID mới không bị chặn** trong câu trả lời Gemini.
- **AIG-04:** Nhận định không grounded vẫn hiển thị như observation; chỉ confidence bị giới hạn.
- Không thể: chọn hành động/mục tiêu phê duyệt (xem câu 11), đặt `executed=true`, bỏ review (`requires_human_review=True` cưỡng bức), chọn playbook ngoài manifest/sai miền.

**10. Token, latency, retry, fallback có quan sát được không?**
Có cho đường A: `_llm_call_metadata` (tokens, latency, finish_reason), `soar_ai_usage` (migration `d3f5a7b9c1e2`), `GET /api/v1/ai/usage`, circuit breaker (AI-06), `llm_attempts`/fallback trong `model_metadata`. Đường B: lưu tokens/latency/model theo message và ghi `soar_ai_usage`, nhưng `retry_count=0` cố định (runtime.py:306) — không phản ánh retry của router. Latency với Gemini thật **chưa đo** (STATE §2).

**11. Kết quả có tới Four-Eyes an toàn không?**
Có và an toàn theo thiết kế: hành động phê duyệt lấy từ playbook/rule engine (`rec_action`, orchestrator.py:491; `create_request` dòng 521), mục tiêu từ playbook/rule/alert; AI chỉ đóng góp *lý do* (text). Playbook AI đề xuất bị loại nếu không ACTIVE trong registry. Agent không có tool ghi; khuyến nghị luôn `executed: false`. Four-Eyes ở API + store + DB (`ck_soar_agent_handoffs_four_eyes`, approval first-decision-wins). Không có đường nào để Gemini tạo approval.

**12. Ma trận trạng thái** — xem §3.

## 3. Ma trận Implemented / Tested / Partial / Missing

| Thành phần | Trạng thái | Bằng chứng |
|---|---|---|
| Durable queue → orchestrator → recommendation | IMPLEMENTED, TESTED (SQLite + PG 18 cô lập) | `WAZUH_POSTGRESQL_VERIFICATION.md`, `RELIABILITY_RELEASE_GATE.md` |
| Hybrid RAG fusion (đường A) | IMPLEMENTED, TESTED (hermetic, mock retriever) | `test_hybrid_rag_and_grounding.py`, `test_rag01/03` |
| Semantic Chroma / Neo4j live | IMPLEMENTED, NOT VERIFIED live | STATE: NOT VERIFIED từ 4N.35 |
| Agent `knowledge.search` | PARTIALLY IMPLEMENTED (BM25×2, không graph/embedding/fusion) | tools.py:314-349 |
| AI Analyst Gemini JSON + schema validation + repair | IMPLEMENTED, TESTED (mock) | AI-01, `test_ai01_direct_client_governance.py` |
| Gemini live | PARTIALLY VERIFIED (2026-11-26, Free Tier, flash-lite) | `reports/gemini-model-migration/` |
| Grounding: MITRE allowlist | PARTIALLY IMPLEMENTED — **lỗi AIG-01** | probe §2.9 |
| Grounding: IP/host/user | Đường B: chỉ IP; đường A: MISSING | AIG-02/03 |
| Abstention + confidence cap | IMPLEMENTED, TESTED | ai_analyst.py:762-790; `test_mission4n26_*` |
| FACT/HYPOTHESIS/GAP (agent) | IMPLEMENTED, TESTED | `test_qa_agent_l1.py`, `test_qa_agent_l2.py` |
| Review L1 (accept/modify/reject) | IMPLEMENTED, TESTED (chưa commit) | HF-03, QA report |
| Handoff L1→L2 server-built | IMPLEMENTED, TESTED (chưa commit) | HF-04 |
| L2 tiếp nối từ handoff | MISSING | FND-08 |
| Báo cáo điều tra L2 lưu bền | MISSING | FND-04 |
| Handoff ↔ case state | MISSING | FND-03/HF-05 |
| Đánh giá deterministic vs Gemini+RAG | PARTIALLY IMPLEMENTED (nhiều script; kết quả offline 80 mẫu; không có đo Gemini trên revision hiện tại) | STATE §3; `scripts/evaluate_*` |
| Telemetry token/latency/fallback | IMPLEMENTED (đường A), PARTIAL (đường B retry) | ai_usage_store.py |

## 4. Rủi ro bảo mật và toàn vẹn bằng chứng

| ID | Mức | Rủi ro | Vị trí |
|---|---|---|---|
| AIG-01 | P1 | Tài liệu chưa xác minh (có thể bị đầu độc) cấp phép MITRE ID cho Gemini → kết luận tactic không có căn cứ (vd. lateral movement) | ai_analyst.py:173-180 |
| AIG-02 | P1 | Gemini (đường A) có thể nêu IP/host/user không có trong alert/evidence | ai_analyst.py `_build_result` |
| AIG-03 | P2 | Agent guard bỏ sót host/user/MITRE mới | runtime.py:290-294 |
| AIG-04 | P2 | Observation không có ref hợp lệ vẫn hiển thị như sự thật | ai_analyst.py:503-540 |
| TST-01 | P3 (test) | `_limiter` của agent (agent_routes.py:61) không được reset giữa test; `pytest tests/test_agent_core.py tests/test_qa_agent_l1.py` → 1 failed (429) — phụ thuộc thứ tự/thời gian | `tests/conftest.py:285` chỉ reset limiter webhook |
| QA-03 | P3 | `confidence=10**400` → 500 thay vì 400 | agent_routes.py `triage_review` |
| SEC-GM-02 | Quyết định owner | Free Tier: không gửi telemetry thật tới Gemini | gemini-model-migration/SECURITY_REVIEW.md |

## 5. Kế hoạch triển khai tối thiểu (theo thứ tự)

Nguyên tắc: không migration, không đổi kiến trúc, tái dùng `fuse_evidence`, `AnalystResult`, case file HF-01, `AgentStore`.

**G-1 (ưu tiên số 1) — Grounding guard thống nhất cho cả hai đường Gemini.**
- AI Analyst dùng allowlist MITRE chỉ từ alert + evidence **đã xác minh** (`knowledge_class != unverified_knowledge`, không cờ injection) — cùng quy tắc `_authorizes`.
- Hàm `entity_guard(text, allowed_entities)` dùng chung: IP, host, user, MITRE ID xuất hiện trong output phải có trong alert/evidence/analysis; vi phạm → loại câu (đường A) hoặc fallback tất định `GUARDED` (đường B).
- Observation không có ref hợp lệ chuyển sang `inferences` với `uncertainty="unsupported"`.
- Ghi `grounding.unsupported_entities_dropped` vào `ai_extensions` → chính là metric "unsupported claim" cho đánh giá.

**G-2 — Agent `knowledge.search` dùng kết quả fusion.** Khi alert đã có `hybrid_rag` trong recommendation, đọc evidence đã fuse (evidence_id, origin, knowledge_class, provenance) thay vì BM25 riêng; báo trạng thái từng retriever (bm25/vector/graph) độc lập; FACT/CONTEXT của agent trích `evidence_id`. Không thêm kho mới.

**G-3 — Báo cáo điều tra L2 + tiếp nối handoff (không migration).** Chat L2 nhận `handoff_id` (đã ACCEPTED, server kiểm tra quyền/alert) → nạp gói handoff vào phân tích; endpoint lưu báo cáo L2 có version vào case file `CASE-{alert_id}` (`l2_investigation[]`: findings, evidence refs, gaps, timeline, risk, recommendations `executed:false`, handoff_id, tác giả từ session), giữ nguyên review L1. Nếu owner muốn bảng riêng → cần ADR + migration, xin duyệt trước.

**G-4 — Đánh giá có đo lường.** Một script hợp nhất trên các kịch bản tổng hợp hiện có (bộ 80 mẫu + kịch bản injection/poisoned doc): so sánh deterministic vs Gemini+Hybrid RAG; metric: Recall@k/MRR retrieval, tỉ lệ evidence ref hợp lệ, số entity/MITRE không có căn cứ (từ G-1), tỉ lệ abstention đúng, latency p50/p95, token/chi phí. Chạy Gemini live **chỉ với dữ liệu tổng hợp và khi owner cho phép** (quota Free Tier ~20 request với model mạnh).

**Sửa nhỏ đi kèm:** TST-01 (reset `_limiter` trong conftest fixture), QA-03 (bắt `OverflowError` → 400).

## 6. Chiến lược test và tiêu chí chấp nhận

- G-1: test hermetic mới (`tests/test_aig01_grounding_guard.py`): (a) chunk `unverified_knowledge` chứa T1021 → MITRE do model đề xuất T1021 bị loại; (b) chunk curated chứa T1110.001 → được giữ; (c) output có IP/host/user lạ → bị loại/`GUARDED`, có ghi chú grounding; (d) agent answer nhắc host lạ → fallback tất định; (e) observation không ref → chuyển thành inference. Mutation check: bỏ điều kiện `_authorizes` → test (a) phải fail.
- Hồi quy bắt buộc: `test_hybrid_rag_and_grounding.py`, `test_rag01_evidence_category.py`, `test_rag03_epistemic_split.py`, `test_ai01_*`, `test_ai02_03_04_*`, `test_agent_core.py`, `test_qa_agent_l1.py`, `test_qa_agent_l2.py`, `test_mission4n26_evaluation_and_calibration.py`; sau đó full suite `python -m pytest -rs -q`.
- G-3: thêm test PG cô lập (`SOAR_EPHEMERAL_PG_URL`) cho lưu/đọc lại báo cáo, Four-Eyes và cách ly danh tính.
- Không coi kết quả mock là bằng chứng chất lượng Gemini.

## 7. Phụ thuộc và blocker

- Gemini live: key Free Tier, quota thấp, quyết định dữ liệu (SEC-GM-02) — owner.
- Chroma/Neo4j live: cần owner cho phép kiểm chứng; Neo4j host không được ghi vào repo.
- Ubuntu: chưa có migration Agent `f6b2c8d4e0a1`; cần full release (ngoài phạm vi).
- Wazuh thật: BLOCKED phía đối tác (W-02/W-03).

## 8. Test đã chạy trong phiên này

```text
python -m pytest -q -rs -p no:cacheprovider tests/test_agent_core.py tests/test_qa_agent_l1.py tests/test_qa_agent_l2.py tests/test_hybrid_rag_and_grounding.py tests/test_rag01_evidence_category.py tests/test_rag03_epistemic_split.py tests/test_ai01_direct_client_governance.py tests/test_ai02_03_04_single_flight_and_degradation.py
→ 175 passed, 1 failed (test_s11_escalation_package_is_complete_and_reaches_the_l2_inbox: HTTP 429 từ rate limiter agent)
python -m pytest -q tests/test_qa_agent_l1.py           → 24 passed
python -m pytest -q tests/test_agent_core.py tests/test_qa_agent_l1.py → 1 failed, 63 passed (cùng test, 429)
```
Kết luận: lỗi do cô lập test (TST-01), không phải lỗi sản phẩm. Harness báo 0 truy cập live/dữ liệu thật. Probe AIG-01 chạy cục bộ, không mạng, không DB.

---

## Kết luận

1. **Đã hoạt động:** ingest → queue bền (SQLite + PG 18 cô lập) → Hybrid RAG fusion có trust/provenance/injection screening → AI Analyst có schema validation, abstention, trần confidence, allowlist playbook; Agent L1/L2 tất định với FACT/HYPOTHESIS/GAP trích tool ref; review L1 + handoff server-built (chưa commit); Four-Eyes ở API/store/DB; khuyến nghị luôn `executed:false`; Gemini không thể chọn hành động/mục tiêu phê duyệt.
2. **Chưa được chứng minh:** chất lượng Gemini live trên revision hiện tại; Chroma embedding/Neo4j live; latency/chi phí với Gemini; L2 tiếp nối handoff và báo cáo L2 lưu bền; so sánh có đo lường deterministic vs Gemini+RAG; chống bịa thực thể (AIG-01..04 cho thấy chưa đủ).
3. **Nhiệm vụ ưu tiên cao nhất:** **G-1 — Grounding guard thống nhất** (allowlist MITRE chỉ từ evidence đã xác minh + guard IP/host/user/MITRE cho cả AI Analyst và Agent + metric unsupported-claim). Nhỏ, không migration, sửa lỗi đã xác nhận, và là nền cho luận điểm "không bịa chỉ báo" cùng phần đánh giá G-4.
4. **File dự kiến thay đổi:** `soar/ai_analyst.py` (`_evidence_mitre_ids`, `_build_result`), `soar/hybrid_rag.py` (xuất hàm `_authorizes`/allowlist dùng chung), `soar/agents/runtime.py` (`_phrase` guard), có thể thêm module nhỏ `soar/grounding_guard.py`; test mới `tests/test_aig01_grounding_guard.py`; kèm sửa nhỏ `tests/conftest.py` (TST-01) và `soc_dashboard/routes/agent_routes.py` (QA-03).
5. **Test để chấp nhận:** test mới (a)–(e) ở §6 kèm mutation check; bộ hồi quy RAG/AI/Agent liệt kê ở §6; full suite hermetic không có fail mới (so với 1838 passed / 63 skipped); `python scripts/documentation/run_all_checks.py`; `gitleaks git --staged --redact` trước khi commit (nếu được phép).
