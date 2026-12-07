# BẢNG NGHIỆM THU CHỨC NĂNG — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Loại:** ma trận nghiệm thu cuối · **Ngày lập:** 04/12/2026 ·
**Phiên bản:** nhánh `release/2026-11-28-baseline` (mã nguồn tới commit `9ab7d2e` + gói tài liệu release)

Trạng thái: **IMPLEMENTED** (có mã) · **TESTED** (kiểm thử tự động hermetic) · **INTEGRATION_TESTED** (PostgreSQL thật cô
lập, hoặc máy chủ HTTPS/TLS thật cục bộ với Wazuh giả lập) · **DRY_RUN_VERIFIED** · **LIVE_VERIFIED** (quan sát trên hạ tầng
thật, bằng chứng của chủ dự án/đối tác) · **NOT_TESTED** · **BLOCKED**. Mỗi dòng ghi trạng thái cao nhất có bằng chứng; không
nâng trạng thái khi chỉ có mock.

| Thành phần | Trạng thái | Bằng chứng | Test | Hạn chế |
|---|---|---|---|---|
| Webhook Wazuh có xác thực (token, HMAC v1/v2, timestamp, kích thước, schema) | LIVE_VERIFIED | Wazuh → SOAR từ 28/11/2026; log Nginx 04/12/2026 (200/202) | `tests/test_mission4n40_webhook_security.py` | HMAC v2 chưa bắt buộc (`SOAR_WEBHOOK_HMAC_V2_REQUIRED=false`) |
| Hàng đợi bền vững PostgreSQL (UNIQUE fingerprint, lease, fencing) | INTEGRATION_TESTED + LIVE_VERIFIED | PostgreSQL 18 cô lập 04/12/2026: 2095 passed, 7 skipped; máy chủ: queue `dead-letter 0` | bộ test PostgreSQL (`SOAR_EPHEMERAL_PG_URL`) | chưa đo thông lượng lớn |
| Idempotency / chống trùng | INTEGRATION_TESTED + LIVE_VERIFIED | retry của Wazuh nhận `200 DUPLICATE` (log 04/12/2026) | test hàng đợi | — |
| Retry và DLQ | INTEGRATION_TESTED | phát lại DLQ qua API | test hàng đợi | — |
| Nhận bất đồng bộ (202 ngay sau commit) | IMPLEMENTED (bật trên máy chủ 03/12/2026) | `SOAR_ASYNC_INGESTION=true` trên máy chủ | test webhook | giảm lỗi 499 **NOT_TESTED** sau khi bật |
| Kéo từ Wazuh Indexer | BLOCKED | thiếu tài khoản/CA/quy tắc mạng phía đối tác | `tests/test_mission4n40_wazuh_indexer.py` (mock HTTPS) | phụ thuộc đối tác |
| Orchestrator, luật, playbook, hợp đồng phát hiện lab | TESTED | — | test orchestrator/playbook | chưa đo TP/FP trên dữ liệu thật |
| Hybrid RAG (BM25 + ChromaDB + Neo4j, trust-weighted) | TESTED | đánh giá offline 80 mẫu (Recall@1 0,9605) | `tests/test_mission4n26_evaluation_and_calibration.py` | nội dung Neo4j/ChromaDB thật NOT_TESTED |
| Grounding Guard (G-1) | TESTED | G-4: 1 khẳng định không căn cứ bị chặn | `tests/test_g1_grounding_guard.py` | chưa trích IPv6 |
| AI Analyst Gemini (pipeline) | LIVE_VERIFIED (một lần, dữ liệu tổng hợp) | G-4 01/12/2026, `gemini-3.5-flash-lite`, 10/10 kịch bản trả bởi mô hình | `scripts/evaluate_g4_ai_investigation.py` | chất lượng trên dữ liệu thật NOT_TESTED |
| `AI_DEGRADED` khi Gemini lỗi | TESTED + LIVE quan sát | trả lời trên máy chủ ở trạng thái `AI_DEGRADED` | test model router | — |
| Agent Core 4 vai trò, công cụ chỉ đọc, phân quyền công cụ | TESTED | trình duyệt (demo) 03/12/2026 | `tests/test_agent_core.py`, `tests/test_qa_agent_l1.py`, `tests/test_qa_agent_l2.py`, `tests/test_qa_agent_admin_security.py` | — |
| Mô hình ý định học từ dữ liệu (ADR-61) | TESTED | 50/50 câu trong tập đánh giá của lead | `tests/test_adr61_agent_intent_model.py` | biên ngưỡng mỏng |
| Không lộ trích dẫn trong câu trả lời (ADR-62) | TESTED | trình duyệt demo 86/86 | `tests/test_adr61_agent_intent_model.py` (CITE-01) | — |
| Đánh giá L1 bất biến, chuyển giao L1 → L2 | TESTED + INTEGRATION_TESTED | PostgreSQL cô lập (ràng buộc chuyển giao) | `tests/test_soc_l1_workflow.py`, `tests/test_g2_hf05_evidence_and_case_sync.py` | — |
| Báo cáo điều tra L2 | TESTED | — | `tests/test_qa_agent_l2.py` | — |
| Four-Eyes (API + CHECK cơ sở dữ liệu) | INTEGRATION_TESTED + LIVE_VERIFIED | L1 chuyển, L2 duyệt trên máy chủ thật | `tests/test_mission4n32_four_eyes_e2e.py` | mật khẩu demo dùng chung trên staging (A-04) |
| First-decision-wins | INTEGRATION_TESTED | PostgreSQL cô lập | `tests/test_apr01_approval_first_decision_wins.py` | — |
| Nhật ký kiểm toán chỉ ghi thêm | INTEGRATION_TESTED | trigger PostgreSQL | `tests/test_mission4n38_audit_append_only_pg.py` | — |
| Phục hồi kiểm toán SQLite (outbox) | TESTED | — | test outbox | SQLite không nguyên tử liên cơ sở dữ liệu |
| RBAC tối thiểu, tách bạch nhiệm vụ | TESTED | — | `tests/test_rbac_lp01_least_privilege.py` | 6 vai trò cũ còn được seed |
| Quản trị tài khoản mọi vai trò, khoá có hiệu lực ngay | TESTED | trình duyệt demo 86/86 | `tests/test_adm01_admin_manages_every_role.py` | — |
| Wazuh Manager API: đọc agent, TLS CA ghim | LIVE_VERIFIED | 03/12/2026: API 4.14.11; web01 active, dc01 disconnected | `tests/test_adr60_wazuh_api_pinned_ca.py` | CA lab thiếu Key Usage (ngoại lệ có ghim) |
| Preflight EDR và trạng thái EDR cho L2 | TESTED + LIVE quan sát | máy chủ: preflight từ chối rule ngoài phạm vi | `tests/test_edr_l2_01_preflight_and_status.py` | — |
| Active Response chặn IP sau Four-Eyes | LIVE_VERIFIED (một lần) | 03/12/2026 17:28:40Z: iptables DROP trên web01, đối tác xác nhận | `tests/test_edr_live01_bridge.py` | lệnh `add` thứ hai 17:44:43Z chưa đối chiếu log máy chủ |
| Xác nhận kết quả 651/652 về SOAR | NOT_TESTED | 651/652 bắn trong lab nhưng kẹt ở integratord | `tests/test_edr_ar02_response_telemetry.py` | phụ thuộc lab |
| Tự gỡ chặn sau thời hạn | NOT_TESTED (từ phía SOAR) | lab: lệnh `delete` ghi nhưng iptables chưa gỡ; đối tác gỡ qua API | — | lỗi phía execd/manager do đối tác điều tra |
| S7 (dc01) | BLOCKED | agent dc01 disconnected | — | chờ đối tác |
| Tương quan sự cố, chuỗi tấn công | TESTED | — | `tests/test_cor01_incident_correlation.py` | sửa hub IP (F-083) chưa kiểm tra trình duyệt |
| Giao diện console L1/L2/Admin | TESTED (trình duyệt, môi trường demo) | 03/12/2026: ADR-62 86/86, ADR-61 64/64, trợ lý 10/10, INV-01 19/19 | test tĩnh console | thay đổi sau 03/12 chỉ có test tĩnh |
| CLI vận hành Ubuntu | LIVE_VERIFIED | chủ dự án dùng `soar health`, `soar services` | test CLI | — |
| Bản vá mã và tự khôi phục | LIVE_VERIFIED | các bản vá 03/12/2026 cài thành công, có sao lưu | — | — |
| Giao diện SOAR Developer | NOT_TESTED (trình duyệt) | không có tài khoản demo Developer | test API | — |
