# SOC L1 → SOC L2 Browser Workflow Validation

**Ngày:** 2026-12-01  
**Phạm vi:** xác thực giao diện SOC L1 → SOC L2 trên app cục bộ với dữ liệu synthetic.  
**Verdict:** **READY_FOR_NEXT_INTEGRATION** — chỉ cho bước tích hợp tiếp theo trong môi trường cô lập; không phải xác nhận staging/live/production.

## 1. Baseline và môi trường

- Branch: `release/2026-11-28-baseline`; HEAD trước và sau: `52476f8`.
- Trước khi tạo báo cáo này, worktree có 20 file tracked đang sửa và các báo cáo untracked từ những nhiệm vụ trước. Các thay đổi đó được giữ nguyên; không commit/push/deploy/migrate.
- Browser dùng app tại `http://127.0.0.1:56231/soc1.html`.
- Dữ liệu và SQLite test stores nằm trong thư mục cô lập theo session `files/browser-validation`; không dùng `data/recommendations.db`, PostgreSQL vận hành hay dữ liệu production.
- Danh tính synthetic: `browser_l1` (SOC_L1) và `browser_l2` (SOC_L2). Không ghi thông tin xác thực vào báo cáo.
- Các alert có ID `browser-qa-accepted-001`, `browser-qa-modified-001`, `browser-qa-rejected-001`; UI phân loại nguồn là `SYNTHETIC`.
- Phân tích dùng deterministic/rule-based fallback; UI báo `AI DEGRADED`/Hybrid RAG degraded. Không gọi Gemini, không kết nối Wazuh, Neo4j hay hạ tầng đối tác.
- Browser accessibility snapshots được dùng làm bằng chứng. Một screenshot hàng đợi approval đã được chụp trong phiên tương tác; không lưu ảnh vào repository.

## 2. Thay đổi phát sinh trong nhiệm vụ

Đã tái hiện lỗi khôi phục lịch sử chat: mở một session cũ có thể hiển thị alert đang chọn thay vì alert gắn với session; dữ liệu evidence và `handoff_draft` bị bỏ khi render lại, làm mất nút gửi handoff sau refresh.

Đã sửa `soc_dashboard/web/soc1-agent.js` để giữ alert context theo session, dựng lại evidence/handoff từ message đã lưu và gắn lại handler gửi handoff. Bổ sung regression coverage trong `tests/test_mission4n2_ui_acceptance.py`. Không thay đổi API, schema hay quyền truy cập.

## 3. Kết quả workflow qua UI

| Bước | Kết quả | Bằng chứng |
|---|---|---|
| Đăng nhập SOC_L1 và mở alert synthetic | PASS | UI hiện ba alert synthetic; source IP/host/user và classification được hiển thị. |
| Xem AI triage, confidence, FACT/HYPOTHESIS/GAP và provenance | PASS | Triage deterministic được đánh dấu degraded; evidence có source references/provenance; unknowns/gaps hiển thị riêng. |
| Lưu `ACCEPTED`, `MODIFIED`, `REJECTED` trên ba alert riêng | PASS | MODIFIED lưu severity `MEDIUM`, confidence `0.5`; UI ghi quyết định analyst tách khỏi AI result gốc. |
| Refresh và mở lại review/session | PASS | Review `ACCEPTED` vẫn còn; sau sửa lỗi, session giữ đúng alert context và khôi phục nút handoff. |
| Xác minh review/audit persistence | PASS | IAM audit DB có `record_l1_triage_review` thành công cho cả ba recommendation; SQLite `triage_review_audit_outbox` không còn row pending. |
| Tạo L1 → L2 handoff | PASS | Một handoff `agh-a5048b3880b94edab4c1` tham chiếu alert `browser-qa-accepted-001`, recommendation `rec-browser-qa-accepted-001` và case `CASE-browser-qa-accepted-001`. |
| Kiểm tra handoff evidence và provenance | PASS | Payload do server dựng; facts có source refs, unknown/gap được nêu rõ, `mitre_mapping` là `null` khi không có mapping xác thực cho bản ghi này, `executed: false`. |
| Đăng nhập SOC_L2 và mở inbox | PASS | Inbox hiển thị đúng handoff, sender là `browser_l1` và trạng thái ban đầu là `OPEN`. |
| SOC_L2 nhận handoff | PASS | Sau ghi chú hợp lệ, trạng thái thành `ACCEPTED` bởi `browser_l2`. |
| Refresh sau khi nhận handoff | PASS | Mở lại trang và inbox vẫn cho thấy `ACCEPTED bởi browser_l2`. |
| Xem response recommendation và Four-Eyes boundary | PASS | Approval queue hiển thị đề xuất chặn ở trạng thái chờ duyệt cùng thông báo `ADVISORY ONLY — executed: false`; không thực hiện approval hay containment. L1 thử thao tác approval bị HTTP 403 vì thiếu `response.approve`. |

Audit query trong SQLite cô lập xác nhận các event review, `AGENT_HANDOFF_CREATE` và `AGENT_HANDOFF_DECIDE` thành công, actor tương ứng là `browser_l1`/`browser_l2`; không có review audit nào còn pending.

## 4. Kiểm tra âm và đường lỗi

| Kiểm tra | Kết quả | Bằng chứng/giới hạn |
|---|---|---|
| Anonymous truy cập profile | PASS | HTTP 401. |
| SOC_L2 gửi L1 triage review | PASS | HTTP 403, `SOC L1 alert.update permission is required`. |
| SOC_L2 đọc session của SOC_L1 | PASS | HTTP 404; session không bị lộ cho user khác. |
| Retry cùng handoff | PASS | HTTP 409; chỉ một handoff tồn tại cho message đó. |
| Retry cùng review và gửi quyết định mâu thuẫn | PASS | Regression API: lần đầu 201, retry cùng quyết định 200/idempotent, quyết định khác 409. |
| Review giả mạo identity/role hoặc input không hợp lệ | PASS | Regression API xác nhận body spoof bị 400, SOC_L2 bị 403, anonymous bị 401, input MODIFIED ngoài enum/range bị 400. |
| Four-Eyes/self-approval và spoof reviewer | PASS | Hai regression tests chuyên biệt pass; L1 không có quyền approval. Không approve bất kỳ response nào trong browser. |
| Evidence thiếu/không xác thực bị coi là FACT | PASS cho bản ghi được thử | Handoff giữ `mitre_mapping: null`, provenance/gaps được hiển thị; không suy rộng sang mọi nguồn dữ liệu/live RAG. |
| Audit store failure/pending audit trong UI | NOT TESTED qua browser | Không tiêm lỗi storage vào phiên UI. Backend failure-injection/recovery tests chạy riêng và pass; API không báo review thành công khi audit chưa được xác nhận theo [RELIABILITY_RELEASE_GATE.md](./RELIABILITY_RELEASE_GATE.md). |
| Thông báo lỗi API hiển thị thân thiện trong UI | NOT TESTED đầy đủ | API status/body được xác nhận trực tiếp; không ép lỗi server-side để kiểm tra mọi thông báo giao diện. |

## 5. Kiểm thử tự động

Các lệnh sau được chạy trong môi trường test cô lập; pytest isolation báo **0 live/real-data access attempts** và không phát hiện thay đổi `data/recommendations.db` hoặc `chroma_db/`.

| Lệnh | Kết quả |
|---|---|
| `python -m pytest -q tests/test_mission4n2_ui_acceptance.py` | **8 passed** |
| `python -m pytest -q tests/test_agent_core.py -k "api_requires_auth_and_resolves_the_role_agent or api_handoff_l1_to_l2_with_four_eyes or api_persists_l1_triage_review_without_overwriting_ai or triage_review_duplicate_is_idempotent"` | **6 passed, 34 deselected** |
| `python -m pytest -q tests/test_qa_agent_l1.py::test_s11_escalation_package_is_complete_and_reaches_the_l2_inbox` | **1 passed** |
| `python -m pytest -q tests/test_agent_core.py::test_sqlite_triage_review_writes_one_iam_audit_record tests/test_agent_core.py::test_sqlite_triage_review_audit_failure_is_repaired_on_retry` | **2 passed** |
| `python -m pytest -q tests/test_mission4n32_four_eyes_e2e.py::test_escalator_cannot_self_approve_even_after_restart tests/test_mission4n32_four_eyes_e2e.py::test_reviewed_by_cannot_be_spoofed_via_body` | **2 passed** |

PostgreSQL không được cấu hình hoặc sử dụng trong browser run. Báo cáo gate trước đó ghi nhận **52 isolated PostgreSQL integration tests passed**; kết quả đó không phải PostgreSQL verification của phiên browser này. Xem [RELIABILITY_RELEASE_GATE.md](./RELIABILITY_RELEASE_GATE.md).

## 6. Files, giới hạn và kết luận

Browser fix/regression của nhiệm vụ này nằm trong:

- `soc_dashboard/web/soc1-agent.js`
- `tests/test_mission4n2_ui_acceptance.py`
- `docs/audit/BROWSER_WORKFLOW_VALIDATION.md` (báo cáo này)

Giới hạn còn lại:

- Bằng chứng chỉ áp dụng cho local synthetic records và SQLite cô lập.
- Wazuh ingestion/live replay, Gemini quality/latency, live ChromaDB/Neo4j, PostgreSQL trong phiên này, runtime/source revision trên staging và production đều **NOT VERIFIED**.
- Đường audit-store failure được xác minh bằng automated backend tests, không phải thao tác trong browser.
- Không triển khai L2 investigation continuation hoặc response execution; không thực hiện containment.

**Verdict: `READY_FOR_NEXT_INTEGRATION`** — L1 review → persisted handoff → L2 inbox/accept đã chạy qua giao diện thực, identity và trạng thái lưu được xác nhận sau refresh. Chỉ tiến tới tích hợp tiếp theo trong môi trường cô lập; cần xác minh live integrations và runtime revision riêng, không suy rộng kết quả này thành staging/production readiness.

Không truy cập Ubuntu/production/partner infrastructure; không đổi Wazuh, credentials, TLS, firewall hay Tailscale; không migrate, deploy, commit hoặc push.
