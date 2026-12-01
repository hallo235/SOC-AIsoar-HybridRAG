# Reliability & Release Gate — SOC-AIsoar-HybridRAG

**Ngày:** 2026-12-01  
**Phạm vi:** độ tin cậy của L1 review/audit, PostgreSQL cô lập, review diff và đánh giá khả năng vào isolated staging.  
**Kết luận:** **PASS_WITH_CONDITIONS cho isolated staging; chưa đủ bằng chứng để tuyên bố graduation, live hoặc production-ready.**

## 1. Baseline và phạm vi

- Branch: `release/2026-11-28-baseline`; HEAD trước và sau: `52476f8`.
- Khi bắt đầu, worktree đã có 17 file tracked sửa đổi và 11 file untracked từ các phiên trước. Toàn bộ thay đổi được giữ nguyên; không commit, push, deploy hay migrate.
- Đã kiểm tra trạng thái Git, diff, các báo cáo overnight/HF-01/03/04, các luồng review/handoff và phần lưu audit tương ứng.
- Các thay đổi thuộc reliability gate được giới hạn ở kiểm soát audit/recovery, tương quan alert, hồi quy PostgreSQL và các tài liệu trạng thái/báo cáo. Không có migration.
- Repo báo cáo `1838 passed` trong bộ hermetic sau khi loại trừ một Windows network-flake đã biết; kết quả không phải kiểm chứng live.

## 2. Thiết kế audit reliability

### Đã xác minh trong code

1. **PostgreSQL:** L1 review, SOAR audit và IAM audit được ghi trong cùng SQLAlchemy transaction. Lỗi audit làm rollback thay đổi review.
2. **SQLite compatibility/hermetic path:** recommendation store và IAM audit store là hai database riêng. Review và snapshot audit event được commit cùng nhau vào recommendation DB qua một outbox bền vững.
3. Outbox worker chạy trong Starlette app lifespan, polling mỗi 5 giây. Worker giao event bằng audit identity ổn định, xác minh event đã tồn tại trước khi xóa outbox row, và retry failed deliveries. API trả lỗi nếu audit event của request vẫn pending.
4. Audit event cũ chỉ được xem là tương đương sau khi xác minh actor, action, resource, result và metadata cần thiết. Khóa ổn định/unique constraint và xử lý cạnh tranh ngăn duplicate khi worker chạy song song hoặc restart sau khi audit đã commit.
5. Handoff state change và success audit dùng cùng transaction. Chỉ unique constraint của message handoff được chuyển thành lỗi “đã gửi”; lỗi integrity khác không bị hiểu nhầm thành duplicate.

### Giới hạn còn lại

- Đây **không** phải atomicity giữa hai SQLite database. Nếu IAM audit store không khả dụng kéo dài, outbox rows còn pending và được log để retry; chưa có metric/dashboard riêng cho độ sâu outbox.
- API không báo một thao tác là đã audit đầy đủ khi audit chưa được ghi. Request tạo review nhận lỗi nếu event chưa được xác nhận; background worker retry mà không cần client gửi lại.
- Thêm một SQLite outbox table do RecommendationStore initializer tạo; không thêm database, Alembic migration hay production migration.

## 3. Tính toàn vẹn handoff và bảo mật

- Related-alert validation vẫn yêu cầu kiểm tra provenance/source mode, cửa sổ thời gian và incident correlation; một source-IP trùng đơn lẻ không còn đủ điều kiện. Cần ít nhất hai loại entity độc lập khớp nhau.
- Handoff được tái dựng từ dữ liệu đã persist; server quyết định identity/role và privileged fields. Facts, hypotheses và gaps vẫn tách biệt; không tạo evidence, indicator hay MITRE mapping không có nguồn.
- Review analyst tách biệt khỏi kết quả AI ban đầu; retry cùng quyết định idempotent, quyết định xung đột bị từ chối.
- RBAC, Four-Eyes, approval first-decision-wins và `executed=false` không bị nới lỏng. Không có containment/active response trong scope.
- Không thấy lỗi P0/P1 mới trong phần diff reliability đã xem. Các hồi quy hiện có bao gồm failure-injection/retry, source-IP-only correlation và duplicate handoff message trên PostgreSQL.
- Gitleaks ở lần rà soát trước phát hiện 243 match trên toàn repo; đối chiếu khi đó không thấy match trong phần file thay đổi/untracked đang rà. Kết quả tổng repo không được coi là 243 secret đã xác nhận; nội dung baseline chưa được phân loại lại trong nhiệm vụ này.

## 4. Kiểm thử và kết quả chính xác

### Hermetic

| Lệnh | Kết quả |
|---|---|
| `python -m pytest -rs -q -k "not test_real_wazuh_sender_to_real_http_server_end_to_end"` | **1838 passed, 63 skipped, 1 deselected, 1 warning** trong 255.59 giây; 0 live/real-data access attempts |

Test bị loại có chủ đích là `test_real_wazuh_sender_to_real_http_server_end_to_end`, do Windows `WinError 10053` đã được ghi nhận. Các skip còn lại gồm PostgreSQL khi không đặt URL, live Wazuh/Gemini/RAG, Bash/POSIX-only checks. Full run không đặt `SOAR_EPHEMERAL_PG_URL`.

### PostgreSQL cô lập

PostgreSQL 18 chạy trong cluster tạm thuộc session, chỉ bind loopback; database tên `soc_reliability_ephemeral`. URL chỉ đặt trong từng tiến trình test và không ghi vào repo. Cluster và database tạm đã được dọn sau khi kiểm thử.

| Lệnh test | Kết quả |
|---|---|
| `python -m pytest -rs -q tests/test_qa_agent_soar_data.py` với `SOAR_EPHEMERAL_PG_URL` trỏ tới database cô lập | **31 passed** |
| `python -m pytest -rs -q tests/test_apr01_approval_first_decision_wins.py tests/test_perf01_summary_list.py tests/test_mission4n38_audit_append_only_pg.py` với cùng URL cô lập | **21 passed** |

Hai nhóm trên kiểm tra review persistence/atomicity/concurrency, relationship constraints, handoff uniqueness và duplicate-message error handling, approval first-decision-wins, case preservation và append-only audit. Tổng: **52 PostgreSQL integration tests passed**.

Lần kết nối đầu tiên dùng role không có trong cluster và thất bại ở fixture setup; không test nào chạy và không có dữ liệu thay đổi. Một lần test tiếp theo có assertion nhầm fixture `AgentStore` với `PostgresRecommendationStore`; assertion được chuyển đúng vị trí. Sau các điều chỉnh, hai nhóm PostgreSQL chạy thành công.

### Các kết quả khác

- Focused correlation/handoff: `python -m pytest -q tests/test_agent_core.py -k "handoff_related_alerts or handoff_l1_to_l2"` — **2 passed, 38 deselected**.
- Audit failure and recovery/lifespan: `python -m pytest -rs -q tests/test_agent_core.py -k "triage_review_audit_failure or sqlite_triage_review_writes_one"` — **2 passed, 38 deselected**. Injected IAM audit failure left the SQLite outbox durable; the Starlette lifespan worker delivered it without a client retry.
- Deterministic offline evaluation lịch sử: **80 mẫu PASS**, Recall@1 `0.9605` với ngưỡng `0.60`; đây không phải Gemini quality evidence.
- Một lần chạy kết hợp trước đó bị rate limiter trả `429`; test L1 chạy riêng pass. Kết quả cuối cùng là full filtered hermetic run ở trên.

## 5. Đánh giá nguồn và mức độ kiểm chứng

| Hạng mục | Trạng thái | Bằng chứng/giới hạn |
|---|---|---|
| L1 review/audit recovery | **IMPLEMENTED / TESTED** | SQLite outbox failure/recovery/lifespan; PostgreSQL atomicity/concurrency đã chạy |
| Agent RBAC, Four-Eyes, `executed=false` | **TESTED** | Hermetic security/workflow tests; không có hành động containment |
| Handoff relation/duplicate retry | **TESTED / INTEGRATION-TESTED** | Hermetic correlation và isolated PostgreSQL duplicate/constraint tests |
| PostgreSQL transaction/constraints | **INTEGRATION-TESTED** | Cluster và database ephemeral riêng; 52 test pass |
| Browser L1 → L2 flow trên revision hiện tại | **NOT VERIFIED** | Không chạy browser trong gate này |
| Wazuh ingestion trên runtime hiện tại | **NOT VERIFIED trong gate này** | Không gửi alert hoặc truy cập lab; lịch sử staging không chứng minh revision hiện tại |
| Gemini live quality/latency | **NOT VERIFIED** | Offline evaluator là deterministic, không gọi Gemini |
| Live ChromaDB/Neo4j retrieval và provenance | **NOT VERIFIED** | Không kết nối store live; không khẳng định cross-store sync |
| Runtime/source revision consistency | **NOT VERIFIED** | Không truy cập Ubuntu/staging host |
| Production readiness | **NOT VERIFIED** | Không deploy, migrate hoặc truy cập production |

## 6. Blockers và verdict

**Verdict:** `PASS_WITH_CONDITIONS` cho một đợt isolated staging có kiểm soát. Đây không phải chấp thuận deploy/production và không phải graduation sign-off.

Điều kiện trước khi coi workflow là demonstrable:

1. Xác minh bằng browser trên staging cô lập: L1 review → persisted handoff → L2 inbox, bao gồm retry/error UI và identity.
2. Xác minh revision đang chạy khớp source/tested revision; runtime consistency chưa được kiểm tra.
3. Chạy Wazuh replay, Gemini evaluation và live Hybrid RAG verification riêng theo quy trình được phép; không suy rộng từ mock/hermetic tests.

Rủi ro vận hành còn lại là outbox có thể tăng trong một IAM audit-store outage kéo dài; hiện worker ghi lỗi vào log nhưng chưa có metric/alert riêng cho pending depth. Đây không làm mất event và API không báo audit thành công khi event pending.

## 7. Thay đổi và môi trường

Các file được sửa hoặc cập nhật trong gate:

- `soar/recommendation/store.py`, `soar/persistence/store.py`: lưu review và IAM audit; retry recovery/transaction.
- `soar/agents/store.py`, `soc_dashboard/routes/agent_routes.py`, `soc_dashboard/server.py`: atomic handoff audit, phân loại duplicate chính xác, kiểm tra related-alert correlation và lifespan worker.
- `tests/test_agent_core.py`, `tests/test_qa_agent_soar_data.py`, `tests/test_qa_agent_admin_security.py`: failure/retry, correlation, PostgreSQL duplicate và lỗi audit regression.
- Báo cáo này, [STATE.md](../STATE.md), [TASKS.md](../TASKS.md), [HANDOFF.md](../HANDOFF.md) và [ADR.md](../decisions/ADR.md).

Các file này đã có một số thay đổi uncommitted từ các nhiệm vụ trước; danh sách trên chỉ định phạm vi đã được xem/sửa trong gate, không khẳng định toàn bộ diff của mỗi file bắt đầu từ nhiệm vụ này. Worktree giữ nguyên toàn bộ công việc có sẵn.

Không truy cập Ubuntu/production/partner infrastructure; không thay đổi Wazuh, credentials, TLS, firewall hoặc Tailscale; không chạy production migration, deploy, commit hay push. Không có dữ liệu ngoài test database được tạo trong session bị thay đổi.

**Ba ưu tiên tiếp theo:** browser workflow trên isolated staging; xác minh runtime/source revision; sau đó kiểm thử Wazuh replay + Gemini + live RAG riêng biệt và ghi rõ provenance từng kết quả.
