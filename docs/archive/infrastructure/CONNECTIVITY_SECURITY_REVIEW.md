# CONNECTIVITY SECURITY REVIEW (Mission 4N.40)

Phạm vi: queue/webhook (Path B), Wazuh Indexer pull (Path A), cấu hình triển khai trong repo. Không có kiểm tra
nào trên máy Ubuntu hay lab Wazuh. Nhãn: **VERIFIED** (đọc code + test chạy thật trên máy dev/PostgreSQL cô lập),
**PARTIALLY VERIFIED**, **NOT VERIFIED**, **BLOCKED BY EXTERNAL INFRASTRUCTURE**.

## 1. Lỗi đã sửa (queue / webhook)

| # | Lỗi (trước 4N.40) | Bằng chứng | Sửa | Trạng thái |
|---|---|---|---|---|
| Q1 | `mark_completed` đọc-rồi-ghi: worker cũ hoàn tất sau khi worker mới reclaim → ghi đè (lost update) | Tái hiện trên PostgreSQL 18 bằng cửa sổ chèn giữa đọc và ghi: A ghi PROCESSED, hoàn tất hợp lệ của B bị từ chối | Một `UPDATE` có điều kiện (status, worker, fencing_token) | FIXED — `tests/test_mission4n40_pg_queue_concurrency.py::test_stale_completion_races_reclaim_without_lost_update` (40 vòng đồng thời, PostgreSQL) |
| Q2 | `process_sync` không kiểm tra lease: chiếm item worker khác đang xử lý, chạy handler lần 2 | Tái hiện trên PostgreSQL: handler chạy, hoàn tất của chủ lease bị từ chối | Claim CAS riêng cho item, từ chối `LEASE_HELD_BY_OTHER_WORKER` | FIXED — `test_process_sync_and_worker_race_runs_handler_once` (20 vòng, PostgreSQL) |
| Q3 | `worker_id`/`fencing_token` tùy chọn → gọi thiếu là bỏ qua kiểm tra | đọc code | bắt buộc, `OWNERSHIP_PROOF_REQUIRED` | FIXED — `test_missing_ownership_proof_is_rejected` |
| Q4 | Lỗi DB khi claim → fallback sang bản sao RAM → xử lý trùng | đọc code | không fallback ở chế độ DB | FIXED — `test_completion_and_claim_db_errors_never_report_success` |
| Q5 | Kết quả claim dùng chung object mirror → lần claim sau đổi token trong tay worker trước | phát hiện khi đo trên PostgreSQL (tokenA đổi thành 2) | trả snapshot | FIXED — `test_stale_worker_cannot_complete_renew_or_fail_after_reclaim` |
| W1 | Production (`SOC_ALLOW_REMOTE=true`) không đặt token → webhook nhận alert ẩn danh | đọc code + `.env.example` | credential bắt buộc khi qua proxy/remote; thiếu cấu hình → 503 | FIXED — `tests/test_mission4n40_webhook_security.py::TestAuthentication` |
| W2 | Lỗi lưu queue ở đường đồng bộ bị nuốt (trừ khi chuỗi lỗi chứa "DB Outage") → xử lý + 202 | đọc code | mọi lỗi enqueue → 503, không xử lý | FIXED — `TestDurableAcknowledgement` |
| W3 | Body đọc toàn bộ trước khi kiểm tra kích thước khi không có Content-Length | đọc code | đọc theo stream, cắt ở giới hạn | FIXED — `test_oversized_declared_and_chunked` |
| W4 | Alert live từ sender Wazuh bị gắn `simulation` (đọc `source_mode` sai tầng) | đọc code | `resolve_source_mode` (envelope + alert, bảo thủ) | FIXED — `TestProvenance` (9 trường hợp) |
| W5 | `soar/cli.py` replay gọi `enqueue(event_type=…)` không tồn tại → mọi replay lỗi | đọc code | sửa chữ ký, `source_mode="replay"` | FIXED (đọc code; chưa có test CLI riêng) |

## 2. Kiểm tra theo yêu cầu

| Hạng mục | Kết quả | Nhãn |
|---|---|---|
| PostgreSQL / Uvicorn không lộ ra ngoài | repo: Uvicorn `--host 127.0.0.1`, PostgreSQL `localhost`; flow matrix chặn 5432/8765 | VERIFIED (repo) · BLOCKED (máy Ubuntu) |
| Nginx là điểm vào duy nhất | `deploy/ubuntu/nginx-soar.conf` :80→301, :443 TLS | VERIFIED (repo) · BLOCKED (máy Ubuntu) |
| Indexer chỉ qua mạng riêng | yêu cầu ACL `tag:soar → tag:wazuh:9200`; policy đề xuất hiện KHÔNG có grant này | BLOCKED BY EXTERNAL INFRASTRUCTURE |
| TLS verification bật, không fallback | `build_tls_context`: CERT_REQUIRED + check_hostname, không cờ tắt; `http://` và `VERIFY_TLS=false` bị từ chối khi load config | VERIFIED (MOCK TLS: CA sai, hostname sai, leaf thiếu AKI đều bị từ chối) |
| CA trust đúng | phụ thuộc CA thật của Indexer | BLOCKED BY EXTERNAL INFRASTRUCTURE |
| Credential ngoài source control | `.env.example` để trống; hỗ trợ `WAZUH_INDEXER_PASSWORD_FILE`; gitleaks trên commit: 0 leak | VERIFIED |
| Webhook auth bắt buộc | xem W1 | VERIFIED (local) |
| Giới hạn kích thước nhất quán | app 256 KiB stream; Nginx location webhook 256k; route khác 6 MiB | VERIFIED (repo) |
| Proxy header an toàn | app không đọc giá trị XFF; chỉ có mặt → chặt hơn; Uvicorn chỉ tin 127.0.0.1; test với `ProxyHeadersMiddleware` | VERIFIED (local) |
| Log không lộ secret | test caplog với token; lỗi Indexer chỉ chứa status + `error.type`; `repr` client/config ẩn mật khẩu | VERIFIED |
| Credential Wazuh read-only | client chỉ gọi GET `/`, `_cat/indices`, `_mapping`, POST `_search`; quyền thật do chủ Wazuh cấp | PARTIALLY VERIFIED (code) · BLOCKED (role thật) |
| Retry không sinh trùng vô hạn | retry client ≤ 5 (mặc định 3), chỉ lỗi tạm thời; enqueue idempotent; checkpoint không lùi | VERIFIED |
| Queue an toàn khi đồng thời | 4 test PostgreSQL đồng thời | VERIFIED (PostgreSQL cô lập) |
| Không có phản ứng phá hủy tự động | pull/push chỉ enqueue; không gọi Manager API / active response; `executed=false` giữ nguyên | VERIFIED (code) |

## 3. Rủi ro còn lại

| # | Rủi ro | Mức | Khuyến nghị |
|---|---|---|---|
| R1 | Timestamp webhook không nằm trong HMAC → kẻ có một request hợp lệ có thể gửi lại với timestamp mới; giảm nhẹ bởi dedup fingerprint (alert Wazuh có `id` ổn định) | Trung bình | v2: ký `timestamp + "." + body` (cần đổi sender của đối tác) |
| R2 | Sender dùng một `api_key` cho token và HMAC → token = secret | Thấp | tách khóa khi nâng cấp sender |
| R3 | Python 3.13 bật `VERIFY_X509_STRICT`: chứng chỉ Indexer thiếu Authority/Subject Key Identifier sẽ bị từ chối (`TLS_VERIFY: Missing Authority Key Identifier`) | Vận hành | chủ Wazuh kiểm tra/tái phát hành cert theo RFC 5280; KHÔNG thêm cờ nới lỏng |
| R4 | Rate limiter webhook trong RAM, sau bước auth | Thấp | Nginx `limit_req` đã có; cân nhắc giới hạn trước auth |
| R5 | `login.html` chứa mật khẩu demo plaintext (Phase 0) | Cao | ngoài phạm vi 4N.40 — cần task riêng |
| R6 | `?token=` được chấp nhận trên mọi route | Trung bình | ngoài phạm vi — task riêng |
| R7 | `soar/ingestion.py:_alert_fingerprint` (dedup trong orchestrator) vẫn băm toàn payload | Thấp | không đổi để giữ tương thích fingerprint đã lưu trong recommendation store; queue dedup chạy trước |
| R8 | Docker (`docker-entrypoint.sh`) không đặt `--forwarded-allow-ips` | Thấp | chỉ ảnh hưởng triển khai Docker |
