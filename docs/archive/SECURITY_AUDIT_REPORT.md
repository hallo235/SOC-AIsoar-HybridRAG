# Security Audit Report — Repository & Infrastructure Exposure

> Ngày: 2026-11-07 (Mission 3). Không in, không ghi lại giá trị secret nào trong báo cáo này.
> Công cụ quét: script nội bộ (scratchpad) quét working tree + **toàn bộ lịch sử Git** (22 commit, mọi ref, 676 blob);
> giá trị được so khớp với `.env` cục bộ bằng **sha256**, chỉ in "hình dạng" đã che.

## 1. Trạng thái repository

| Hạng mục | Kết quả |
|---|---|
| Branch | `main`, tracking `origin/main` |
| Remote | `https://github.com/hallo235/SOC-AIsoar-HybridRAG.git` |
| Khả năng hiển thị remote | **PUBLIC** (GitHub API không xác thực: `private=false, visibility=public`) |
| `origin/main` | `81bff7b` (2026-11-05) — **đã push** |
| Commit cục bộ chưa push | `2c50f0d` → `83bdef6` (Mission 1–3) + commit tài liệu cuối phiên. **Không push.** |
| Ref khác | `refs/agents/*/checkpoints/*` (checkpoint cục bộ của agent trước, không có trên remote) |
| `.env` từng bị commit? | **Không** (không commit nào chạm `.env`) |

## 2. Phát hiện

| # | Thông tin | Vị trí | Loại | Đã push? | Mức độ |
|---|---|---|---|---|---|
| F1 | Neo4j Aura **host** (instance id) trong URI | `docs/checkpoint-live-data-pipeline.md`, `docs/phase35-live-validation.md`, `docs/two-dashboard-validation.md` | Thông tin hạ tầng | **Có** (`81bff7b`, repo public) | Trung bình |
| F2 | Neo4j **username** và **database name** (Aura: trùng instance id) | 2 file đầu ở trên | Định danh tài khoản | **Có** | Trung bình |
| — | `NEO4J_PASSWORD`, `GOOGLE_API_KEY` trong các file trên | `phase35-live-validation.md` | **Placeholder đã che** (dạng `<……>`) — không phải giá trị thật | — | Không |
| — | `GOOGLE_API_KEY`/`GEMINI_API_KEY`/`NEO4J_PASSWORD` trong README, `docs/REPORTS/09_*`, `11_*` | | Placeholder (`your_…_here`) | — | Không |
| — | Pattern Google API key thật (`AIza…`), GitHub/AWS/Slack token, private key | toàn bộ lịch sử | **Không tìm thấy** | — | — |
| — | Password trong `data/Security-Datasets/**/_metadata/*.yaml` | dataset OTRF công khai (lab tấn công mô phỏng) | Dữ liệu bên thứ ba công khai, không phải credential của dự án | — | Không |

**Kết luận:** chỉ có **URI/host và username** bị lộ; **không có password, API key hay token thật** nào từng được commit
(không giá trị nào khớp hash với `.env`). Không cần quy trình thu hồi credential khẩn cấp.

## 3. Đánh giá rủi ro (chỉ URI + username)
- Neo4j Aura bắt buộc TLS + xác thực; host + username **không đủ** để truy cập nếu password mạnh và không bị lộ ở nơi khác.
- Rủi ro còn lại: kẻ tấn công biết đích để **brute-force / password spraying** và để nhắm mục tiêu (instance id cố định).
- Vì repo public và commit đã push, thông tin này phải được coi là **đã công khai vĩnh viễn** (có thể đã bị fork / cache / index);
  xóa khỏi working tree không thu hồi được.

## 4. Đã xử lý (commit `41eeb60`)
- Che thông tin trong 3 tài liệu bằng placeholder: `neo4j+s://<NEO4J_HOST>`, `NEO4J_USER=<NEO4J_USERNAME>`,
  `NEO4J_DATABASE=<NEO4J_DATABASE>`, `<NEO4J_INSTANCE_ID>` (11 vị trí). Quét lại: 0 file trong working tree chứa instance id.
- `.gitignore`: thêm `.env.*` (trừ `.env.example`), `.streamlit/secrets.toml`, `*.pem`, `*.key`, `*.p12`, `*.pfx`,
  `credentials*.json`, `service-account*.json`, `.pytest_cache/`, `.service-logs/`. Đã kiểm tra bằng `git check-ignore`.
- `.env.example`: bổ sung toàn bộ biến cấu hình mới (webhook token/limit, context engine mode, store path, biến live test
  riêng `SOAR_TEST_NEO4J_*`) — chỉ placeholder.
- Health check / UI / test **không bao giờ** trả giá trị secret (có test: `test_health_neo4j_not_probed_by_default_and_auth_failure_is_distinguished`,
  `test_health_gemini_never_calls_api_and_is_not_verified`, `test_webhook_token_required_when_configured` — token webhook
  không xuất hiện trong `/api/health`).

## 5. Lịch sử Git — KHÔNG rewrite (cần quyết định của người dùng)

Lịch sử **không** bị sửa. Phương án đề xuất, theo thứ tự ưu tiên:

1. **Khuyến nghị — đổi mật khẩu Neo4j Aura** (Aura console → Reset password) và cập nhật `.env`. Lý do phòng ngừa:
   đích đã công khai; chi phí thấp; không phụ thuộc vào việc dọn lịch sử. Cân nhắc tạo instance/user mới nếu muốn
   vô hiệu hóa hẳn định danh đã lộ.
2. **Tùy chọn — dọn lịch sử** (chỉ khi người dùng xác nhận, vì phải force-push và mọi clone phải clone lại):
   ```bash
   # trên một bản clone mirror riêng, KHÔNG phải working copy này
   git clone --mirror https://github.com/hallo235/SOC-AIsoar-HybridRAG.git
   # tạo replacements.txt: một dòng "<instance-id>==><NEO4J_INSTANCE_ID>" (không commit file này)
   git filter-repo --replace-text replacements.txt
   git push --force --mirror
   ```
   Sau đó yêu cầu GitHub Support xóa cache view của commit cũ nếu cần. Không làm được việc "thu hồi" các fork/clone đã có.
3. Chuyển repo sang private nếu không có nhu cầu công khai.

Các commit cục bộ chưa push (Mission 1–3) **không** chứa host/username (đã quét diff).

## 6. Hướng dẫn cấu hình bằng biến môi trường

- Sao chép `.env.example` → `.env` (đã gitignore), điền giá trị thật. Không đặt secret trong tài liệu, code, test hay commit message.
- Biến bắt buộc cho live: `GOOGLE_API_KEY` (hoặc `GEMINI_API_KEY`), `NEO4J_URI`, `NEO4J_USER`/`NEO4J_USERNAME`, `NEO4J_PASSWORD`,
  `NEO4J_DATABASE`, `SOAR_ENABLE_LIVE_ENRICHMENT=true` (mặc định tắt).
- Webhook: `SOAR_WEBHOOK_TOKEN` (khuyến nghị đặt khi cấu hình Wazuh integration), `SOAR_WEBHOOK_MAX_BYTES`, `SOAR_WEBHOOK_RATE_LIMIT`.
- Live test dùng **biến riêng** `SOAR_TEST_NEO4J_*` trỏ tới DB test — không dùng `NEO4J_*` production (xem `TEST_ISOLATION_REPORT.md`).
- Khi ghi tài liệu, dùng placeholder `<NEO4J_HOST>`, `<NEO4J_USERNAME>`; kiểm tra bằng lệnh chỉ đọc kiểu
  `python -c "import os; print(bool(os.getenv('NEO4J_URI')))"` thay vì in giá trị.

## 7. Phát hiện bảo mật khác trong phiên
- Streamlit (PID cũ 25436) lắng nghe `0.0.0.0:8501` và `[::]:8501` **không xác thực** → đã giới hạn `127.0.0.1` (`.streamlit/config.toml`, commit `83bdef6`); kiểm chứng: qua IP LAN bị từ chối.
- Import `soar` mở `data/recommendations.db` ở chế độ ghi (singleton) → singleton lazy (commit `970d6a0`).
- `allow_live=True` là mặc định ở `PlaybookEngine.run`, 16 hàm `execute()` và `KnowledgeRetriever.retrieve_for_alert` → đổi mặc định an toàn `False`.
- Thay đổi chưa commit **không thuộc phiên này** trong `soc_dashboard/server.py` (xuất hiện 02:45 khi phiên đang chạy: bắt rộng `Exception` trong websocket handler, thêm `WindowsSelectorEventLoopPolicy`) — được giữ nguyên, không commit. Ghi chú: bắt `Exception` rộng có thể che lỗi thật của websocket.
