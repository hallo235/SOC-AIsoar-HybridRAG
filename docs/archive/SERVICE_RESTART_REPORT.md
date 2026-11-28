# Service Restart Report

> Ngày: 2026-11-07, ~02:45 (giờ máy). Restart sau khi mọi thay đổi code của Mission 3 đã được commit và test.

## 1. Kiểm tra trước khi dừng

| | Streamlit | Starlette |
|---|---|---|
| PID | 25436 (python) — con của wrapper 25684 (`streamlit.exe`) | 28024 |
| Còn sống | Có | Có |
| Command line | `streamlit.exe run soc_ui.py --server.port 8501 --server.headless true` | `python.exe -m soc_dashboard.server` |
| Khởi động lúc | 2026-11-06 20:15:04 | 2026-11-06 19:59:44 |
| Process cha | PowerShell 27896 (`streamlit run soc_ui.py …`) | PowerShell 14048 (`python -m soc_dashboard.server`) |
| Cổng (netstat) | **`0.0.0.0:8501` và `[::]:8501`** | `127.0.0.1:8765` |
| Working dir | Thư mục dự án (đường dẫn tương đối `soc_ui.py` / `-m soc_dashboard.server` chỉ chạy được từ gốc dự án) | như trái |
| Cấu hình DB | mặc định `data/recommendations.db` (không có `SOAR_RECOMMENDATION_DB`) | như trái |
| Live | tắt (`.env` không đặt `SOAR_ENABLE_LIVE_ENRICHMENT`) | `/api/health`: mọi cờ live = false |

PID không bị tái sử dụng: command line, process cha, cổng lắng nghe và nội dung `/api/health` khớp với dịch vụ dự án; mỗi lệnh dừng được kiểm tra lại command line ngay trước khi gọi `Stop-Process` (script hủy nếu không khớp).

## 2. Thực hiện
1. Starlette: dừng 28024 → chờ cổng 8765 trống → khởi động lại đúng lệnh cũ (`python -m soc_dashboard.server`, working dir = gốc dự án, chạy nền, log vào `.service-logs/` — đã gitignore). **PID mới: 15960** (02:44:57).
2. Streamlit: dừng 25436 rồi wrapper 25684 → chờ cổng 8501 trống → khởi động lại đúng lệnh cũ (`streamlit run soc_ui.py --server.port 8501 --server.headless true`). **PID mới: 4244 (wrapper) / 23440 (python)** (02:45:15).
3. Thay đổi cấu hình duy nhất: `.streamlit/config.toml` thêm `[server] address = "127.0.0.1"` (console không có xác thực trước đây mở ra mọi interface). Có thể đảo ngược.
- Không tạo instance trùng (chỉ một listener mỗi cổng); không migration; không ghi/xóa DB.
- Lưu ý: approval PENDING lưu trong bộ nhớ của Starlette cũ (ApprovalStore in-memory) mất khi restart; bản sao approval vẫn nằm trong `analyst_review` của recommendation (SQLite).

## 3. Kiểm chứng sau restart (request không ghi DB)

| Kiểm tra | Kết quả |
|---|---|
| `http://localhost:8501/_stcore/health` | 200 `ok` |
| `http://localhost:8501/` | 200 |
| Streamlit qua IP LAN | **từ chối** (trước đây mở) — log: `Uvicorn server started on 127.0.0.1:8501` |
| `GET /api/health` | 200 — `status=ready`, `webhook_auth=localhost-only`, `webhook_max_bytes=262144`, live/security actions = false (trường `webhook_*` xác nhận **code mới** đang chạy) |
| `GET /api/recommendations` | 200 — 11 recommendations |
| `GET /api/webhook/wazuh` | 405 (route POST-only tồn tại) |
| `POST` JSON lỗi / mảng / thiếu `rule` / `rule.id` sai / 300 KiB | 400 / 400 / 400 / 400 / 413, body `{"status":"REJECTED","detail":…}` — bị chặn trước orchestrator |
| Starlette qua IP LAN | từ chối |
| DB thật trước/sau | 11 bản ghi, digest nội dung **không đổi** |
| UI (AppTest, cùng code, bản sao DB) | 0 exception; queue 11 alert; workspace 15 mục; lọc; Acknowledge/Approve/Escalate (DB tạm); Pipeline Inspector; Health; DB thật không đổi |

Không gửi alert hợp lệ vào webhook của dịch vụ thật (sẽ ghi DB vận hành); luồng chấp nhận hợp lệ được kiểm chứng bằng `TestClient` trên DB tạm (`test_webhook_accepts_valid_alert_and_never_executes_actions`, `test_webhook_duplicate_is_idempotent`).

## 4. Cách khởi động (đã ghi lại)
```powershell
# từ gốc dự án
python -m soc_dashboard.server                                   # 127.0.0.1:8765
streamlit run soc_ui.py --server.port 8501 --server.headless true # 127.0.0.1:8501 (theo .streamlit/config.toml)
```

## 5. Ghi chú
- Trong lúc restart, `soc_dashboard/server.py` bị một tác nhân khác sửa (02:45:34 và 02:45:52; thay đổi websocket exception handling + `WindowsSelectorEventLoopPolicy`). Starlette mới khởi động lúc 02:44:57 nên **đang chạy bản đã commit**, không chứa thay đổi này. Thay đổi được giữ nguyên trong working tree, không commit.
- `netstat` trong môi trường này đôi khi trả kết quả thiếu; trạng thái lắng nghe được kiểm chứng bằng HTTP (localhost vs IP LAN) và log khởi động.
