# BÁO CÁO RELEASE CUỐI — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Loại:** báo cáo phát hành và bàn giao tốt nghiệp · **Ngày:** 04/12/2026 ·
**Quyết định liên quan:** ADR-64 (`docs/decisions/ADR.md`)

## 1. Thông tin Git

| Mục | Giá trị |
|---|---|
| Branch | `release/2026-11-28-baseline` |
| HEAD trước release | `9ab7d2e7a14077b96d1ea359592de0d8640f4f17` |
| Remote | `origin` = `https://github.com/hallo235/SOC-AIsoar-HybridRAG.git` (không đổi URL) |
| Trạng thái so với remote trước release | đi trước 7 commit, không thiếu commit nào của remote (`git rev-list --left-right --count` = `7 0`); không có upstream cấu hình sẵn, push tường minh `origin release/2026-11-28-baseline` |
| Commit release | `76b4efe` — `release: finalize SOC-AIsoar-HybridRAG graduation package` (chi tiết §10) |
| Cách push | push thường, không force, không viết lại lịch sử, không merge nhánh khác |

## 2. Phạm vi release

Release này **không thay đổi mã nghiệp vụ**: các commit mã `8967042` … `e54baff` (sửa lỗi 400 khi liệt kê agent Wazuh, nút
"Điều tra thêm" chỉ hỏi trợ lý L2, thông báo EDR tiếng Việt, sửa quy tắc hub IP trong tương quan sự cố) đã có sẵn và đã được
cài lên máy chủ bằng bản vá trước release. Commit release chỉ thêm tài liệu, công cụ dựng tài liệu và một dòng chú thích tên
biến trong `.env.example`.

| Nhóm | Tệp |
|---|---|
| Tài liệu Markdown mới | `docs/FINAL_GRADUATION_REPORT.md`, `docs/DEFENSE_DEMO_SCRIPT.md`, `docs/DEFENSE_QA.md`, `docs/FINAL_ACCEPTANCE_MATRIX.md`, `docs/DEPLOYMENT_RUNBOOK.md`, `docs/FINAL_RELEASE_REPORT.md` |
| Word (`docs/final_submission/`) | `Bao_Cao_Tong_Quan_He_Thong_SOC_AIsoar_HybridRAG.docx`, `Kich_Ban_Bao_Ve_Do_An.docx`, `Bo_Cau_Hoi_Phan_Bien_Va_Tra_Loi.docx`, `Huong_Dan_Cai_Dat_Va_Van_Hanh.docx` |
| Hình | `docs/final_submission/figures/` — 7 sơ đồ Mermaid đã vẽ thành PNG, 3 ảnh giao diện môi trường demo |
| Công cụ | `docs/final_submission/tools/render_mermaid.py`, `build_docx.py`, `update_fields.ps1` |
| Tài liệu chuẩn cập nhật | `docs/STATE.md`, `docs/TASKS.md`, `docs/HANDOFF.md`, `docs/decisions/ADR.md` (ADR-64) |
| Cấu hình mẫu | `.env.example` (thêm tên biến `SOAR_ASYNC_INGESTION=false` và chú thích; không có giá trị bí mật) |
| Mã nguồn / test | không thay đổi trong commit release |

## 3. Kiểm tra bảo mật

| Kiểm tra | Kết quả |
|---|---|
| `gitleaks git --staged --redact` trước commit release | `no leaks found` |
| Quét định danh mạng thật (tên máy tailnet, IP LAN/Tailscale của lab) trong tệp được theo dõi | không có (định danh viết dạng `<soar-host>`, `<wazuh-manager-fqdn>`) |
| `.env`, khoá riêng, bản sao lưu cơ sở dữ liệu, log production | không được stage; `.env` bị `.gitignore` loại |
| Ảnh chụp màn hình | chỉ từ môi trường demo cô lập (dữ liệu mô phỏng, dải IP tài liệu `198.51.100.0/24`, `203.0.113.0/24`) |
| Lịch sử Git | đã biết từ trước: lịch sử công khai chứa máy chủ Neo4j Aura (không mật khẩu) và mật khẩu demo cũ (đã xoá khỏi cây, tài khoản cần đổi — A-04/CRED-02). Không viết lại lịch sử, không tự xoay vòng thông tin đăng nhập |

## 4. Kiểm thử trên HEAD phát hành (`9ab7d2e`)

| Lệnh | Môi trường | Kết quả |
|---|---|---|
| `python -m pytest -rs -q -p no:cacheprovider` | SQLite hermetic, IAM nghiêm ngặt | **2039 passed, 63 skipped, 0 failed** |
| `alembic upgrade head` + `SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55433/soar_release_ephemeral python -m pytest -rs -q -p no:cacheprovider` | PostgreSQL 18 tạo mới, loopback, đã xoá | **2095 passed, 7 skipped, 0 failed** |
| `python scripts/documentation/run_all_checks.py` | — | 4/4 PASS |

Hai lần chạy dùng cùng bộ test nên không cộng dồn. Bỏ qua trên PostgreSQL: 3 test live Gemini/Neo4j, 2 test Wazuh Indexer live
(BLOCKED), 1 test quyền file POSIX, 1 test cần `SOAR_POSTGRES_INTEGRATION_TESTS`.

Kiểm thử trình duyệt gần nhất (03/12/2026, môi trường demo cô lập): ADR-62 86/86, ADR-61 64/64, trợ lý 10/10, INV-01 19/19. Các
thay đổi giao diện sau đó chỉ có kiểm thử tĩnh.

## 5. Đã xác minh

- Wazuh → SOAR qua webhook có xác thực (live, từ 28/11/2026; quan sát lại 04/12/2026).
- Hàng đợi bền vững, chống trùng (retry của Wazuh nhận `DUPLICATE`), DLQ, Four-Eyes, first-decision-wins, nhật ký chỉ ghi
  thêm (PostgreSQL thật cô lập).
- Wazuh Manager API qua TLS CA ghim (live, 03/12/2026).
- Một lần chặn IP thật qua Active Response sau Four-Eyes, đối tác lab xác nhận (03/12/2026 17:28:40Z).
- Gemini trên 10 kịch bản tổng hợp có nhãn (G-4, một lần chạy 01/12/2026).

## 6. Chỉ mock / dry-run

- Kéo từ Wazuh Indexer: máy chủ HTTPS giả lập.
- Hợp đồng Active Response, cổng thực thi, preflight: Wazuh giả lập (`MockWazuhApi`) trong test; preflight chỉ đọc.
- Phần lớn kiểm thử agent: chế độ xác định hoặc router giả lập (không gọi Gemini).

## 7. Chưa kiểm chứng

- Kết quả 651/652 về SOAR; tự gỡ chặn quan sát từ phía SOAR; lệnh `add` thứ hai lúc 17:44:43Z chưa đối chiếu với log máy chủ.
- Giảm lỗi 499 sau khi bật `SOAR_ASYNC_INGESTION=true`.
- Nội dung Neo4j/ChromaDB thật; chất lượng Gemini trên dữ liệu thật.
- S7 (agent dc01 disconnected); giao diện SOAR Developer trên trình duyệt.

## 8. Rủi ro còn lại

| Rủi ro | Ghi chú |
|---|---|
| Thực thi chặn đang BẬT trên máy chủ với phạm vi mọi rule lab (ADR-63) | duyệt một ca S1/S2/S4 sau 15 phút là chặn máy tấn công của lab 15 phút; tắt bằng `SOAR_EDR_LIVE_RESPONSE_ENABLED=false` |
| Mật khẩu demo dùng chung trên staging | A-04 |
| CA lab thiếu Key Usage (ngoại lệ có ghim) | ADR-60; nên cấp lại CA sau buổi bảo vệ |
| HMAC v2 chưa bắt buộc | đặt `SOAR_WEBHOOK_HMAC_V2_REQUIRED=true` khi đối tác dùng bộ gửi mới |
| Kho công khai, lịch sử chứa thông tin cũ | không viết lại lịch sử theo yêu cầu |

## 9. Hướng dẫn sử dụng

```bash
git clone https://github.com/hallo235/SOC-AIsoar-HybridRAG.git
cd SOC-AIsoar-HybridRAG && git checkout release/2026-11-28-baseline && git pull
```

Bộ Word nằm ở `docs/final_submission/`. Mở bằng Microsoft Word; nếu mục lục chưa hiện số trang, bấm vào mục lục và nhấn F9
(hoặc chạy `powershell -ExecutionPolicy Bypass -File docs/final_submission/tools/update_fields.ps1`). Dựng lại từ Markdown:
`render_mermaid.py` (cần Playwright + Edge + `mermaid.min.js`) rồi `build_docx.py` (cần `python-docx`). Thông tin trang bìa
(sinh viên, mã sinh viên, lớp, giảng viên, khoa) là ô giữ chỗ để sinh viên điền.

**Xác nhận vận hành:** release này **không** triển khai lên Ubuntu, không cập nhật `/opt/soc-aisoar`, không chạy migration
production, không thay đổi PostgreSQL production, Wazuh, thông tin đăng nhập, TLS, tường lửa hay Tailscale, không gửi cảnh
báo hay lệnh ứng phó tới hệ thống đối tác. Push Git không đồng nghĩa cập nhật máy chủ.

## 10. Kết quả commit và push

| Mục | Giá trị |
|---|---|
| Commit release | `76b4efeb46bc7f7f018c039f8a20c2f0a5894290` — `release: finalize SOC-AIsoar-HybridRAG graduation package` |
| Số tệp | 28 (6 Markdown mới, 4 tài liệu chuẩn cập nhật, 4 DOCX, 10 PNG, 3 công cụ, `.env.example`) |
| `git diff --cached --check` | không lỗi |
| `gitleaks git --staged --redact` | `no leaks found` (~248 KB quét) |
| `python scripts/documentation/run_all_checks.py` | 4/4 PASS |
| Push | `git push origin release/2026-11-28-baseline`: `dd3df72..76b4efe` — remote xác nhận; sau `git fetch`, `origin/release/2026-11-28-baseline` = `76b4efe`, chênh lệch `0 0` |
| Commit này | ghi lại kết quả trên (chỉ tài liệu), push cùng nhánh |

**Verdict: `RELEASE_COMMITTED_AND_PUSHED`.**
