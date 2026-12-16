# CODE REPAIR REPORT — HEALTH-01

**Ngày:** 2026-12-07 · **Nhánh:** `release/2026-11-28-baseline` @ `d0ff305` · **Trạng thái:** đã commit (sau `de7d875`);
cần release đầy đủ trên VM vì `requirements.txt` đổi · **Audit gốc:** [FULL_CODE_HEALTH_AUDIT.md](FULL_CODE_HEALTH_AUDIT.md) (mã H-x dùng chung)

## 1. File đã sửa

Các thay đổi WS-TOKEN-01 có từ trước (`soc_dashboard/server.py`, `soc_dashboard/web/soc1.js`,
`tests/test_ws_token01_no_token_in_url.py`) được giữ nguyên, không tính vào bảng dưới.

| File | Vấn đề | Nguyên nhân gốc | Cách sửa | Test hồi quy |
|---|---|---|---|---|
| `requirements.txt` | H-1: thiếu `langchain-chroma` | Gói dùng ở 5 module nhưng chưa từng khai báo | Thêm `langchain-chroma>=1.1.0,<2`. `pip install --dry-run` trên `.venv` không đổi gói nào khác; `pip check` sạch. | `test_every_langchain_chroma_import_is_a_declared_dependency` |
| `soar/playbook_engine.py` | H-2: dict alert không bao giờ được chuẩn hoá | `from_raw_alert(alert)` thiếu keyword bắt buộc `source`, `TypeError` bị nuốt | Truyền `source=str(alert.get("source") or "unknown")`; không tự đặt `source_mode`/`is_mock`, tức không bịa provenance | `test_playbook_engine_normalises_dict_alerts_with_a_source[select\|run]`, `test_playbook_engine_dict_without_source_is_labelled_unknown_not_live` |
| `base_rag.py` | H-3, H-4, H-6, H-7, H-8, H-12 | Xem audit mục 6 | LLM khởi tạo lười (`get_llm()`) bên trong `try` của `query_base_rag`. Bỏ qua từng bản ghi JSON lỗi thay vì huỷ cả file. Lỗi Chroma được ghi log và trả `("", [])`, không đưa vào prompt. `DB_DIR` đọc `CHROMA_DB_DIR` (mặc định giữ `./chroma_db`). `api_key=SecretStr(...)`. Kiểu `list[Document]`; bỏ biến không dùng. | `test_base_rag_imports_without_an_api_key_and_reports_the_error`, `test_base_rag_uses_the_isolated_chroma_dir`, `test_base_rag_chroma_failure_is_not_fed_to_the_prompt_as_knowledge`, `test_base_rag_json_reader_skips_bad_records_instead_of_aborting` |
| `app.py`, `graph_rag.py`, `ingest_log_chroma.py`, `scripts/ingest_knowledge.py` | H-8: `No parameter named "google_api_key"` | Pylance chỉ nhận alias `api_key` (kiểu `SecretStr \| None`) | `api_key=SecretStr(GOOGLE_API_KEY) if GOOGLE_API_KEY else None`. Đã kiểm chứng trên langchain-google-genai 4.3.3 và 4.5.3: cùng giá trị key, cùng `ValidationError` khi thiếu key. | Các test hiện có của `graph_rag`/Gemini-only guard |
| `soar/knowledge_taxonomy.py`, `soc_dashboard/iam_guard.py`, `scripts/continuous_evaluation.py`, `scripts/verify_mission4n2_frontend.py` | H-9: `Tuple`/`Any`/`Optional` chưa định nghĩa | Thiếu import `typing`; được che bởi annotation hoãn | Thêm tên còn thiếu vào dòng `from typing import …` | `test_annotations_resolve[…]` (3 case, gọi `typing.get_type_hints`) |
| `tests/test_mission4n12_adapters.py` | H-10: escape `\.` không hợp lệ | Docstring có đường dẫn Windows | Đổi thành docstring raw `r"""…"""` | Kiểm tra `compile()` với `SyntaxWarning` coi là lỗi |
| `tests/test_mission4n4_wazuh_adaptation.py` | H-11: `assert` luôn đúng | `enqueue()` trả tuple | Tách `item, is_duplicate`; kiểm `item.ingress_id` và `is_duplicate is False` | Chính test đó |
| `capture_mission_4n8_screenshots.py` (**đã xoá**) | H-5: `NameError` khi chạy | Gọi `demo_password()` trước khi import; script cũ của Mission 4N.8 dùng tài khoản đã bỏ và import `soc_dashboard.server` ở cấp module (chạm PostgreSQL theo `.env`) | Xoá theo quyết định của chủ dự án ("tối ưu nhất"). Sửa cho nó chạy được còn nguy hiểm hơn. `SECURITY.md` và `HANDOFF.md` đã bỏ đường dẫn chết. Các script `capture_*` còn lại thuộc task A-11. | `ruff --select F821` không còn lỗi nào |
| `tests/test_health01_code_health.py` (mới) | — | — | 11 test trên. Dữ liệu dùng IP tài liệu RFC 5737, không dùng IP lab. Pyright strict: 0 lỗi. | — |
| `docs/audit/FULL_CODE_HEALTH_AUDIT.md`, `docs/audit/CODE_REPAIR_REPORT.md` (mới), `docs/quality/FAILURE_KB.md` (F-093, F-094, F-095), `docs/TASKS.md` (HEALTH-01, WS-TOKEN-01) | — | — | Tài liệu | `python scripts/documentation/run_all_checks.py` → 4/4 PASS |

**Thay đổi môi trường (ngoài git):** cài `langchain-chroma==1.2.0` vào `.venv/` của repo (bị gitignore). `pip freeze`
trước và sau chỉ khác đúng dòng này. Không đổi phiên bản gói nào khác, không đụng Python hệ thống.

**Kiểm tra mutation:** khôi phục tạm từng lỗi cũ thì test tương ứng đỏ: thiếu `source` → 3 fail; bỏ import
`typing` → 3 fail; `base_rag.py` bản HEAD → 4 fail. Sau đó code đã được khôi phục (diff không đổi).

## 2. Lệnh test và kết quả thực tế

| Lệnh | Kết quả |
|---|---|
| Mốc chuẩn trước khi sửa: `python -m pytest -rf -q -p no:cacheprovider` (Python hệ thống, có WS-TOKEN-01) | 2106 passed, 63 skipped, 0 failed |
| `python -m pytest -rfs -q -p no:cacheprovider` (Python hệ thống, sau sửa) | **2117 passed, 63 skipped, 0 failed** (334.6 s) |
| `.venv/Scripts/python.exe -m pytest -rfs -q -p no:cacheprovider` (môi trường đúng `requirements.txt`) | **2117 passed, 63 skipped, 0 failed** (313.5 s) |
| Test liên quan sau lần sửa cuối (`test_health01…`, `test_ws_token01…`, `test_mission4n4…`, `test_mission4n12…`, `.venv`) | 52 passed |
| `python scripts/documentation/run_all_checks.py` | 4/4 PASS |
| `gitleaks dir --redact <file>` cho 20 file đã sửa hoặc mới | no leaks found (20/20) |
| `ruff check --isolated --select F821,F822,F823,E9 <file đã sửa>` | All checks passed |

Pytest cách ly: "live/real-data access attempts: 0 · real data changed: none" (`data/recommendations.db`,
`chroma_db/`).

**63 test skip (không phải pass):**

| Số lượng | Lý do |
|---|---|
| 56 | Cần `SOAR_EPHEMERAL_PG_URL` (PostgreSQL ephemeral không chạy trong phiên này; các thay đổi không đụng code DB/queue) |
| 1 | Cần `SOAR_POSTGRES_INTEGRATION_TESTS=1` |
| 5 | Live test (3 `SOAR_LIVE_TESTS`, 2 Wazuh Indexer): BLOCKED BY EXTERNAL INFRASTRUCTURE |
| 1 | POSIX file modes (chạy trên Windows) |

## 3. Số liệu chẩn đoán trước và sau

| Nguồn | Trước | Sau |
|---|---|---|
| Pylance `base_rag.py` | 29 | **0** |
| Pyright `basic` (error + warning) | 2042 + 8, trên 430 file | 2021 + 6, trên 432 file |
| Pyright `strict` (error + warning) | 23257 + 2 | 23145 + 2 |
| Undefined variable / invalid escape / assert-always-true (basic) | 6 / 1 / 1 | 0 / 0 / 0 |
| CallIssue (basic) | 26 | 15 (còn lại chỉ là chẩn đoán tĩnh, xem audit mục 7) |
| `ruff` F821 (tên chưa định nghĩa) | 5 (H-5) | 0 (script đã xoá) |

Số đếm strict sau khi sửa đã gồm 2 file test mới. File `test_health01…` là 0; số còn lại thuộc
`test_ws_token01…` và code chưa ghi kiểu có từ trước.

## 4. Vấn đề còn lại (cố ý không sửa)

| Mục | Lý do |
|---|---|
| ~700 chẩn đoán SQLAlchemy `Column` | Muốn hết phải chuyển model sang `Mapped[...]`, tức đổi hợp đồng schema dùng chung (cần ADR). Không có lỗi runtime nào. |
| ~886 chẩn đoán Optional | Giới hạn thu hẹp kiểu của Pyright; đã xem mẫu, đều có điều kiện chặn khi chạy |
| 106 `reportMissingImports` | Module cạnh test/script mà pytest và `python scripts/x.py` tự thêm vào `sys.path`; `docx`/`playwright` là gói tuỳ chọn của công cụ |
| ~19 700 chẩn đoán strict họ `reportUnknown*`/annotation | Thư viện không có stub và code chưa ghi kiểu. Không tắt bằng `# type: ignore` hay đổi cấu hình (theo yêu cầu). |
| 486 F401 / 68 F841 / 36 F541 (ruff) | Import/biến không dùng, f-string không có placeholder. Thuộc dạng dọn dẹp, có thể làm ở một đợt riêng. 81 F811 là fixture pytest bị ruff hiểu nhầm, không có test nào bị che. |
| H-13 mô hình embedding khi truy vấn khác khi ingest | Không đọc `.env` hay `chroma_db/` thật để xác minh |
| Python hệ thống lệch `requirements.txt` | Không tự nâng hay hạ gói trên Python hệ thống |

**Khuyến nghị cấu hình (chưa áp dụng):** đặt workspace setting `python.analysis.extraPaths: ["tests", "scripts"]`
để Pylance giải được các import cạnh test/script. Việc này phản ánh đúng `sys.path` lúc chạy và không che lỗi nào.
Mình không tạo `pyrightconfig.json`, vì file đó sẽ ghi đè chế độ `strict` trong settings người dùng.

## 5. Tích hợp chưa kiểm chứng

- Retrieval ngữ nghĩa Chroma + Gemini embedding: chưa chạy end-to-end (không gọi API thật). Việc khai báo
  `langchain-chroma` chỉ bảo đảm import được.
- Máy chủ VM: chưa biết `langchain-chroma` đã được cài hay chưa. Lệnh kiểm tra (chỉ đọc):
  `sudo -u socuser /opt/soc-aisoar/.venv/bin/python -c "import langchain_chroma"` (user và đường dẫn lấy từ
  unit trong `deploy/`). Cài vào production cần chủ dự án duyệt.
- Test PostgreSQL (56 + 1) không chạy trong phiên này.

## 6. Đánh giá rủi ro cuối

**Thấp.** Code production nằm trên đường xử lý alert chỉ đổi ở `soar/playbook_engine.py` (nhánh dict,
production không dùng). Các file `soar/knowledge_taxonomy.py` và `soc_dashboard/iam_guard.py` chỉ thêm import
`typing`. `graph_rag.py` chỉ đổi cách truyền key, đã kiểm chứng tương đương khi chạy. Không đổi gì về RBAC,
Four-Eyes, grounding, provenance, TLS, queue hay schema. Không deploy, không commit, không push.
