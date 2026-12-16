# FULL CODE HEALTH AUDIT — SOC-AIsoar-HybridRAG (HEALTH-01)

**Ngày:** 2026-12-07 · **Người thực hiện:** lead (Claude Code) · **Nhánh:** `release/2026-11-28-baseline` ·
**Báo cáo sửa chữa đi kèm:** [CODE_REPAIR_REPORT.md](CODE_REPAIR_REPORT.md)

## 1. Trạng thái Git trước khi thay đổi

| Mục | Giá trị |
|---|---|
| Nhánh | `release/2026-11-28-baseline` |
| HEAD | `d0ff305` (đã push) |
| Staged | không có |
| Sửa chưa commit (có từ trước, cùng phiên, WS-TOKEN-01) | `soc_dashboard/server.py`, `soc_dashboard/web/soc1.js` |
| Chưa theo dõi (có từ trước, WS-TOKEN-01) | `tests/test_ws_token01_no_token_in_url.py` |

Các thay đổi WS-TOKEN-01 được giữ nguyên, audit này không đụng tới chúng. Mốc test trước khi sửa (Python hệ thống,
có cả WS-TOKEN-01): `python -m pytest -rf -q` → **2106 passed, 63 skipped, 0 failed**.

## 2. Phạm vi

- **Có trong phạm vi:** 430 file `.py` được git theo dõi (gồm `soar/` 116, `tests/` 179, `scripts/` 89,
  `soc_dashboard/` 17, `migrations/` 12, `soc_knowledge/` 6, `integrations/` 4, `docs/` 2 và 5 file ở thư mục gốc).
  Sau khi sửa có thêm 2 file test chưa commit, tổng 432.
- **Ngoài phạm vi:** 9 file trong `data/Security-Datasets/`. Đây là script của bên thứ ba (OTRF), vendored ở
  commit đầu tiên. Trong đó có một `SyntaxWarning` escape không hợp lệ tại `Mordor-Transform.py:96`; được ghi nhận
  nhưng không sửa.
- **Không đụng tới:** `/opt/soc-aisoar`, PostgreSQL production, `data/recommendations.db`, `chroma_db/`, Neo4j,
  Wazuh/EDR, `.env`.

## 3. Cấu hình môi trường đã kiểm tra

| Mục | Thực tế |
|---|---|
| Python | 3.13.2 (hệ thống) và `.venv/` trong repo (3.13.2, bị gitignore). `.venv` được dựng từ `requirements.txt`. |
| Ràng buộc phụ thuộc | `requirements.txt` + `requirements-dev.txt`; không có `pyproject.toml` hay lockfile |
| Pytest | `pytest.ini` (`pythonpath = .`, `testpaths = tests`); `tests/conftest.py` cô lập môi trường (DB tạm, `CHROMA_DB_DIR` trỏ vào thư mục không tồn tại, chặn mạng) |
| Pylance | Không có `.vscode/` hay `pyrightconfig.json` trong repo. Settings **người dùng** đặt `python.analysis.typeCheckingMode: "strict"`. Pylance dùng interpreter `.venv`. |
| Lệch môi trường | Python hệ thống **không** thoả `requirements.txt`: starlette 0.46.2 (yêu cầu >=1.3.1), python-dotenv 1.1.1 (yêu cầu >=1.2.2), kèm fastapi 0.115.12 không khai báo. `.venv` thì đúng dải yêu cầu (starlette 1.10.0, langchain-core 1.8.5, langchain-google-genai 4.5.3, …). |

## 4. Công cụ và lệnh đã dùng

| Kiểm tra | Lệnh | Ghi chú |
|---|---|---|
| Biên dịch | `compile()` trên từng file đang được theo dõi, `SyntaxWarning` coi là lỗi (`.venv`) | 439 file (gồm `data/`) |
| Kiểu tĩnh | `npx pyright@1.1.414 -p <scratch config> --outputjson - < <danh sách file>` | Chạy một lần, chủ dự án đã duyệt. Dùng interpreter `.venv`, `extraPaths=[repo]`, hai chế độ `basic` và `strict`. Không thêm file cấu hình nào vào repo. |
| Pylance | `getDiagnostics` của VS Code | Chỉ phân tích file đang mở |
| Runtime | Dựng thử `GoogleGenerativeAIEmbeddings`/`ChatGoogleGenerativeAI` với key giả (không gọi mạng) trên cả hai môi trường; `pip install --dry-run langchain-chroma` | |
| Test | `python -m pytest -rfs -q` (hệ thống) và `.venv/Scripts/python.exe -m pytest -rfs -q` | Kín (hermetic), không gọi Gemini, Wazuh hay EDR thật |

Không có ruff, mypy hay pyflakes, và cũng không cài thêm.

## 5. Số liệu chẩn đoán trước khi sửa

| Nguồn | Error | Warning |
|---|---|---|
| Pyright `basic` (430 file) | 2042 | 8 |
| Pyright `strict` (430 file, như VS Code của chủ dự án) | 23257 | 2 |
| Pylance, `base_rag.py` (file đang mở) | 29 | 0 |
| `compile()` | 2 `SyntaxWarning` (1 trong code dự án, 1 trong code vendored) | |

Phân bố `basic` theo thư mục: tests 908, soar 783, scripts 176, soc_dashboard 80, soc_knowledge 40, soc_ui.py 29,
app.py 14, docs 9, graph_rag.py 5, base_rag.py 3, ingest_log_chroma.py 3.

Ở chế độ `strict`, khoảng 19 700 chẩn đoán thuộc họ `reportUnknown*` hoặc `reportMissingParameterType` /
`reportMissingTypeArgument`. Nguyên nhân là các thư viện không có type stub (langchain, chromadb, neo4j, streamlit)
và code dự án không ghi kiểu đầy đủ. Đây không phải lỗi chạy.

## 6. Phát hiện theo mức độ

### P0 — không có
Không phát hiện lỗi nào chặn khởi động API/worker hoặc gây hỏng dữ liệu hay lỗ hổng bảo mật. Mọi module trong
`soar/` và `soc_dashboard/` đều biên dịch được và import được dưới bộ test kín.

### P1 — lỗi runtime / logic đã xác nhận

| ID | File | Vấn đề | Nguyên nhân gốc | Loại |
|---|---|---|---|---|
| H-1 | `requirements.txt` (ảnh hưởng `base_rag.py`, `app.py`, `ingest_log_chroma.py`, `scripts/ingest_knowledge.py`, `graph_rag.py`) | `Import "langchain_chroma" could not be resolved` | Gói `langchain-chroma` được dùng nhưng chưa từng khai báo. Python hệ thống có gói vì cài tay; `.venv`, Docker image (`pip install -r requirements.txt`) và mọi lần cài sạch đều thiếu. Khi đó `graph_rag.query_vector_documents` ném `ModuleNotFoundError`, `hybrid_rag` bắt lỗi rồi luôn rơi về BM25, nên retrieval ngữ nghĩa không bao giờ chạy. | Runtime (cài sạch) |
| H-2 | `soar/playbook_engine.py:1300, 1358` | `Argument missing for parameter "source"` | `NormalizedAlert.from_raw_alert(alert)` thiếu tham số keyword bắt buộc `source`, nên lần nào cũng ném `TypeError`. `except Exception` nuốt lỗi, mọi alert dạng dict luôn đi vào object dự phòng `SimpleNamespace` thô, nhánh chuẩn hoá chưa bao giờ chạy. Production truyền `NormalizedAlert` nên không bị ảnh hưởng; chỉ người gọi bằng dict (test, code cũ) bị. | Logic (âm thầm) |
| H-3 | `base_rag.py` | Không có API key thì `import base_rag` lỗi | LLM được tạo ở cấp module; `ChatGoogleGenerativeAI` ném `ValidationError` khi thiếu `GOOGLE_API_KEY` (đã kiểm chứng trên 4.3.3 và 4.5.3). `app.py` import `base_rag` ở dòng đầu. | Runtime |
| H-4 | `base_rag.py::_read_json_events` | Một bản ghi lỗi làm hỏng cả file | Bản ghi có `"Application": null`, hoặc một dòng JSON hợp lệ nhưng không phải object, làm `.split`/`.get` ném `AttributeError`; `except` ngoài cùng huỷ việc đọc **toàn bộ** file. | Runtime |
| H-5 | `scripts/capture_mission_4n8_screenshots.py:30` | `"demo_password" is unbound` | Gọi hàm trước khi import (dòng 48), nên chạy là lỗi `NameError`. Script cũ của Mission 4N.8: dùng tài khoản đã bỏ, import `soc_dashboard.server` ở cấp module (chạm PostgreSQL theo `.env`). | Runtime — **đã xoá script**, xem báo cáo sửa chữa |

### P2 — sai kiểu / dùng sai API / phụ thuộc

| ID | File | Vấn đề | Nguyên nhân | Loại |
|---|---|---|---|---|
| H-6 | `base_rag.py::_query_chroma` | Lỗi Chroma bị đưa vào prompt như "tài liệu lý thuyết" | Khi lỗi, hàm trả `f"[ChromaDB lỗi]: {e}"` làm `chroma_context`, nên LLM nhận chuỗi lỗi như thể là tri thức. Vấn đề grounding. | Logic |
| H-7 | `base_rag.py` | `DB_DIR = "./chroma_db"` cố định | Bỏ qua `CHROMA_DB_DIR` (khác `graph_rag.py`), nên test hay demo không trỏ sang thư mục cô lập được và có thể mở `chroma_db/` thật. | Cô lập dữ liệu |
| H-8 | 5 file (H-1) | `No parameter named "google_api_key"` (11 chỗ) | Trường được khai báo `alias="api_key"` + `populate_by_name=True`. Khi chạy **cả hai tên đều đúng** (đã kiểm chứng); Pylance chỉ nhận alias, kiểu `SecretStr \| None`. | Chỉ tĩnh |
| H-9 | `soar/knowledge_taxonomy.py:555`, `soc_dashboard/iam_guard.py:190,227`, `scripts/continuous_evaluation.py:75-76`, `scripts/verify_mission4n2_frontend.py:33` | `"Tuple"/"Any"/"Optional" is not defined` | Thiếu import `typing`. Nhờ `from __future__ import annotations` nên chưa lỗi khi import, nhưng `typing.get_type_hints()` sẽ ném `NameError`. | Tiềm ẩn |

### P3 — bảo trì / cảnh báo không chặn

| ID | File | Vấn đề |
|---|---|---|
| H-10 | `tests/test_mission4n12_adapters.py:185` | Docstring chứa `C:\...` (`\.` không hợp lệ): `SyntaxWarning` hiện tại, sẽ thành `SyntaxError` ở Python tương lai |
| H-11 | `tests/test_mission4n4_wazuh_adaptation.py:495` | `assert msg_id` luôn đúng vì `enqueue()` trả tuple `(item, is_duplicate)`, nên test không kiểm gì |
| H-12 | `base_rag.py` | `get_embeddings()` chỉ fallback khi *khởi tạo* lỗi; model không tồn tại chỉ lộ ra lúc truy vấn. Biến `i` không dùng; `list` không có tham số kiểu. |
| H-13 | `graph_rag.py` | Mô hình embedding khi truy vấn là `EMBEDDING_MODEL` hoặc `gemini-embedding-001`, còn `scripts/ingest_knowledge.py` ingest bằng `gemini-embedding-2`. Nếu `.env` không đặt `EMBEDDING_MODEL` trùng thì vector truy vấn và vector đã lưu thuộc hai không gian khác nhau. **Chưa kiểm chứng** (không đọc `.env` hay `chroma_db/` thật). |

## 7. Phần còn lại: chỉ là chẩn đoán tĩnh (đã xem mẫu, không phải lỗi chạy)

| Nhóm (basic) | Số lượng | Nguyên nhân | Bằng chứng |
|---|---|---|---|
| `reportAttributeAccessIssue` / `reportGeneralTypeIssues` / phần lớn `reportArgumentType` trong `soar/persistence`, `soar/iam`, `soar/governance` | ~700 | Model SQLAlchemy kiểu cũ (`Column(...)`, không dùng `Mapped[...]`), nên `row.x = ...` và `if row.active:` bị coi là sai kiểu | Đã xem `store.py`, `rbac_service.py`, `auth_service.py`; test IAM/queue/approval đều xanh |
| `reportOptionalMemberAccess` (622), `reportOptionalSubscript` (264) | 886 | Pyright không thu hẹp kiểu qua `x.get(...)` gọi lại, `isinstance(d.get(k), dict)` hay hàm trả `Optional` đã lọc trước. 253+238 chỗ nằm trong test (`resp.json()[...]`). | Đã xem `endpoint_adapter.py:111`, `response_gateway.py:184-206` (lọc `submitted_at(r) is not None` trước), `live_bridge.py:298`, `incident_correlation.py:252-261` (có chặn `is None`) |
| `reportMissingImports` | 106 | Module nằm cạnh test hoặc script (`iam_test_support`, `console_source`, `_test_env_guard`, `_demo_credentials`, …). Khi chạy, pytest (rootdir/`tests`) và `python scripts/x.py` tự thêm thư mục đó vào `sys.path`. Ngoài ra `docx` / `playwright` là gói tuỳ chọn của công cụ tài liệu/UI, không thuộc runtime. | Toàn bộ test import được |
| `reportCallIssue` còn lại (15) | 15 | Overload của `dict.get`/`str.join`/`Row` với giá trị kiểu `Column`; `save_recommendation(force=...)` có chặn bằng `except TypeError` | Đã đọc từng chỗ |
| `reportSelfClsParameterName` (2), `reportUnusedExpression` (1), `reportInvalidTypeForm` (1), `reportUnsupportedDunderAll` (1) | 5 | `self_inner` cố ý; `t1.join(), t2.join()`; `multiprocessing.Event` trong annotation đã hoãn; `__all__ = sorted([...])` | — |

## 8. Giới hạn môi trường

- Pylance chỉ phân tích file đang mở, nên con số toàn repo lấy từ Pyright CLI 1.1.414 (cùng engine nhưng không
  cùng phiên bản bundle của Pylance 2026.4.1). Hai bên có thể lệch nhau vài chẩn đoán.
- Không có PostgreSQL ephemeral trong phiên này (không đặt `SOAR_EPHEMERAL_PG_URL`), nên các test PostgreSQL bị
  SKIP. Lý do skip có trong log pytest.
- Không gọi Gemini, Neo4j, Wazuh hay EDR thật. Retrieval ngữ nghĩa (Chroma + embedding) **chưa được kiểm chứng
  end-to-end**.
- Python hệ thống lệch `requirements.txt` (mục 3). Bộ test được chạy trên **cả hai** môi trường.
