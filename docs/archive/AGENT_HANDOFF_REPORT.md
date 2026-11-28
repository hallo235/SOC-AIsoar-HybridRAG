# AGENT HANDOFF REPORT — SOC-AIsoar-HybridRAG

> Người tiếp quản: Claude Code (Opus 5.5) · Ngày audit: 2026-11-06
> Phiên bản bàn giao được báo cáo: `2.1.0-clean` (Antigravity)
> Tài liệu này ghi **trạng thái quan sát thực tế**, không sao chép báo cáo cũ.
> Phần "Trạng thái sau khi sửa" ở cuối được cập nhật khi kết thúc phiên.

---

## 1. Trạng thái repository tại thời điểm tiếp nhận

| Hạng mục | Thực tế |
|---|---|
| Thư mục gốc | `D:\<workspace>\SOC-AIsoar-HybridRAG` (git repo, branch `main`) |
| Commit gần nhất | `81bff7b feat: add SOC SOAR dashboard and hybrid RAG updates` |
| Thay đổi chưa commit | `soar/ai_analyst.py` (+22), `soar/playbook_engine.py` (+47), `soc_ui.py` (+127) — đúng là các thay đổi Antigravity mô tả |
| Python | 3.13.2 (system interpreter, không có venv) |
| Thư viện chính | chromadb 1.5.9, langchain-chroma 1.1.0, neo4j 6.2.0, streamlit, starlette |
| `.env` | Tồn tại, **đã nằm trong `.gitignore`** (đã kiểm tra `git check-ignore`). Không đọc/hiển thị giá trị. |

## 2. Xác minh các thay đổi của Antigravity

| # | Báo cáo | Xác minh | Ghi chú |
|---|---|---|---|
| 1 | `get_waf_manifest`, `get_waf_playbook_yaml`, `list_all_waf_playbooks` module-level | ✅ Tồn tại, gọi được | Chỉ là wrapper mỏng |
| 2 | `extract_alert_meta` trong `soc_ui.py` | ✅ Tồn tại | Hỗ trợ cả `rule`/`agent` dạng dict và chuỗi |
| 3 | Mapping hai chiều PB-* ↔ WAF-* | ⚠️ Tồn tại nhưng **bị lặp 3 nơi** (`ai_analyst.py`, `PlaybookExecutionResult.__post_init__`, `BasePlaybook.waf_playbook_id`) | Rủi ro lệch dữ liệu |
| 3b | Rule `30101`/`100210` → Brute force | ❌ **Gây sai lệch trên dữ liệu thật** | Xem mục 5.1 |
| 4 | YAML serializer cho Streamlit | ✅ Tồn tại | `yaml.dump` khi nhận dict |

## 3. Kết quả kiểm thử (chạy lại độc lập)

- Lệnh: `python -m pytest -q -rs`
- Kết quả: **106 test, 105 passed, 1 skipped, 0 failed — 34.78 s** (báo cáo cũ: 148.12 s; số lượng khớp, thời gian không khớp).
- Skip: `test_live_gemini_integration_smoke` (cần `RUN_GEMINI_INTEGRATION`).
- Phát hiện phụ: pytest in đường dẫn `..\SOC-aichat-graphRAG-\tests\...` — thư mục này **không tồn tại**. Nguyên nhân: `.pyc` cache (assertion-rewrite) được biên dịch khi repo còn mang tên cũ; mã nguồn hiện tại vẫn là thứ được chạy. Đã xóa `tests/__pycache__` (cache sinh tự động).

## 4. Trạng thái dịch vụ (kiểm tra không can thiệp)

| Dịch vụ | Cổng | PID | Trạng thái |
|---|---|---|---|
| Streamlit (`soc_ui.py`) | 8501 (0.0.0.0 + ::) | 25436 | HTTP 200 |
| Starlette (`python -m soc_dashboard.server`) | 127.0.0.1:8765 | 28024 | `/api/health` → `ready`, `repository: mock`, mọi cờ live = `false` |

Không khởi động thêm instance, không dừng tiến trình nào.

## 5. Phát hiện chính (theo mức độ nghiêm trọng)

### 5.1. Sai phân loại playbook trên dữ liệu thật `datatest.zip` (Correctness — CAO)
`datatest.zip/mau/samples/README.md` là **nhãn chuẩn duy nhất có sẵn**: ghi rõ ý nghĩa từng `rule.id` từ lab thật. Replay 8 alert qua pipeline hiện tại:

| rule.id | Ý nghĩa (README) | Playbook hệ thống chọn | Kết luận |
|---|---|---|---|
| 100201 | SQLi (CRS 942xxx) | WAF-001 | ✅ |
| 100202 | XSS (CRS 941xxx) | WAF-002 | ✅ |
| 100203 | RCE (CRS 932160) | WAF-004 (LFI) | ❌ — keyword `../` thắng `modsec_id` |
| 100204 | LFI (CRS 930110) | WAF-004 | ✅ |
| 100206 | Scanner (CRS 913100) | WAF-006 (Dir traversal) | ❌ |
| 100210 | Anomaly score block (payload SQLi) | WAF-009 **Brute force** | ❌ — regression do mapping `100210` của Agent trước |
| 100220 | Tương quan ≥5 request bị chặn/60s (payload `/boot.ini`) | WAF-004 | ✅ chấp nhận được |
| 31106 | Tấn công web trả HTTP 200 (UNION SELECT) | WAF-001 | ✅ |

Nguyên nhân gốc: **3 bộ phân loại keyword khác nhau** (`knowledge_retriever.detect_attack_type`, `PlaybookEngine.select_playbook` qua `matches()`, `AIAnalyst._build_offline_result`) cho ra kết quả mâu thuẫn và đều bỏ qua bằng chứng mạnh nhất trong log: `data.modsec_id` (dải CRS), `rule.groups`, `rule.mitre.id`.

### 5.2. Graph RAG không an toàn (Security — CAO)
`graph_rag.py`:
- Cypher do LLM sinh ra được `session.run()` **trực tiếp**, không kiểm tra read-only → LLM/prompt-injection có thể sinh `DELETE`/`MERGE`/`SET`.
- Khi Cypher lỗi, fallback `MATCH (p:Process) RETURN p.name, p.pid LIMIT 5` → **trả node ngẫu nhiên không liên quan** và `ContextEngine` biến chúng thành *evidence*.
- LLM được khởi tạo ngay khi import module.

### 5.3. "Hybrid RAG" chưa thực sự hybrid (Architecture — CAO)
- `SOAROrchestrator` **không gọi Vector RAG**. ChromaDB chỉ được chạm tới bên trong `graph_rag.query_graph_rag` (đường LLM, chỉ khi live).
- Vector context được trả về dạng chuỗi ghép `page_content`, **không có source/doc_id/chunk_id**.
- Không có normalization, dedup, ranking, conflict detection hay fusion — chỉ nối chuỗi.
- Ở chế độ offline (mặc định), "evidence" duy nhất là bảng mapping tĩnh `WAF_ATTACK_MITRE_MAPPING`.

### 5.4. Bịa MITRE/Playbook khi không đủ bằng chứng (Grounding — CAO)
- `knowledge_retriever`: attack type `unknown` → mặc định spec **SQLi / T1190**.
- `AIAnalyst` offline: không khớp → `T1190` + `PB-GENERIC-TRIAGE` (ID không tồn tại trong manifest), `confidence=0.85` cố định, rationale FP viết sẵn.
- Prompt LLM chỉ nhận **evidence_ids**, không nhận nội dung evidence → LLM không thể grounding.
- Dữ liệu log (description, URL) được nhúng thẳng vào prompt, không đánh dấu là dữ liệu không tin cậy (prompt injection).

### 5.5. Trạng thái hiển thị gây hiểu nhầm (Integrity — TRUNG BÌNH)
- Case task `TSK-02 "Đối chiếu GraphRAG & MITRE"` luôn được đánh dấu `COMPLETED by SOAR AI` kể cả khi Graph/AI bị tắt.
- Stage `AI_REASONING` = `PARTIAL` khi AI bị tắt (nên là `SKIPPED`).

### 5.6. Khác (THẤP)
- `normalizer`: `src_ip = data.srcip or agent.ip` → khi thiếu `srcip`, IP của agent bị coi là IP tấn công.
- Dataset loader chỉ đọc `.jsonl`; `raw-logs/*` (ModSecurity audit JSON, giàu thông tin nhất) bị bỏ qua — có ghi nhận, không phải lỗi.
- Không có giới hạn kích thước giải nén ZIP (zip-bomb). Path traversal đã được chặn (`is_safe_zip_path`).
- ChromaDB: 1 collection `langchain`, **24 chunk**, metadata chỉ có `source` (5 nguồn: mitre_attack_techniques 8, soc_analysis_guide 5, wfp_events_guide 5, windows_security_events 4, network_forensics 2). Không version/license/sha256. Embedding 3072-d (Gemini) → truy vấn ngữ nghĩa cần API.
- `data/knowledge_sources/` chỉ có README — chưa có snapshot tri thức chính thức nào được duyệt.
- SQLite `data/recommendations.db`: 11 recommendation (chỉ đọc).

## 6. Không thể xác minh trong phiên này
- Neo4j live (Aura/local): không kiểm tra kết nối ghi; mọi cờ live đang tắt. Không chạy Cypher lên DB thật.
- Gemini live: không gọi (tránh chi phí/rò rỉ dữ liệu); test live vẫn skip.
- Semantic vector search: cần Gemini embedding API.

## 7. Thứ tự phát triển đề xuất (và đã thực hiện trong phiên — xem `IMPLEMENTATION_REPORT.md`)
1. Bộ phân loại tấn công dựa trên bằng chứng (CRS id → groups → keyword) dùng chung cho mọi module.
2. Cypher read-only guard + bỏ fallback node ngẫu nhiên.
3. Hybrid RAG thật: Vector retriever có provenance + Graph retriever + log evidence + fusion/dedup/rank/conflict.
4. Grounding cho AI Analyst: `INSUFFICIENT_EVIDENCE`, kiểm MITRE/Playbook ID theo allowlist, đóng khung dữ liệu không tin cậy.
5. Pipeline trace dry-run + tab Inspector trên Streamlit.
6. Test theo ground truth `datatest.zip` + test kịch bản lỗi.

## 8. Trạng thái sau khi sửa (kết thúc phiên 2026-11-06)

| Hạng mục | Trạng thái |
|---|---|
| Code correctness | Sửa 4 nhóm lỗi chính (mục 5.1–5.5). Chi tiết: `IMPLEMENTATION_REPORT.md` |
| Regression test | 141 test — 140 passed, 1 skipped, 0 failed (25.48 s) |
| Vector RAG | Hoạt động offline (BM25 trên WAF playbook + Chroma, có provenance). Semantic: có code, **chưa kiểm chứng live** |
| Graph RAG | Read-only guard + READ transaction; không fallback ngẫu nhiên. Live Neo4j **chưa kiểm chứng** |
| Hybrid RAG | Fusion thật (dedup/rank/conflict/allowlist/status). Mặc định = DEGRADED vì graph live tắt |
| Knowledge provenance | WAF playbook: đầy đủ. Chroma: thiếu version/license → `unverified_knowledge`. Xem `KNOWLEDGE_BASE_SOURCES.md` |
| WAF Playbook matching | 8/8 trên nhãn datatest (trước: 5/8) |
| AI Analyst grounding | Lọc MITRE/Playbook theo evidence & manifest; INSUFFICIENT_EVIDENCE; prompt đóng khung dữ liệu |
| Dataset parsing | datatest.zip: 8/8 record SUCCESS; path traversal bị chặn; chưa giới hạn kích thước giải nén |
| Streamlit | Tab Pipeline Inspector mới; AppTest 0 exception. Instance đang chạy chưa reload |
| Starlette webhook | Test API pass; process PID 28024 vẫn chạy code cũ (chưa restart — chờ người dùng) |
| Database integrity | Không ghi/migrate SQLite, Chroma, Neo4j. Schema giữ nguyên |
| Security boundaries | Advisory-only giữ nguyên (`executed=false`, `requires_human_approval=true`) |

### Việc tiếp theo đề xuất (theo thứ tự)
1. Restart Starlette/Streamlit để nạp code mới (người dùng thực hiện).
2. Ingest **OWASP CRS** đúng phiên bản lab (map `modsec_id` → mô tả rule) qua pipeline `soc_knowledge` có provenance.
3. Bật live trên môi trường test, chạy `RUN_GEMINI_INTEGRATION=1` và kiểm chứng Neo4j read-only thật.
4. Bổ sung provenance (version/license/sha256) cho 24 chunk Chroma hoặc ingest lại qua pipeline có metadata.
5. Xác minh ý nghĩa rule 30101/31109 với Wazuh ruleset chính thức; sửa simulator/test nếu sai.
6. Parse `raw-logs/raw-waf-audit.json` (ModSecurity audit, giàu thông tin nhất) thành evidence.
7. Giới hạn kích thước giải nén ZIP; `normalizer` không dùng `agent.ip` làm IP tấn công khi thiếu `srcip`.
8. Map severity theo Wazuh level (8–11 = HIGH) nhất quán giữa rule_engine và analyst; escalate khi `attack_succeeded`.
