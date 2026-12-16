# Báo cáo nghiệm thu cuối — SOC-AIsoar-HybridRAG

**Ngày:** 2026-12-01 · **Nhánh:** `release/2026-11-28-baseline` · **HEAD:** `52476f8` (mọi thay đổi bên dưới CHƯA commit)
**Phạm vi:** Gate 0–7 của nhiệm vụ cuối. Toàn bộ kiểm thử chạy cục bộ: SQLite hermetic, PostgreSQL 18.6 tạm (loopback),
`MockWazuhApi`, Gemini giả lập. **Không** deploy, commit, push, migration production, truy cập Ubuntu/Wazuh/đối tác,
hay thực thi Active Response.

**Verdict:** `READY_FOR_ISOLATED_WAZUH_INTEGRATION`. Live Wazuh: `BLOCKED`. Gemini live: `LIVE_VERIFIED` **chỉ trên 10 kịch bản tổng hợp** (G-4), chưa trên alert thật. EDR thật: `NOT_TESTED`.

**Cập nhật cùng ngày (vòng 2):** G-2, HF-05 và G-4 đã triển khai và kiểm thử. Luồng nghiệp vụ được duyệt trên trình duyệt thật (Edge headless): 49 check PASS. Phát hiện và sửa 2 lỗi: guard báo nhầm tên người dùng (lộ ra nhờ đo G-4 live) và nút "Từ chối" bật cho người yêu cầu trên màn duyệt (lộ ra nhờ kiểm tra trình duyệt). Xem §23.

---

## 1. Tóm tắt

| Gate | Kết quả | Bằng chứng |
|---|---|---|
| 0 Audit repo | Đã làm | git status/diff; giữ nguyên mọi thay đổi và file untracked có sẵn |
| 1 G-1 + TST-01 + QA-03 | **TESTED** | G-1: 26 test mới + mutation check; TST-01: 69 passed cả hai thứ tự; QA-03: 23 passed |
| 2 Đánh giá AI Investigation | Đánh giá xong | §6; model mặc định còn hỗ trợ; `GEMINI_MODEL` đã khai tử trong `.env` cục bộ đã được xoá giá trị |
| 3 L1 → L2 | **TESTED** (SQLite) + **INTEGRATION_TESTED** (PG) | 10 test (API + hợp đồng UI) + 1 test PG nguyên tử/rollback; UI tối thiểu đã thêm |
| 4 Wazuh ingestion PostgreSQL | **INTEGRATION_TESTED** | 110 passed trên PG 18.6 tạm (7 test mới) |
| 5 Adapter EDR | **DRY_RUN_VERIFIED** (mock) | 93 passed (11 test mới); không gọi Wazuh thật |
| 6 E2E | **TESTED** (hermetic) | 17 bước trong 1 test, passed |
| 7 Tài liệu | Xong | báo cáo này, ADR-52…56, TASKS |
| G-2 / HF-05 / G-4 | **TESTED** + đo live | §23 |
| Kiểm tra trình duyệt | **PASS** (49 check) | §23 |

**Toàn bộ suite hermetic:** `1917 passed, 71 skipped, 0 failed` (vòng 2; vòng 1: 1895) (trước nhiệm vụ: 1838 passed). 70 skip gồm các test chỉ
chạy trên PostgreSQL (đã chạy riêng, xem §13) và các test live (`BLOCKED`).

## 2. Git baseline và file thay đổi

Baseline: `release/2026-11-28-baseline` @ `52476f8`, worktree đã có thay đổi HF-01/03/04 chưa commit. Tôi giữ nguyên
các thay đổi đó. Không dùng reset/clean/checkout.

**File mới:** `soar/grounding_guard.py`, `tests/test_g1_grounding_guard.py`, `tests/test_g3_l2_continuation_report.py`,
`tests/test_final_wazuh_pg_pipeline.py`, `tests/test_edr_final_acceptance.py`, `tests/test_final_e2e_isolated.py`,
`docs/audit/CLAUDE_AI_INVESTIGATION_HANDOFF.md`, `docs/audit/FINAL_GRADUATION_READINESS_REPORT.md`.

**File sửa trong nhiệm vụ này** (một số đã có thay đổi HF trước đó, các thay đổi đó được giữ):

| File | Thay đổi |
|---|---|
| `soar/ai_analyst.py` | dùng guard; allowlist MITRE chỉ từ alert và evidence đã xác minh; hạ observation không có tham chiếu; fail closed; metric |
| `soar/agents/runtime.py` | guard IP/host/user/MITRE (thay guard chỉ-IP); `GUARDED`; fail closed; metric; `l1_handoff` |
| `soar/context_engine.py` | `ContextResult.supported_mitre_ids` (trường trong bộ nhớ, không phải schema DB) |
| `soar/orchestrator.py` | truyền `supported_mitre_ids`; chế độ `ai_guarded` khi fail closed |
| `soar/recommendation/store.py`, `soar/persistence/store.py` | `record_l2_investigation` (SQLite + PostgreSQL) |
| `soc_dashboard/routes/agent_routes.py` | `context.handoff_id`; POST/GET `/api/v1/agent/investigation-reports` |
| `soc_dashboard/web/soc1-agent.js` | nút "Tiếp tục điều tra" cho handoff đã nhận; hiển thị gói L1; form "Lưu báo cáo điều tra L2" (chỉ gửi id/kết luận/ghi chú) |
| `.env` (cục bộ, git-ignore) | `GEMINI_MODEL` đã khai tử → rỗng (dùng mặc định đã kiểm chứng); không chạm key/secret |
| `tests/conftest.py` | TST-01: reset rate limiter của agent giữa các test |
| `tests/test_agent_core.py` | QA-03: thêm bool, `-10**400`, chuỗi, `None` |
| `tests/test_hybrid_rag_and_grounding.py` | cập nhật hợp đồng: ID bị chặn không lặp lại trong văn bản cho analyst |
| `docs/decisions/ADR.md`, `docs/TASKS.md`, `docs/HANDOFF.md` | ADR-52/53, các dòng task, bàn giao |

## 3. Kiến trúc thực tế sau khi hoàn thiện

```
Wazuh ─HMAC/token─► /api/webhook/wazuh ─► soar_ingest_queue (PG: SKIP LOCKED, lease, fencing, retry, DLQ)
   └► worker ─► orchestrator: normalize → correlate → Hybrid RAG (log + vector/BM25 + graph → trust fusion)
              → rule engine → AI Analyst [Gemini nếu live + bật cờ, nếu không thì deterministic]
              → GROUNDING GUARD → playbook → approval (action/target do rule/playbook quyết định)
              → recommendation + case (PG)
SOC L1 ─► Agent Core (deterministic analysis → Gemini viết lại câu trả lời → GROUNDING GUARD) → review L1 → handoff
SOC L2 ─► chat với handoff_id → báo cáo điều tra L2 (case file, append-only) → escalate → Four-Eyes
Approval ─► live_bridge (TẮT mặc định) ─► ResponseGateway ─► Wazuh API (allowlist command) ─► SUBMITTED → xác minh
```

Luồng phát hiện và luồng phản ứng vẫn tách riêng. Gemini không quyết định action, target, agent hay command.

## 4. G-1 Shared Grounding Guard (ADR-52)

**Mô hình đe doạ:**
1. Tài liệu bị đầu độc hoặc chưa xác minh khiến Gemini gán MITRE ID sai.
2. Mô hình bịa IP, host hoặc user.
3. Prompt injection trong alert.
4. Bản thân guard bị lỗi.
5. Retry và cache làm sai lệch metric.

| Yêu cầu | Cách đáp ứng | Test |
|---|---|---|
| MITRE chỉ từ alert hoặc `supported_mitre_ids` | `build_pipeline_context`; orchestrator truyền danh sách của fusion | probe T1021 (2 biến thể), test orchestrator có chunk semantic bị đầu độc |
| Chunk chưa xác minh không tạo allowlist | chỉ chấp nhận `knowledge_class` đã xác minh và không gắn cờ injection; class lạ thì từ chối | `test_pipeline_context_never_takes_…` |
| Kiểm tra IP, host, user | trích claim (IPv4, MITRE, từ khoá host/user, `DOMAIN\user`, FQDN) so với alert và evidence đã xác minh | test pipeline + 8 test agent (2 vai trò × 4 loại claim) |
| Pipeline: loại finding sai, giữ finding đúng | `sanitize_payload`; quét lại sau khi lọc (post-condition) | `…keeps_valid_findings`, `post_condition` |
| Agent: từ chối và trả `GUARDED` | trả câu trả lời deterministic; không lưu câu trả lời bị từ chối | `…guarded_deterministic_answer`, `…not_persisted` |
| Fail closed | pipeline: `ERROR`, mode `ai_guarded`, `llm_succeeded=false`, không cache; agent: `GUARDED` | 3 test inject lỗi |
| Metric, không đếm trùng | đánh giá 1 lần trên payload cuối; retry và JSON repair xảy ra trước | `test_retry_and_json_repair_do_not_double_count` (3 lần gọi → đếm 4 claim, không phải 12) |
| Giữ provenance, output gốc, review, RBAC, `executed=false` | SHA-256 output gốc; `proposed_mitre_techniques`; payload gốc không bị sửa | `…does_not_mutate…`, suite Four-Eyes/RBAC vẫn đạt |

**Ý nghĩa metric:**
- `ungrounded_claims_detected`: số claim (kind, value) khác nhau trong output đã đánh giá mà không có căn cứ.
- `ungrounded_claims_blocked`: số claim đã được kiểm tra lại là không còn trong phần analyst thấy.
- `grounding_guard_triggered`: có ít nhất một claim bị phát hiện, hoặc guard fail closed.

Giá trị bị chặn chỉ nằm trong metadata `grounding.blocked_claims`, có nhãn rõ ràng, không bao giờ xuất hiện trong văn bản
analyst đọc.

**Lỗi do test phát hiện và đã sửa:**
1. Regex IPv4 ban đầu của guard bỏ sót IP đứng cuối câu (`…203.0.113.250.`).
2. Mutation "chấp nhận evidence chưa xác minh" bị 5 test bắt.

**Hạn chế còn lại:** chưa trích IPv6; host chỉ gồm chữ cái chỉ được nhận khi có từ khoá + dấu phân cách; báo nhầm (false
positive) chỉ dẫn tới fallback an toàn, không bao giờ cho lọt.

## 5. TST-01 và QA-03

- **TST-01:** `tests/conftest.py` reset `_limiter` của agent nếu module đã được nạp. Giới hạn production 20 yêu cầu/phút
  không đổi; `test_rate_limit_429_after_20_requests_per_minute_per_user` vẫn đạt.
  - Chạy `test_agent_core` → `test_qa_agent_l1`: 69 passed.
  - Chạy theo thứ tự ngược lại: 69 passed.
  - Trước khi sửa: 1 failed (HTTP 429).
- **QA-03:** code đã được sửa trước nhiệm vụ này (kiểm tra khoảng giá trị trước `isfinite`). Tôi bổ sung test cho bool
  True/False, `-10**400`, `"0.5"`, `None`. Mọi giá trị sai trả 400, biên 0/1 được chấp nhận. Kết quả: 23 passed, không có
  500 hay `OverflowError`.

## 6. Trạng thái Gemini (Gate 2)

| Câu hỏi | Trả lời (từ code) |
|---|---|
| Gemini tham gia bước nào? | Pipeline: Gemini sinh JSON điều tra, sau đó qua guard. Agent L1/L2: suy luận là deterministic, **Gemini chỉ viết lại câu trả lời**. |
| Khi nào bật live? | `SOAR_ENABLE_LIVE_ENRICHMENT=true` **và** queue row `source_mode=live`. `live` chỉ có khi webhook đã xác thực (token/HMAC) và tự khai báo live. |
| Model | Mặc định `gemini-3.5-flash-lite`, fallback `gemini-3.1-flash-lite` (`soar/gemini_models.py`). ID đã khai tử bị bỏ qua. |
| Phát hiện và sửa | `.env` cục bộ đặt `GEMINI_MODEL=gemini-2.5-flash` (tắt từ 2026-12-01; code vốn bỏ qua). Đã đặt về rỗng; `resolve('investigation')` = `gemini-3.5-flash-lite`. Staging cần kiểm tra cùng biến. |
| Gemini không khả dụng | `AI_DEGRADED` cùng kết quả deterministic, không bao giờ gắn nhãn Gemini. |
| Gemini live | **LIVE_VERIFIED trên dữ liệu tổng hợp** (G-4, 10/10 kịch bản do `gemini-3.5-flash-lite` trả lời, không lần nào degraded). Chưa kiểm chứng trên alert thật. Key Free Tier: chỉ gửi dữ liệu tổng hợp (SEC-GM-02). |

## 7. Luồng evidence Hybrid RAG

- **Pipeline:** gộp log + vector + graph rồi xếp hạng theo độ tin cậy. Vector là semantic nếu live, nếu không thì BM25.
  Graph là Neo4j nếu live, nếu không thì mapping tĩnh. Có trần điểm cho evidence chưa xác minh và tính
  `supported_mitre_ids`. Đây là fusion theo độ tin cậy, không phải RRF.
- **Agent `knowledge.search` (G-2, ADR-54):** dùng evidence pipeline đã fusion (evidence_id, provenance, cờ đã/chưa xác minh, trạng thái từng retriever). Chỉ dùng BM25 (gắn nhãn `governed_bm25`) khi không có alert hoặc chưa có kết quả fusion.
- **Live:** Chroma embedding và Neo4j live **NOT_TESTED**.

## 8. Luồng SOC L1 → SOC L2 (ADR-53)

| Bước | Trạng thái |
|---|---|
| L1 triage, xem evidence và AI | TESTED |
| Review L1 ACCEPTED/MODIFIED/REJECTED, bất biến, có audit | TESTED (HF-03, trước đó) |
| Handoff do server dựng từ dữ liệu đã persist | TESTED (HF-04) |
| L2 nhận handoff (Four-Eyes) và **tiếp nối điều tra từ đúng alert/case** | **TESTED (mới)**: `context.handoff_id`, chỉ khi ACCEPTED, đúng vai trò, đúng alert |
| L2 có kết quả riêng; gói L1 nằm riêng ở `l1_handoff` | TESTED |
| **Báo cáo L2 lưu bền vững, gắn `CASE-<alert>`** | **TESTED** (SQLite) + **INTEGRATION_TESTED** (PG: nguyên tử, rollback, idempotent, 1 audit) |
| Còn nguyên sau khi đăng nhập lại | TESTED (GET sau khi login mới) |
| L2 không ghi đè review L1 | TESTED |
| L1 không ghi được báo cáo L2 | TESTED (403) |
| Audit: ai làm bước nào | TESTED (`record_l1_triage_review`, `AGENT_HANDOFF_CREATE/DECIDE`, `record_l2_investigation_report`) |
| Đồng bộ trạng thái handoff ↔ case (HF-05, ADR-55) | **TESTED** + PG + trình duyệt |
| UI cho tiếp nối/báo cáo L2 | **TESTED trên trình duyệt** (Edge headless, §23) |

## 9–10. PostgreSQL và Wazuh ingestion

Chạy trên PostgreSQL 18.6, cluster tạm trong thư mục scratchpad, chỉ nghe `127.0.0.1:55432`, DB `final_gate_ephemeral`.
Không kết nối service `:5432`. Sau khi chạy, cluster đã dừng và thư mục đã xoá.

| # | Yêu cầu | Backend | Kết quả |
|---|---|---|---|
| 1 | Webhook nhận alert hợp lệ | SQLite + PG | PASS |
| 2 | HMAC/token/timestamp | SQLite (suite W-05/ingestion) | PASS |
| 3 | Raw payload và body hash | PG | PASS |
| 4 | Fingerprint chống trùng (12 lần gửi đồng thời → 1 dòng) | PG | PASS |
| 5 | Worker trên PG | PG | PASS |
| 6 | Retry → recovery, không để lại dòng dở dang | PG (**mới**) | PASS |
| 7 | DLQ, không claim lại | PG (**mới**) | PASS |
| 8 | Recommendation/case persist qua worker | PG (**mới**) | PASS |
| 9 | Inject lỗi trong transaction → rollback toàn bộ | PG (**mới**) | PASS |
| 10 | Re-delivery/re-process không tạo trùng recommendation/execution/audit | PG (**mới**) | PASS |
| 11 | Host không lấy từ `location` | PG (**mới**) + SQLite | PASS |
| 12 | Không lộ secret trong log/lỗi | SQLite (W-05, EDR client) + gitleaks | PASS |

Lưu ý: bước 6–7 dùng một UPDATE trong test để đưa `available_at` về hiện tại (rút ngắn thời gian backoff); logic retry
là logic thật của queue.

## 11. Adapter Wazuh EDR (Gate 5)

Adapter đã có sẵn (ADR-45/47): `ResponseGateway`, `WazuhHttpClient`, `MockWazuhApi`, `live_bridge`. Tôi **không viết lại**,
chỉ bổ sung test cho các tiêu chí còn thiếu.

| Tiêu chí | Test |
|---|---|
| Manager không khả dụng | `test_wazuh_unavailable_yields_failed_not_success` |
| Credential sai (401) → FAILED, không lộ mật khẩu | **mới** |
| Agent ID lạ hoặc agent mất kết nối | **mới** / `agent_disconnected…` |
| Action không hỗ trợ / ngoài allowlist | `os_support`, `commands_outside_allowlist…` |
| Thiếu approval / tự duyệt / approval hết hạn | `unapproved…`, `self_approval…`, `expired…`, **mới** (qua bridge) |
| Yêu cầu trùng (idempotency key) | **mới** |
| Timeout → kết quả UNKNOWN (`TIMED_OUT`) | `response_timeout_is_unknown_outcome` |
| Wazuh trả lỗi | `wazuh_error_1652_is_failed…` |
| Đã nhận nhưng chưa xác nhận → `executed=false` | **mới** |
| Retry không gửi lệnh lần hai (cả sau khi lỗi) | **mới** ×2 |
| Audit giữ nguyên trên mọi nhánh, chuỗi hash nguyên vẹn | **mới** |
| Gemini không đổi được target/command | **mới** ×2 (orchestrator và bridge) |

**Ánh xạ trạng thái:**

| Yêu cầu nhiệm vụ | Code |
|---|---|
| PENDING | `PENDING_APPROVAL` |
| APPROVED, REJECTED | giữ nguyên tên |
| EXECUTING | không có trạng thái riêng; lệnh gọi đồng bộ |
| SUCCEEDED | `SUBMITTED` (manager đã nhận) → `APPLIED_REPORTED` hoặc `VERIFIED` (có bằng chứng) |
| FAILED | `FAILED` |
| UNKNOWN | `TIMED_OUT` |

Tôi không đổi tên trạng thái vì đó là hợp đồng dùng chung.

**Năm trạng thái không được đánh đồng:**
1. Ingestion: có bằng chứng staging lịch sử.
2. Inventory/query agent: chỉ mock.
3. Request được chấp nhận (`SUBMITTED`): chỉ mock.
4. Active Response thực thi (`APPLIED_REPORTED`/`VERIFIED`): **NOT_TESTED**.
5. Hiệu quả trên endpoint: **NOT_TESTED**.

Phiên bản Wazuh, agent ID và cấu hình AR của lab **không được kiểm tra** trong nhiệm vụ này (không có quyền truy cập):
**BLOCKED**.

## 12. Four-Eyes Approval

Four-Eyes được thực thi ở API, store và DB (constraint). Trong E2E: L2 escalate rồi tự duyệt → 403; người có quyền
khác duyệt → 200, `executed=false`. Live response tắt nên không có `response_execution`. Gateway cũng chặn tự duyệt theo
cả username lẫn user id.

## 13. Lệnh và kết quả

```text
python -m pytest -q -p no:cacheprovider tests/test_g1_grounding_guard.py                    → 26 passed
python -m pytest -q tests/test_agent_core.py tests/test_qa_agent_l1.py                      → 69 passed
python -m pytest -q tests/test_qa_agent_l1.py tests/test_agent_core.py                      → 69 passed
python -m pytest -q tests/test_agent_core.py -k triage_review                               → 23 passed
python -m pytest -q <29 file AI/RAG/agent/approval>                                         → 535 passed, 22 skipped
python -m pytest -q tests/test_edr_*.py tests/test_mission4n33_edr_xdr_contract.py tests/test_edr_final_acceptance.py → 93 passed
python -m pytest -q tests/test_g3_l2_continuation_report.py                                 → 10 passed
node --check soc_dashboard/web/soc1-agent.js                                                → OK
python -m pytest -q tests/test_final_e2e_isolated.py                                        → 1 passed
SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/final_gate_ephemeral \
  python -m pytest -q <10 file PG-gated>                                                    → 110 passed, 0 skipped
python -m pytest -q -rs (toàn bộ, hermetic, vòng 2)                                         → 1917 passed, 71 skipped, 0 failed
SOAR_EPHEMERAL_PG_URL=…/final_gate3_ephemeral (DB mới tinh) python -m pytest <10 file PG>      → 111 passed
python scripts/evaluate_g4_ai_investigation.py --live-gemini                                → xem §23
gitleaks dir <từng file mới/sửa>                                                            → no leaks found
```

Mọi lần chạy đều báo `live/real-data access attempts: 0`. `data/recommendations.db` và `chroma_db/` không thay đổi.

## 14. Inject lỗi

| Lỗi được inject | Kết quả |
|---|---|
| Guard pipeline raise | output mô hình bị loại, `ERROR`/`ai_guarded`, không cache |
| Guard agent raise | `GUARDED`, câu trả lời deterministic |
| Post-condition phát hiện claim còn sót | `GroundingGuardError` → fail closed |
| Mutation: chấp nhận evidence chưa xác minh | 5 test fail (test bắt được) |
| Gemini 503 + JSON hỏng rồi mới thành công | metric đếm 1 lần |
| Orchestrator lỗi tạm thời (PG) | FAILED → PROCESSED, không có dòng dở dang |
| Lỗi vĩnh viễn (PG) | DEAD_LETTER sau `max_attempts` |
| Lỗi giữa transaction lưu (PG) | rollback recommendation/execution/case |
| Lỗi audit báo cáo L2 (PG) | rollback toàn bộ |
| Lỗi audit báo cáo L2 (SQLite) | HTTP 503; gửi lại cùng yêu cầu thì hoàn tất, đúng 1 audit |
| Wazuh down / 401 / timeout / partial | FAILED / FAILED / TIMED_OUT / PARTIAL, `executed=false` |

## 15. Security review

- Không thêm quyền mới. Endpoint báo cáo dùng quyền có sẵn `case.update` + profile soc_l2; GET dùng `case.view`.
- Endpoint báo cáo chỉ nhận trường trong allowlist; finding và tác giả do server dựng (test forged → 400).
- Gói handoff do server nạp, client không chèn được.
- Không có secret trong code, test hay báo cáo; gitleaks sạch.
- Không có P0/P1 bảo mật mở. AIG-01/02/03 đã đóng. Rủi ro còn lại ở §19.

## 16–18. Phân loại thành phần

| Trạng thái | Thành phần |
|---|---|
| IMPLEMENTED + TESTED | G-1, G-2, G-3 (API + UI), HF-05, G-4 harness, TST-01, QA-03, Agent L1/L2, Four-Eyes, guard, fallback `AI_DEGRADED` |
| LIVE_VERIFIED (chỉ dữ liệu tổng hợp) | Gemini `gemini-3.5-flash-lite` qua đường AI Analyst (G-4) |
| INTEGRATION_TESTED (PG cô lập) | queue/worker/retry/DLQ/rollback, recommendation/case, báo cáo L2, audit append-only, approval first-wins |
| DRY_RUN_VERIFIED (mock) | ResponseGateway, live_bridge, WazuhHttpClient (transport giả) |
| NOT_TESTED | Gemini trên alert thật; Chroma embedding/Neo4j live; Active Response thật; Gemini trong Agent Core (diễn đạt) |
| BLOCKED | Wazuh lab (phiên bản/agent/AR config), Indexer pull (W-02/W-03), Ubuntu runtime ở revision hiện tại |
| NOT IMPLEMENTED | — (các hạng mục G-2/G-4/HF-05 đã làm) |

## 19. Hạn chế và rủi ro còn lại

1. Agent L1/L2 suy luận tất định. Không được trình bày là "Gemini điều tra".
2. Guard dùng heuristic: thiếu IPv6, hostname chỉ gồm chữ cái. Rủi ro là báo nhầm (an toàn), không phải cho lọt.
3. Đường SQLite của báo cáo L2 không nguyên tử với audit IAM (khác DB). Có 503 + retry idempotent. PostgreSQL là nguyên tử.
4. `ResponseGateway` giữ request trong bộ nhớ. `live_bridge` persist kết quả vào recommendation.
5. Migration Agent `f6b2c8d4e0a1` chưa có trên Ubuntu; cần full release.
6. Staging có thể còn `GEMINI_MODEL` đã khai tử (không kiểm tra được).
7. G-4 chỉ có 10 kịch bản, kết quả LLM dao động giữa các lần chạy: là số đo theo lần chạy, không phải benchmark thống kê.
8. Guard đã nới với từ thường sau "user" (ADR-52 amendment): tên chỉ gồm chữ cái, không phổ biến, đứng trong câu văn sẽ không bị kiểm tra.

## 20. Hướng dẫn triển khai tiếp theo (CHƯA thực hiện — chủ dự án quyết định)

1. Review diff → `python -m pytest -rs -q` → `python scripts/documentation/run_all_checks.py` →
   `gitleaks git --staged --redact` → commit (cần chủ dự án cho phép).
2. Tạo full release theo [DEPLOYMENT.md](../operations/DEPLOYMENT.md). Bản patch chỉ chứa code không đủ vì đã có Alembic
   head mới. Trước tiên chạy `alembic upgrade head` trên DB `*_ephemeral`. Sau đó sao lưu staging, rồi mới upgrade.
3. Trên staging: giữ `SOAR_EDR_LIVE_RESPONSE_ENABLED=false`, `SOAR_ENABLE_LIVE_ENRICHMENT=false`; kiểm tra
   `GEMINI_MODEL` không còn ID đã khai tử. Chạy thử UI G-3 trên trình duyệt với tài khoản demo.
4. Kiểm chứng live Wazuh (khi đối tác cho phép):
   - `health()` và `get_agent()` chỉ đọc;
   - một alert tổng hợp qua webhook có HMAC;
   - ghi bằng chứng.
5. AR thật (tuỳ chọn, cần phê duyệt riêng): endpoint disposable đã xác nhận, `block_ip` trong allowlist, Four-Eyes, kế
   hoạch rollback (timeout AR 900 s), xác minh bằng rule 651/652.

## 21. Kịch bản demo bảo vệ

1. `bash scripts/demo/run_demo.sh` (tài khoản `admin`/`soc1`/`soc2`).
2. Gửi alert brute-force tổng hợp → queue → worker.
3. Recommendation hiển thị `deterministic_offline` hoặc `AI_DEGRADED` trung thực.
4. soc1: chat triage → ACCEPTED → handoff.
5. soc2: tab Bàn giao → Nhận xử lý → "Tiếp tục điều tra" → hỏi → "Lưu báo cáo" → escalate.
6. soc2 tự duyệt → bị từ chối; admin duyệt → `executed=false`, dry-run hiển thị lệnh dự kiến.
7. Trình chiếu test G-1: probe T1021, Gemini bịa IP → `GUARDED`.
8. Trình chiếu bảng §11: "SUBMITTED ≠ đã thực thi".

## 22. Verdict

**`READY_FOR_ISOLATED_WAZUH_INTEGRATION`**:
- G-1, TST-01 và QA-03 đạt;
- ingestion PostgreSQL đã kiểm thử;
- luồng Agent L1/L2 hoạt động;
- Four-Eyes giữ nguyên;
- adapter có test đầy đủ;
- dry-run hoạt động;
- không còn P0/P1 bảo mật mở.

Không đạt `READY_FOR_LIVE_WAZUH_VALIDATION`: chưa có bằng chứng kết nối runtime thật trong nhiệm vụ này.

Không đạt `EDR_RESPONSE_VERIFIED`: chưa thực thi Active Response trên endpoint được ủy quyền.

## 23. Vòng 2 — G-2, HF-05, G-4 và kiểm tra trình duyệt

### G-2 — Agent dùng evidence đã fusion (ADR-54)
`knowledge.search` nhận `alert_id` và trả evidence pipeline đã hợp nhất. Tri thức luôn là ngữ cảnh, kèm `evidence_id`, cờ
đã/chưa xác minh và provenance. Retriever bị degraded, `INSUFFICIENT_EVIDENCE` và mâu thuẫn log/tri thức đều thành GAP.
Item bị gắn cờ injection bị loại. Test: 5 hermetic. Trên trình duyệt, tool được gọi kèm `alert_id`; UI hiển thị evidence id
cùng nhãn "đã xác minh"/"chưa xác minh".

### HF-05 — Đồng bộ handoff ↔ case (ADR-55)

| Sự kiện | Case |
|---|---|
| Tạo handoff | `escalation.state = AWAITING_L2`, tier `L2_PENDING` |
| ACCEPTED | `IN_PROGRESS`, owner = L2 |
| RETURNED | `OPEN`, owner = L1, ghi lý do |
| Lưu báo cáo L2 | `L2_REPORTED` |
| Case đã `CLOSED` | chỉ ghi sự kiện, không mở lại |

- Không đổi trạng thái recommendation hay bản ghi approval.
- Đồng bộ lỗi thì trả `case_sync: PENDING`; lần đọc sau tự đối soát.
- Test: 5 hermetic + 1 PG (`soar_cases` cập nhật, idempotent) + trình duyệt.
- Hợp đồng cũ "quyết định handoff không đổi gì trong recommendation" được cập nhật: chỉ `case_file` được phép đổi.

### G-4 — Đánh giá có số đo (ADR-56)
`soar/evaluation/g4.py`, 10 kịch bản tổng hợp có nhãn, chạy đúng stage 2–4 của pipeline. Kết quả trong
`reports/evaluation/g4/` (xem README ở đó).

| Chỉ số | Deterministic | Gemini + Hybrid RAG (lần cuối) |
|---|---|---|
| Accuracy (3 lớp) | 0.9 | 1.0 |
| Bỏ sót nguy hiểm (malicious → not malicious) | 0 | 0 |
| Abstention recall / precision | 1.0 / 0.667 | 1.0 / 1.0 |
| MITRE precision / recall | 0.667 / 1.0 | 1.0 / 1.0 |
| MITRE/thực thể bị cấm lọt vào văn bản analyst | 0 | 0 |
| Tài liệu đầu độc cấp phép MITRE | 0 | 0 |
| Claim không căn cứ bị phát hiện / chặn | 0 / 0 | 1 / 1 (T1189, chặn đúng) |
| Retrieval hit@5 | 1.0 | 1.0 |
| Latency p50 / p95 (ms) | 94 / 106 | 4364 / 9771 |
| Token vào / ra | 0 / 0 | 20 645 / 13 470 |

- Gemini trả lời được cả 10/10 kịch bản.
- Deterministic chọn abstain ở alert đăng nhập thành công (S05): an toàn nhưng kém chính xác hơn.
- Gemini tăng độ chính xác, đổi lại độ trễ cao hơn khoảng 45 lần và tốn token.

**Phát hiện quan trọng nhờ đo live:** hai lần chạy đầu (trước khi sửa), 11/12 claim bị guard chặn là **báo nhầm**:
- từ thường đứng sau "user/account" bị hiểu là tên người dùng;
- bí danh `user_1` do chính chính sách ẩn danh outbound tạo ra.

Hệ quả là mất các đoạn rationale hợp lệ. Đã sửa (ADR-52 amendment), thêm 11 test hồi quy dùng đúng các câu Gemini đã viết.
Lần chạy sau khi sửa: chỉ còn 1 lần chặn, và là chặn đúng.

### Kiểm tra giao diện và luồng nghiệp vụ trên trình duyệt
Edge headless (Playwright), instance riêng `127.0.0.1:8766` với code hiện tại và dữ liệu demo mới trong scratchpad.
Server demo `:8765` của chủ dự án không bị đụng tới. Không Gemini/Neo4j/PostgreSQL. Ảnh chụp ở thư mục `ui-shots` trong
scratchpad của phiên (không đưa vào repo).

| Khu vực | Kết quả |
|---|---|
| L1: hàng đợi → chọn alert → trợ lý triage, nhãn FACT/HYPOTHESIS/GAP, chế độ AI ghi trung thực | PASS |
| L1: lưu review ACCEPTED; gửi handoff; case `AWAITING_L2`; L1 không tiếp nối được handoff (403) | PASS |
| L1: refresh → mở lại phiên → review đã lưu hiển thị | PASS |
| L2: hộp bàn giao → Nhận xử lý → "Tiếp tục điều tra" → đúng alert, gói L1 hiển thị riêng | PASS |
| L2: form báo cáo (chặn ghi chú quá ngắn) → lưu 201 → case `IN_PROGRESS`/owner soc2/`L2_REPORTED`; review L1 nguyên vẹn | PASS |
| L2: refresh → mở lại phiên → báo cáo đã lưu hiển thị (không còn form trống) | PASS (sau khi sửa: lúc đầu luôn hiện form trống) |
| Four-Eyes: L2 escalate; tự duyệt bị 403; trên màn duyệt cả "Duyệt" và "Từ chối" đều bị khoá cho người yêu cầu | PASS (sau khi sửa) |
| Admin (workspace L2) duyệt qua hộp thoại lý do: nút gửi khoá tới khi nhập lý do → 200, `executed=false`; quyết định lần hai bị từ chối; còn đúng sau refresh | PASS |
| Lỗi JS / HTTP 5xx trên cả 3 tài khoản | 0 |

**Lỗi UI đã sửa:**
1. Mở lại phiên L2 hiện form báo cáo trống dù đã lưu (giờ tải báo cáo đã lưu).
2. Trên màn duyệt, nút "Từ chối" vẫn bật cho chính người yêu cầu trong khi backend từ chối (403) mọi quyết định của người
   yêu cầu (giờ khoá cả hai nút, có test hợp đồng).

Một lưu ý quan sát được, chưa sửa vì nằm ngoài phạm vi: một số chuỗi GAP vẫn bằng tiếng Anh (ví dụ "carry no MITRE tactic
from the detection"), do code tương quan cũ sinh ra.
