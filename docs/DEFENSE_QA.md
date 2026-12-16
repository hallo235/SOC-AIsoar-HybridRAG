# BỘ CÂU HỎI PHẢN BIỆN VÀ TRẢ LỜI — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Loại:** chuẩn bị bảo vệ đồ án (48 câu, 15 nhóm) ·
**Bản Word:** `docs/final_submission/Bo_Cau_Hoi_Phan_Bien_Va_Tra_Loi.docx` · **Ngày lập:** 04/12/2026

Mỗi câu gồm: **Trả lời ngắn** (nói trực tiếp), **Giải thích**, **Mã nguồn liên quan**, **Giới hạn** (nếu có).

## Nhóm 1 — Tổng quan SOC, SIEM, SOAR, EDR

### Câu 1. SOAR khác Wazuh thế nào?
**Trả lời ngắn:** Wazuh là SIEM/XDR sinh cảnh báo; SOC-AIsoar là lớp SOAR nhận cảnh báo đó để điều phối điều tra, khuyến nghị
và phê duyệt ứng phó.
**Giải thích:** Wazuh thu log, giải mã, áp luật, gắn MITRE và có Active Response tại agent. SOAR không thay thế Wazuh; nó thêm
hàng đợi bền vững, Hybrid RAG, AI có căn cứ, quy trình L1/L2, Four-Eyes và kiểm toán. Khi cần chặn, SOAR gọi Manager API của
Wazuh sau phê duyệt.
**Mã nguồn:** `soc_dashboard/server.py`, `soar/orchestrator.py`, `soar/edr/live_bridge.py`.

### Câu 2. Vì sao gọi là "chỉ khuyến nghị" nhưng vẫn chặn được IP?
**Trả lời ngắn:** Mặc định mọi khuyến nghị `executed: false`; thực thi chỉ xảy ra khi chủ dự án bật công tắc và một người
thứ hai duyệt.
**Giải thích:** Cổng thực thi tắt mặc định (`SOAR_EDR_LIVE_RESPONSE_ENABLED`), yêu cầu Four-Eyes, người yêu cầu là con người,
agent và rule trong phạm vi, IP không thuộc danh sách bảo vệ, không chặn trùng trong 900 giây.
**Mã nguồn:** `soar/edr/live_bridge.py` (`eligibility`, `execute_for_approval`).
**Giới hạn:** phạm vi rule đã mở rộng theo quyết định chủ dự án (ADR-63).

### Câu 3. EDR trong đề tài là gì?
**Trả lời ngắn:** Dùng Wazuh agent làm EDR: phát hiện tại máy và phản ứng bằng Active Response (`firewall-drop`).
**Giải thích:** SOAR không cài phần mềm lên máy trạm; nó yêu cầu Wazuh Manager thực thi lệnh đã cấu hình sẵn trên agent.
**Mã nguồn:** `soar/edr/wazuh_client.py`, `soar/edr/response_gateway.py`.

## Nhóm 2 — Kiến trúc

### Câu 4. Tại sao API chỉ nghe 127.0.0.1?
**Trả lời ngắn:** Giảm bề mặt tấn công; chỉ Nginx có TLS mở ra ngoài.
**Giải thích:** Nginx kết thúc TLS, giới hạn tốc độ, giới hạn kích thước webhook 256 KiB và chuyển tiếp qua loopback. PostgreSQL
cũng chỉ loopback.
**Mã nguồn:** `deploy/ubuntu/nginx-soar.conf`, ADR-15.

### Câu 5. Thành phần nào xử lý cảnh báo sau khi nhận?
**Trả lời ngắn:** Worker lấy việc từ hàng đợi và gọi Orchestrator.
**Giải thích:** Orchestrator chuẩn hoá, áp luật, gọi Hybrid RAG và AI Analyst, tạo khuyến nghị, hồ sơ sự cố, đề xuất phê duyệt,
ghi kiểm toán và phát sự kiện thời gian thực.
**Mã nguồn:** `soar/worker.py`, `soar/orchestrator.py`.

### Câu 6. Console và CLI có dùng chung logic không?
**Trả lời ngắn:** Có. CLI là một client của cùng API, nên cùng RBAC, Four-Eyes và kiểm toán.
**Mã nguồn:** `soar/cli_console.py`, ADR-37.

## Nhóm 3 — PostgreSQL và hàng đợi

### Câu 7. Tại sao dùng hàng đợi trên PostgreSQL thay vì Kafka/RabbitMQ?
**Trả lời ngắn:** Đủ cho tải SOC của đồ án, ít thành phần vận hành, và ghi cảnh báo cùng cơ sở dữ liệu nghiệp vụ với ràng buộc
UNIQUE và giao dịch.
**Giải thích:** `SELECT … FOR UPDATE SKIP LOCKED` cho phép nhiều worker lấy việc không chặn nhau; lease và fencing token xử lý
worker chết; DLQ giữ việc lỗi.
**Mã nguồn:** `soar/durable_queue.py`, ADR-11, ADR-22.
**Giới hạn:** chưa đo thông lượng ở quy mô SOC lớn.

### Câu 8. Làm thế nào tránh cảnh báo trùng?
**Trả lời ngắn:** Fingerprint `wazuh-alert-v2` + ràng buộc UNIQUE trong PostgreSQL; trùng thì trả `200 DUPLICATE`.
**Giải thích:** Fingerprint là SHA-256 của (manager, agent id, alert id, rule id, timestamp UTC). Hai yêu cầu đồng thời: cơ sở
dữ liệu quyết định, bên thua rollback và đọc lại. Khi Wazuh timeout rồi gửi lại, bản thứ hai chỉ nhận DUPLICATE.
**Mã nguồn:** `soar/durable_queue.py` (`compute_payload_fingerprint`, `enqueue`).

### Câu 9. Worker chết giữa lúc xử lý thì sao?
**Trả lời ngắn:** Lease hết hạn, worker khác nhận lại với fencing token lớn hơn; ghi muộn của worker cũ bị từ chối.
**Giải thích:** Mọi thao tác gia hạn/hoàn tất/thất bại đều phải mang đúng worker id và token. Không giữ giao dịch trong lúc gọi
AI để tránh khoá lâu.
**Mã nguồn:** `soar/durable_queue.py`, ADR-22.

### Câu 10. PostgreSQL ngừng hoạt động thì sao?
**Trả lời ngắn:** Webhook trả 503, không xác nhận giả; Wazuh retry rồi ghi spool để gửi lại sau.
**Giải thích:** Production không cho dùng hàng đợi trong RAM (`SOAR_QUEUE_REQUIRE_DB`); 202 chỉ trả sau commit.
**Mã nguồn:** `soc_dashboard/server.py` (`receive_alert`), ADR-23.

### Câu 11. Retry và DLQ hoạt động thế nào?
**Trả lời ngắn:** Lỗi → `FAILED` với backoff; quá 3 lần → `DEAD_LETTER`; quản trị phát lại qua API.
**Mã nguồn:** `soar/durable_queue.py` (`mark_failed`), `POST /api/v1/ingest/queue/dlq/{id}/replay`.

## Nhóm 4 — Hybrid RAG

### Câu 12. Vì sao dùng Hybrid RAG thay vì chỉ Vector RAG?
**Trả lời ngắn:** Dữ liệu an ninh có nhiều định danh chính xác mà vector tìm kém; cần thêm BM25 cho khớp chính xác và đồ thị
cho quan hệ.
**Giải thích:** Vector tìm "nghe giống" nên có thể trả đoạn sai kỹ thuật; BM25 khớp `T1110`, `942100`; Neo4j trả quan hệ kỹ
thuật – chiến thuật – công cụ. Kết quả được hợp nhất theo độ tin cậy nguồn.
**Mã nguồn:** `soar/hybrid_rag.py`, ADR-10.

### Câu 13. Hợp nhất kết quả thế nào?
**Trả lời ngắn:** Trust-weighted fusion: điểm theo độ liên quan nhân với độ tin cậy của lớp tri thức.
**Giải thích:** Log vận hành và tri thức đã duyệt được ưu tiên; tri thức chưa kiểm duyệt bị giới hạn; đoạn nghi nhiễm độc bị
cách ly. RRF từng dùng (ADR-09) đã được thay.
**Mã nguồn:** `soar/hybrid_rag.py`.

### Câu 14. Evidence nào được tin cậy?
**Trả lời ngắn:** Dữ liệu gốc của cảnh báo, `operational_log`, `curated_knowledge`, `curated_static_mapping` không bị đánh dấu chèn
lệnh.
**Giải thích:** Đây cũng là danh sách cho phép của Grounding Guard; tri thức chưa kiểm duyệt chỉ là ngữ cảnh/giả thuyết.
**Mã nguồn:** `soar/grounding_guard.py`.

### Câu 15. Tại sao cần FACT / HYPOTHESIS / GAP?
**Trả lời ngắn:** Để chuyên viên biết điều gì đã quan sát, điều gì chỉ là suy luận và điều gì còn thiếu.
**Giải thích:** Tránh việc một giả thuyết của AI được trình bày như sự thật; GAP làm giảm độ tin cậy và có thể dẫn tới từ chối
trả lời.
**Mã nguồn:** `soar/agents/analytics.py`.

## Nhóm 5 — BM25, ChromaDB, Neo4j

### Câu 16. BM25 và Vector Search khác nhau thế nào?
**Trả lời ngắn:** BM25 xếp hạng theo tần suất từ và độ hiếm của từ; vector so khoảng cách giữa các embedding ngữ nghĩa.
**Giải thích:** BM25 tốt với từ khoá/định danh, không hiểu đồng nghĩa; vector hiểu ngữ nghĩa nhưng dễ trả đoạn gần nghĩa mà sai
chi tiết.

### Câu 17. Neo4j đóng vai trò gì?
**Trả lời ngắn:** Lưu SKG (tri thức chuẩn MITRE/Sigma/NVD, chỉ đọc) và OSG (đồ thị vận hành từ cảnh báo).
**Giải thích:** Trợ lý dùng SKG để tra kỹ thuật, chiến thuật, công cụ, kịch bản; chỉ truy vấn live khi triển khai bật đồ thị live,
bằng phiên READ với Cypher cố định.
**Mã nguồn:** `soar/knowledge_retriever.py`, `soar/agents/tools.py` (`t_mitre_lookup`).
**Giới hạn:** nội dung Neo4j thật chưa được kiểm chứng lại.

### Câu 18. ChromaDB lỗi thì sao?
**Trả lời ngắn:** Có bộ đọc SQLite trực tiếp làm dự phòng; nếu vẫn lỗi, nguồn đó ghi thành GAP.
**Mã nguồn:** ADR-08.

### Câu 19. Có đảm bảo đồng bộ giữa BM25, ChromaDB và Neo4j không?
**Trả lời ngắn:** Không. Đây là giới hạn đã ghi nhận; ba kho có đường nạp riêng.

## Nhóm 6 — Gemini và Agent Core

### Câu 20. Gemini mất kết nối hoặc hết hạn mức thì sao?
**Trả lời ngắn:** Hệ thống chuyển `AI_DEGRADED` và trả kết quả phân tích xác định; cảnh báo không mất.
**Mã nguồn:** `soar/model_router.py`, ADR-06.

### Câu 21. Agent Core là gì?
**Trả lời ngắn:** Một runtime có quản trị phục vụ bốn trợ lý theo vai trò (L1, L2, Admin, Dev), chỉ dùng công cụ đọc.
**Giải thích:** Mỗi công cụ tự kiểm tra quyền của người gọi; trợ lý được chọn từ vai trò trong cơ sở dữ liệu, không từ client.
**Mã nguồn:** `soar/agents/`.

### Câu 22. Trợ lý hiểu câu hỏi bằng cách nào? Có huấn luyện mô hình không?
**Trả lời ngắn:** Một bộ phân loại TF-IDF thuần Python học từ dữ liệu của hệ thống; khi chưa chắc thì Gemini chọn một tác vụ
trong danh sách.
**Giải thích:** Dữ liệu học: mô tả tác vụ, mô tả công cụ, toàn bộ kho tri thức Hybrid RAG và ánh xạ MITRE; câu mẫu không bao giờ
là dữ liệu học. Gemini gói miễn phí không tinh chỉnh được nên không fine-tune.
**Mã nguồn:** `soar/agents/intent.py`, ADR-61.

### Câu 23. Tại sao không để AI tự chọn công cụ hoặc target endpoint?
**Trả lời ngắn:** Để một câu trả lời sai hoặc bị chèn lệnh không thể biến thành hành động.
**Giải thích:** Tác vụ quyết định công cụ; mục tiêu chặn do backend lấy từ cảnh báo đã lưu và kiểm tra lại bằng luật.

### Câu 24. Câu trả lời của trợ lý có trích dẫn nguồn không?
**Trả lời ngắn:** Không hiển thị trích dẫn theo yêu cầu của chủ dự án; nguồn gốc vẫn lưu phía máy chủ để kiểm toán.
**Mã nguồn:** `soar/agents/runtime.py` (`strip_citations`, `public_analysis`), ADR-62.

## Nhóm 7 — Hallucination và Grounding Guard

### Câu 25. Grounding Guard hoạt động thế nào?
**Trả lời ngắn:** Trích mọi IP, máy, người dùng, mã MITRE trong câu trả lời và đối chiếu với bằng chứng đã kiểm chứng; thiếu căn
cứ thì loại.
**Giải thích:** Đường pipeline loại từng mục và quét lại; đường agent loại toàn bộ câu trả lời và trả kết quả xác định. Lỗi trong
guard là fail-closed. Có số liệu phát hiện/chặn cho từng câu trả lời.
**Mã nguồn:** `soar/grounding_guard.py`, ADR-52.
**Giới hạn:** chưa trích IPv6; dương tính giả chỉ dẫn tới phương án an toàn.

### Câu 26. Nếu tài liệu tri thức bị đầu độc thì sao?
**Trả lời ngắn:** Đoạn nghi chèn lệnh bị cách ly; tri thức chưa kiểm duyệt không được phép "cho phép" một mã MITRE.
**Giải thích:** Đánh giá G-4 có kịch bản truy xuất bị đầu độc; số tài liệu đầu độc cho phép MITRE bằng 0.

### Câu 27. Có đo hallucination không?
**Trả lời ngắn:** Có trên tập G-4: số MITRE/thực thể bị cấm trong văn bản bằng 0; một khẳng định không căn cứ bị phát hiện và chặn.
**Giới hạn:** một lần chạy, mười kịch bản tổng hợp.

## Nhóm 8 — MITRE ATT&CK

### Câu 28. Mã MITRE lấy từ đâu?
**Trả lời ngắn:** Từ chính cảnh báo Wazuh (`rule.mitre`) và từ bằng chứng đã kiểm chứng của Hybrid RAG; AI không được tự thêm.
**Giải thích:** Chiến thuật không quan sát được ghi rõ là "không quan sát"; mâu thuẫn giữa log và tri thức thành GAP.

### Câu 29. Chuỗi tấn công được dựng thế nào?
**Trả lời ngắn:** Nối cảnh báo theo thực thể chung (IP nguồn, user, máy) trong cửa sổ thời gian và sắp chiến thuật theo thứ tự
kill chain, chỉ dùng chiến thuật mà Wazuh báo.
**Mã nguồn:** `soar/incident_correlation.py`.
**Giới hạn:** thực thể "hub" (xuất hiện quá nhiều) không dùng để nối; IP nguồn chỉ là hub khi nhắm tới nhiều máy khác nhau (F-083).

## Nhóm 9 — SOC L1/L2

### Câu 30. Đánh giá của L1 được lưu thế nào?
**Trả lời ngắn:** Một bản ghi bất biến ACCEPTED/MODIFIED/REJECTED kèm danh tính và mã băm tin nhắn AI gốc; quyết định thứ hai
mâu thuẫn trả 409.
**Mã nguồn:** ADR-49.

### Câu 31. Vì sao gói chuyển giao phải dựng lại phía máy chủ?
**Trả lời ngắn:** Không tin dữ liệu từ trình duyệt; mọi sự thật trong gói phải có tham chiếu công cụ thành công.

### Câu 32. Làm mới trang hay đăng nhập lại có mất trạng thái không?
**Trả lời ngắn:** Không; mọi trạng thái nằm phía máy chủ và được đọc lại qua API.

## Nhóm 10 — RBAC và Four-Eyes

### Câu 33. Tại sao cần Four-Eyes?
**Trả lời ngắn:** Một hành động ngăn chặn có thể làm gián đoạn dịch vụ; hai người độc lập giảm nhầm lẫn và lạm quyền.

### Câu 34. Làm sao chống tự phê duyệt?
**Trả lời ngắn:** Kiểm tra ở API và ràng buộc CHECK `ck_soar_approvals_four_eyes` trong cơ sở dữ liệu.
**Giải thích:** Kể cả khi gọi API trực tiếp hay giao diện lỗi, người yêu cầu cũng không thể quyết định. Cổng EDR còn từ chối nếu
người yêu cầu không phải con người.

### Câu 35. Hai người duyệt cùng lúc thì sao?
**Trả lời ngắn:** Quyết định đầu tiên thắng; người thứ hai nhận 409 (first-decision-wins).
**Mã nguồn:** `tests/test_apr01_approval_first_decision_wins.py`.

### Câu 36. Quản trị viên có toàn quyền không?
**Trả lời ngắn:** SUPER_ADMIN có mọi mã quyền nhưng vẫn chịu Four-Eyes và tách bạch nhiệm vụ (không tự viết playbook/nạp tri thức
nếu không có vai trò Developer).
**Mã nguồn:** `soar/iam/authorization_service.py`.

### Câu 37. Khoá tài khoản có hiệu lực ngay không?
**Trả lời ngắn:** Có; mọi phiên bị thu hồi, tài khoản không tự mở khi đăng nhập lại, chỉ người khác mở khoá.
**Giải thích:** Đây là lỗi bảo mật đã phát hiện và sửa (F-079): trước đó trạng thái khoá thủ công bị xoá khi đăng nhập lần sau.

## Nhóm 11 — Tích hợp Wazuh

### Câu 38. Webhook được bảo vệ thế nào?
**Trả lời ngắn:** Token, chữ ký HMAC-SHA256, cửa sổ thời gian ±300 s, giới hạn kích thước, độ sâu JSON và tốc độ.
**Mã nguồn:** `soc_dashboard/webhook_guard.py`.

### Câu 39. Wazuh timeout sau khi đã gửi cảnh báo thì sao?
**Trả lời ngắn:** Cảnh báo đã được ghi bền vững; lần gửi lại chỉ nhận DUPLICATE. Chế độ bất đồng bộ trả 202 ngay sau commit để
giảm timeout.
**Giải thích:** Trên máy chủ thật đã quan sát lỗi 499 (Wazuh ngắt sau 10 s) với chế độ đồng bộ; chế độ bất đồng bộ được bật ngày
03/12/2026.
**Giới hạn:** hiệu quả sau khi bật chưa được đo.

### Câu 40. Dữ liệu mô phỏng có thể bị gắn nhãn thật không?
**Trả lời ngắn:** Không. `live` chỉ khi khai báo rõ ràng, không mâu thuẫn và đã xác thực.
**Mã nguồn:** `webhook_guard.resolve_source_mode`, ADR-24.

### Câu 41. Tại sao kéo từ Indexer chưa chạy?
**Trả lời ngắn:** Thiếu tài khoản chỉ đọc, CA và quy tắc mạng phía đối tác (BLOCKED).

## Nhóm 12 — Active Response

### Câu 42. Hệ thống đã thực sự thực thi EDR chưa?
**Trả lời ngắn:** Có, một lần trong buổi diễn tập 03/12/2026: iptables DROP trên web01 được đối tác xác nhận.
**Giải thích:** Vòng xác nhận kết quả 651/652 về SOAR chưa khép kín vì hàng đợi tích hợp phía lab bị dồn.

### Câu 43. Gemini có thể tự block IP không?
**Trả lời ngắn:** Không. Gemini không có công cụ ghi, không chọn công cụ, không chọn mục tiêu; mọi lệnh cần Four-Eyes và qua cổng
kiểm tra luật.

### Câu 44. Làm sao tránh Active Response trùng?
**Trả lời ngắn:** Kiểm tra cùng IP, cùng agent đã có lệnh chặn còn hiệu lực trong `SOAR_EDR_BLOCK_TTL_S` (900 s) thì không gửi.
**Giải thích:** Kiểm tra dựa trên bản ghi bền vững nên đúng qua nhiều tiến trình và sau khởi động lại; sau thời hạn, một lần duyệt
mới sẽ là lệnh chặn mới.

### Câu 45. Tại sao phải ghim CA khi gọi Manager API?
**Trả lời ngắn:** CA gốc của lab thiếu Key Usage nên hồ sơ kiểm tra nghiêm ngặt từ chối; thay vì tắt kiểm tra, hệ thống chỉ chấp
nhận đúng CA có dấu vân tay đã xác minh.
**Mã nguồn:** `soar/edr/live_bridge.py` (`api_tls_context`), ADR-60.

## Nhóm 13 — Kiểm thử bảo mật

### Câu 46. Kiểm thử bảo mật gồm những gì?
**Trả lời ngắn:** Phân quyền tối thiểu, Four-Eyes đầu-cuối, IDOR phiên trợ lý, chèn lệnh, che bí mật, chống quét mật khẩu demo,
TLS thật cục bộ cho CA ghim.
**Mã nguồn:** `tests/test_rbac_lp01_least_privilege.py`, `tests/test_qa_agent_admin_security.py`,
`tests/test_sec05_demo_credentials.py`, `tests/test_adr60_wazuh_api_pinned_ca.py`.

## Nhóm 14 — Triển khai

### Câu 47. Push Git có cập nhật máy chủ không?
**Trả lời ngắn:** Không. Máy chủ chỉ đổi khi chủ dự án cài bản vá mã hoặc bản phát hành đầy đủ; bản vá tự kiểm tra Alembic head,
requirements, sao lưu và tự khôi phục khi lỗi.
**Mã nguồn:** `scripts/release/build_patch.py`, `deploy/ubuntu/apply_patch.sh`.

## Nhóm 15 — Hạn chế và hướng phát triển

### Câu 48. Hạn chế lớn nhất là gì và sẽ cải thiện thế nào?
**Trả lời ngắn:** Đánh giá AI còn nhỏ và tổng hợp; kéo Indexer bị chặn; vòng xác nhận EDR chưa khép kín.
**Giải thích:** Hướng phát triển: bộ đánh giá live định kỳ có nhãn trên dữ liệu thật, hoàn thiện 651/652 và gỡ chặn chủ động có
Four-Eyes, giám sát hàng đợi và tỉ lệ `AI_DEGRADED`, tách mã giao diện thành mô-đun.
