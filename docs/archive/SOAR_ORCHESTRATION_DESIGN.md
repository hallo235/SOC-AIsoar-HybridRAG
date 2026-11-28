# 🛡️ THIẾT KẾ ĐIỀU PHỐI SOAR & PLAYBOOK (SOAR ORCHESTRATION DESIGN)
## Dự án: SOC – AI-SOAR-HybridRAG
**Kiến trúc**: Modular DAG Playbook Engine + Native Case Management + Human Approval

---

## 1. MÔ TẢ ĐỘNG CƠ ĐIỀU PHỐI (SOAR ORCHESTRATOR)

SOAR Orchestrator đóng vai trò "nhạc trưởng", kết nối tuần tự các pha nghiệp vụ:
1. **Lọc Ingestion**: Nhận alert, lọc mức nghiêm trọng $\ge 7$, băm SHA-256 canonical deduplication.
2. **Làm giàu Ngữ cảnh**: Gửi yêu cầu tới `ContextEngine`, truy vấn đồ thị mạng Neo4j và kho vector ChromaDB.
3. **Phân loại Luật Tất định (Rule Engine)**: Đối chiếu các luật tất định ban đầu để xác định mức rủi ro sàn.
4. **Phân tích AI**: Gọi `AIAnalyst` để sinh bản đánh giá 17 trường.
5. **Kích hoạt Playbook**: Chọn Playbook tương ứng từ danh mục 10 WAF Playbooks và thực thi đồ thị có hướng (DAG).
6. **Khởi tạo Native Case**: Tạo hồ sơ sự cố `CASE-<ID>` với 6 nhiệm vụ trực ban chuẩn (`TSK-01` đến `TSK-06`).
7. **Phê duyệt Human-in-the-Loop**: Nếu có hành động can thiệp (chặn IP), tạo yêu cầu phê duyệt `appr-<hash>`.
8. **Lưu trữ & Phát tán**: Lưu kết quả vào SQLite WAL (`recommendations.db`), ghi nhật ký kiểm toán SHA-256 và phát WebSocket sự kiện tới Dashboard.

---

## 2. BỘ 10 WAF PLAYBOOKS CHUẨN HÓA (WAF-001 ĐẾN WAF-010)

Mọi Playbook đều tuân thủ cấu trúc 16 mục bắt buộc và vận hành ở chế độ **Khuyến nghị An toàn (Advisory Mode)**:

| Mã Playbook | Tên Playbook | Mục tiêu bảo vệ | Kỹ thuật MITRE | Action đề xuất |
| :---: | :--- | :--- | :---: | :---: |
| **WAF-001** | SQL Injection Defense | Ngăn chặn tiêm lệnh SQL vào form login / API | T1190 | Block IP (Advisory) |
| **WAF-002** | Cross-Site Scripting (XSS) | Ngăn chặn Reflected/Stored XSS payload | T1059.007 | Rule CSP / Block IP |
| **WAF-003** | Command Injection Defense | Ngăn chặn thực thi lệnh OS qua Web | T1059 | Block IP (Advisory) |
| **WAF-004** | Local File Inclusion (LFI) | Ngăn chặn đọc trộm tệp hệ thống (`/etc/passwd`) | T1083 | Block IP (Advisory) |
| **WAF-005** | HTTP Flood / DoS Defense | Ngăn chặn tấn công từ chối dịch vụ tầng ứng dụng | T1498 | Rate Limit / Block IP |
| **WAF-006** | Directory Traversal Defense | Ngăn chặn leo thang thư mục đường dẫn web | T1083 | Block IP (Advisory) |
| **WAF-007** | Malicious File Upload | Ngăn chặn tải lên webshell và backdoor | T1505.003 | Isolate File / Block IP |
| **WAF-008** | Scanner Recon Defense | Phát hiện công cụ rà quét lỗ hổng (Nikto, SQLMap) | T1595 | Block IP (Advisory) |
| **WAF-009** | Authentication Brute-Force | Ngăn chặn dò quét mật khẩu và credential abuse | T1110 | Account Lock / Block IP |
| **WAF-010** | WAF Evasion Defense | Phát hiện kỹ thuật né tránh WAF qua chuỗi mã hóa | T1027 | Block IP (Advisory) |

---

## 3. QUY TRÌNH NATIVE CASE MANAGEMENT (6 NHIỆM VỤ TIÊU CHUẨN L1)

Khi một sự cố an ninh được phát hiện, hệ thống tự động thiết lập hồ sơ `CASE-<ID>` với 6 nhiệm vụ tiêu chuẩn:
* **`TSK-01`**: Tiếp nhận & Trích xuất Observables (IP nguồn, URI, Rule ID, Host). *(Tự động hoàn thành bởi SOAR)*
* **`TSK-02`**: Đối chiếu Graph RAG & Tri thức MITRE ATT&CK. *(Tự động hoàn thành bởi SOAR)*
* **`TSK-03`**: Thẩm định tính hợp lệ (True Positive vs False Positive). *(Chờ Analyst duyệt)*
* **`TSK-04`**: Đánh giá mức độ ảnh hưởng hệ thống (Impact Analysis). *(Chờ Analyst duyệt)*
* **`TSK-05`**: Thực thi biện pháp ngăn chặn (Block IP / WAF Rule) theo phê duyệt. *(Chờ Analyst duyệt)*
* **`TSK-06`**: Kết luận & Đóng hồ sơ sự cố (Final Verdict & Case Closure). *(Chờ Analyst duyệt)*
