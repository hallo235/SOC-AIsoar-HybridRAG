# WAF INCIDENT RESPONSE PLAYBOOKS FOR SOC LEVEL 1

Bộ tài liệu và đặc tả kịch bản ứng phó sự cố Tường lửa Ứng dụng Web (WAF Incident Response Playbooks) được chuẩn hóa theo chuẩn công nghiệp (NIST SP 800-61 Rev. 2, SANS Incident Response Lifecycle, MITRE ATT&CK for Enterprise) dành cho SOC Level 1 Analyst và SOAR Engine.

---

## 1. MỤC TIÊU & CHÍNH SÁCH PHẢN ỨNG (RESPONSE POLICY)

Hệ thống SOAR tuân thủ nghiêm ngặt mô hình phản ứng phân tầng:
```
DETECT → INVESTIGATE → RECOMMEND → REQUEST_APPROVAL → EXECUTE (SIMULATED/APPROVED) → VERIFY → CLOSE
```

### Nguyên tắc an toàn:
1. **Advisory-First:** Tự động phát hiện, làm giàu ngữ cảnh (Graph RAG), phân tích rủi ro bằng AI và đề xuất khuyến nghị xử lý.
2. **Human-in-the-Loop:** Tuyệt đối KHÔNG tự ý thực thi các hành động phá hủy (chặn IP trên firewall thật, sửa cấu hình WAF production, cô lập máy chủ, tắt tiến trình). Mọi hành động chặn/cô lập bắt buộc phải qua phê duyệt của SOC L1/L2 Analyst.
3. **Simulation Mode:** Khi chạy trong môi trường lab hoặc kiểm thử tự động, hệ thống chạy ở chế độ mô phỏng (`executed: false`, `status: RECOMMENDED_ONLY`).

---

## 2. DANH MỤC 10 WAF PLAYBOOKS CHUẨN HÓA

| Mã Playbook | Tên Playbook | Mức độ | Kỹ thuật MITRE | Rule IDs tiêu biểu |
|---|---|---|---|---|
| **WAF-001** | SQL Injection (SQLi) Defense | CRITICAL | T1190, T1059 | 100201, 31103, 942100 |
| **WAF-002** | Cross-Site Scripting (XSS) Defense | HIGH | T1189, T1059.007 | 100202, 31102, 941390 |
| **WAF-003** | Remote Code Execution (RCE) Defense | CRITICAL | T1190, T1059 | 100203, 31104, 932160 |
| **WAF-004** | Local File Inclusion (LFI) Defense | HIGH | T1055, T1083 | 100204, 31101, 930110 |
| **WAF-005** | HTTP Flood / Layer 7 DoS Defense | HIGH | T1498, T1499 | 100205, 31107, 912100 |
| **WAF-006** | Directory Traversal Defense | HIGH | T1083, T1005 | 100206, 31105, 930100 |
| **WAF-007** | Malicious File Upload Attack | CRITICAL | T1505.003, T1105 | 100207, 31108, 933100 |
| **WAF-008** | Web Scanner & Reconnaissance | MEDIUM | T1595, T1592 | 100208, 31106, 913100 |
| **WAF-009** | Web Authentication & Brute-Force | HIGH | T1110, T1078 | 100210, 31109, 949110 |
| **WAF-010** | WAF Evasion & Rule Bypass Defense | HIGH | T1562.001, T1027 | 100220, 31110, 949110 |

---

## 3. CẤU TRÚC CHUẨN CỦA MỖI PLAYBOOK YAML

Mỗi playbook được cấu hình theo schema chuẩn hóa gồm 16 mục:
1. `playbook_id`: Mã định danh duy nhất (vd: `WAF-001`).
2. `name`: Tên tiếng Anh và tiếng Việt của Playbook.
3. `purpose`: Mục đích xử lý sự cố.
4. `trigger_conditions`: Điều kiện kích hoạt (Rule IDs, Keywords, RegEx).
5. `required_alert_fields`: Các trường dữ liệu tối thiểu cần có từ Wazuh.
6. `severity`: Mức độ cảnh báo (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
7. `detection_logic`: Logic phát hiện và phân tích mẫu payload.
8. `analysis_steps`: Danh sách các bước điều tra chi tiết dành cho Analyst và AI.
9. `evidence_requirements`: Bằng chứng cần thu thập từ Graph RAG / Wazuh / Logs.
10. `false_positive_checks`: Kiểm tra các trường hợp báo động giả phổ biến.
11. `mitre_attack`: Ánh xạ Tactic và Technique ID theo MITRE ATT&CK.
12. `recommended_actions`: Danh sách kiến nghị xử lý ứng phó (Advisory).
13. `escalation_conditions`: Điều kiện leo thang lên SOC L2 / Incident Commander.
14. `verification_steps`: Các bước xác minh sau khi triển khai biện pháp khắc phục.
15. `closure_criteria`: Tiêu chí để kết luận và đóng ticket sự cố.
16. `audit_requirements`: Yêu cầu ghi log kiểm toán bảo đảm bằng chứng pháp lý.
