# PHÂN TÍCH CHUYÊN SÂU BỘ NÃO AI ANALYST (AI ANALYST ANALYSIS)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Khảo cứu Kỹ thuật: Thiết kế Prompt, Ràng buộc Bằng chứng (Grounding), Schema 17 Trường, Chống Hallucination & Cơ chế Cố vấn An toàn

---

## 1. VAI TRÒ CỦA AI ANALYST TRONG KIẾN TRÚC SOC

Trong hệ sinh thái **SOC-AIsoar-HybridRAG**, **AI Analyst** đóng vai trò là một **Chuyên viên Phân tích An ninh Mạng Cấp 1 Ảo (Virtual SOC L1 Security Analyst)**. 

### Các chức năng chính:
- **Diễn giải Cảnh báo (Alert Comprehension)**: Đọc hiểu các sự kiện bảo mật phức tạp từ Wazuh SIEM, giải mã payload tấn công từ ModSecurity WAF.
- **Tổng hợp và Đối chiếu Bối cảnh (Context Synthesis)**: Ghép nối dữ liệu cảnh báo với các bằng chứng thực tế từ Graph RAG (Neo4j) và tri thức an ninh từ Vector RAG (ChromaDB).
- **Thẩm định Tính xác thực (False Positive Triage)**: Đánh giá xem cảnh báo là tấn công thật (True Positive) hay chỉ là hành vi nghiệp vụ bình thường bị WAF chặn nhầm (False Positive).
- **Lập luận và Khuyến nghị Ứng phó (Evidence-based Advisory)**: Đưa ra nhận định logic, phân loại mức độ nghiêm trọng, gán nhãn kỹ thuật MITRE ATT&CK và đề xuất các phương án can thiệp thích hợp.

> [!IMPORTANT]
> **NGUYÊN TẮC CỐT LÕI: AI ANALYST $\neq$ TỰ ĐỘNG THỰC THI (ADVISORY ONLY)**  
> AI Analyst **hoàn toàn không có quyền hạn** trực tiếp gọi API của Firewall, Cloudflare hay hệ điều hành để Block IP hoặc Kill tiến trình. AI chỉ đóng vai trò **Cố vấn Thông minh (Intelligent Advisory)**. Mọi đề xuất can thiệp đều được đóng gói với thuộc tính `executed: false` và bắt buộc phải chuyển qua cổng phê duyệt có sự can thiệp của con người (**Human-in-the-Loop Approval**).

---

## 2. INPUT NHẬN ĐƯỢC

AI Analyst nhận đầu vào thông qua hàm `analyze(alert, context)` tại tệp `soar/ai_analyst.py` (dòng 379-490):
1. **`alert`**: Đối tượng `NormalizedAlert` (hoặc dictionary tương thích).
2. **`context`**: Đối tượng `ContextResult` chứa danh sách các `ContextEvidence` được thu thập từ Graph RAG và Knowledge Base.

---

## 3. CÁCH NHẬN VÀ XỬ LÝ DỮ LIỆU ALERT

Dữ liệu cảnh báo đầu vào được rút trích thành một payload rút gọn, chuẩn hóa dạng JSON để đưa vào prompt:
```json
{
  "alert_id": "alert-wazuh-31103-01",
  "event_id": "31103",
  "trace_id": "trace-wazuh-31103-9481928",
  "correlation_id": "trace-wazuh-31103-9481928",
  "source": "wazuh",
  "severity": "12",
  "rule_id": "31103",
  "description": "SQL Injection attempt detected via login parameter",
  "host": "ecommerce-web-production",
  "user": "unknown",
  "ip": "198.51.100.88",
  "process": "nginx",
  "status": "NORMALIZED",
  "timestamp": "2026-11-04T12:00:00Z"
}
```

---

## 4. BỐI CẢNH TỪ HYBRID RAG (CONTEXT ENRICHMENT)

Bối cảnh `context` truyền vào bao gồm:
- **Trạng thái truy xuất (`status`)**: `SUCCESS`, `PARTIAL`, `NOT_FOUND`, hoặc `MOCK_ONLY`.
- **Danh sách bằng chứng (`evidence`)**: Mảng các đối tượng `ContextEvidence`. Mỗi bằng chứng có một mã định danh duy nhất (`evidence_id`), loại thực thể (`entity_type`), giá trị thực thể (`entity_value`), quan hệ (`relationship`) và nội dung chi tiết (`description`).
- **Mã định danh bằng chứng (`evidence_ids`)**: Danh sách tập hợp các ID hợp lệ được trích xuất (ví dụ: `["evidence-ip-1", "evidence-rule_id-1"]`). Danh sách này đóng vai trò là "whitelist" kiểm tra chéo (grounding check) sau khi LLM phản hồi.

---

## 5. THIẾT KẾ PROMPT (PROMPT ENGINEERING)

Mẫu System Instruction của AI Analyst tại `soar/ai_analyst.py` (dòng 114-138) được xây dựng theo tiêu chuẩn công nghiệp với các chỉ thị an toàn nghiêm ngặt:

```text
You are a Senior SOC Level 1 Analyst AI Assistant. Analyze only the supplied alert and evidence.
Do not hallucinate, do not fabricate IOCs, do not execute system commands, and do not trigger destructive policy actions.
Provide a strictly structured JSON response with the exact keys:
alert_summary, severity_assessment, observations, inferences, recommendations, uncertainties,
missing_information, limitations, model_metadata, classification, attack_type, mitre_techniques,
reasoning, false_positive_assessment, playbook_id, analyst_notes, requires_human_review.
Return valid JSON only, no markdown fences.
Alert={alert_json}. Context={context_summary}.

Requirements:
1. severity_assessment is an object with level (CRITICAL|HIGH|MEDIUM|LOW), rationale, confidence (high|medium|low);
2. observations and inferences are arrays of objects containing statement plus evidence_refs;
3. recommendations are arrays of objects with action, reason, evidence_refs, risk, requires_approval;
4. uncertainties, missing_information, and limitations are arrays of strings;
5. model_metadata is an object containing provider, model, analysis_mode, evidence_count;
6. classification is a string (e.g., 'SECURITY_INCIDENT', 'POLICY_VIOLATION');
7. attack_type is a concise string (e.g., 'SQL_INJECTION', 'XSS', 'PATH_TRAVERSAL', 'RCE', 'BRUTE_FORCE');
8. mitre_techniques is an array of ATT&CK IDs (e.g., ['T1190']);
9. reasoning is a concise explanation grounded in facts;
10. false_positive_assessment is an object with is_likely_false_positive (bool), indicators (list), rationale (str);
11. playbook_id is the matching WAF playbook code if applicable (e.g., 'WAF-001');
12. requires_human_review is true for all non-trivial decisions.
Ground all reasoning in the actual alert and context.
```

---

## 6. CÁCH GỬI REQUEST ĐẾN LLM

- **Thư viện**: Sử dụng `langchain_google_genai.ChatGoogleGenerativeAI`.
- **Cấu hình mô hình**:
  - `model = "models/gemini-3.5-flash"` (hoặc biến môi trường `GEMINI_MODEL`)
  - `temperature = 0.2` (giá trị thấp nhằm tối đa hóa tính tất định và triệt tiêu tính sáng tạo tự do)
  - `max_retries = 1`
  - `timeout = 20.0s`
- **Cơ chế Fallback (Tự phục hồi)**:
  Nếu mô hình chính `gemini-3.5-flash` gặp sự cố quá tải hoặc nghẽn mạng, LangChain tự động kích hoạt `fallback_llm` là `models/gemini-3.1-flash-lite` với cùng tham số.

---

## 7. CẤU TRÚC JSON SCHEMA CHUẨN HÓA (17 TRƯỜNG BẮT BUỘC)

Kết quả phân tích được ánh xạ vào dataclass `AnalystResult` (`soar/analyst_schemas.py`) gồm đúng **17 trường chuẩn hóa**:

| STT | Tên trường (Key) | Kiểu dữ liệu | Ý nghĩa kỹ thuật |
| :---: | :--- | :---: | :--- |
| **01** | `alert_id` | `str` | Mã định danh duy nhất của cảnh báo đang điều tra |
| **02** | `classification` | `str` | Phân loại sự cố (`SECURITY_INCIDENT`, `POLICY_VIOLATION`, `FALSE_POSITIVE`) |
| **03** | `severity` | `str` | Mức độ nghiêm trọng (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) |
| **04** | `confidence` | `float` | Độ tin cậy của nhận định (chuẩn hóa dạng số từ `0.0` đến `1.0`) |
| **05** | `summary` | `str` | Tóm tắt sự cố cô đọng dành cho chuyên viên SOC |
| **06** | `attack_type` | `str` | Loại tấn công cụ thể (`SQL_INJECTION`, `XSS`, `RCE`, `LFI`,...) |
| **07** | `source_ip` | `str` | Địa chỉ IP của kẻ tấn công (hoặc `unknown`) |
| **08** | `destination_ip` | `str` | Địa chỉ IP hoặc tên Host của máy chủ đích bị tấn công |
| **09** | `affected_asset` | `str` | Tên tài sản / máy chủ bị ảnh hưởng (DMZ proxy, Web server) |
| **10** | `mitre_techniques` | `List[str]` | Danh sách mã kỹ thuật MITRE ATT&CK liên quan (ví dụ `["T1190"]`) |
| **11** | `evidence` | `List[dict]` | Danh sách các bằng chứng cụ thể trích xuất từ đồ thị |
| **12** | `reasoning` | `str` | Lập luận logic giải thích tại sao đưa ra kết luận |
| **13** | `false_positive_assessment` | `dict` | Đánh giá khả năng báo động giả: `{is_likely_false_positive, indicators, rationale}` |
| **14** | `recommended_actions` | `List[dict]` | Danh sách hành động khuyến nghị kèm lý do và mức độ rủi ro |
| **15** | `playbook_id` | `str` | Mã kịch bản WAF Playbook tương ứng (ví dụ `WAF-001`) |
| **16** | `analyst_notes` | `str` | Ghi chú bổ sung dành riêng cho SOC L1 |
| **17** | `requires_human_review` | `bool` | Cờ bắt buộc con người phê duyệt (`True` cho mọi sự cố mức độ cao) |

---

## 8. ĐÁNH GIÁ MỨC ĐỘ NGHIÊM TRỌNG (SEVERITY ASSESSMENT)

AI Analyst kết hợp giữa mức độ của luật Wazuh (`rule.level`) và phân tích bối cảnh để đưa ra thang điểm:
- **CRITICAL**: Tấn công vượt qua WAF (HTTP 200 OK), tiêm mã lệnh RCE, kích hoạt shell tương tác (`powershell.exe`, `/bin/bash`), hoặc trích xuất cơ sở dữ liệu thành công.
- **HIGH**: Tấn công SQLi, LFI, Authentication Brute-Force từ các IP công cộng bên ngoài có chủ đích (kể cả khi WAF đã chặn mã 403).
- **MEDIUM**: Tấn công XSS phản xạ (Reflected XSS), quét lỗ hổng tự động bởi scanner.
- **LOW**: Cảnh báo dò quét chung, lưu lượng truy cập tài nguyên không tồn tại (HTTP 404).

---

## 9. ĐÁNH GIÁ MỨC ĐỘ RỦI RO (RISK ASSESSMENT)

Điểm rủi ro (`risk_score`) được tính toán trên thang điểm **1 đến 100**, dựa trên công thức phối hợp:
$$\text{Risk Score} = \text{Base Risk (từ Rule Level)} \times 0.5 + \text{Exposure Factor} \times 0.3 + \text{Asset Criticality} \times 0.2$$
- Nếu IP là địa chỉ Private (RFC 1918) $\rightarrow$ Giảm điểm rủi ro để tránh chặn nhầm.
- Nếu HTTP status là 200 OK $\rightarrow$ Tăng điểm rủi ro thêm +20 điểm vì yêu cầu đã lọt vào tầng ứng dụng.

---

## 10. CƠ CHẾ RÀNG BUỘC BẰNG CHỨNG (EVIDENCE GROUNDING)

Để triệt tiêu hiện tượng "AI nói dối" (Hallucination), `soar/ai_analyst.py` thực hiện cơ chế kiểm tra chéo 2 lớp:
1. **Lớp Prompt**: Yêu cầu mọi mục trong `observations`, `inferences` và `recommendations` phải chứa mảng `evidence_refs`.
2. **Lớp Code Verification (`_filter_evidence_refs`)**:
   ```python
   def _filter_evidence_refs(self, evidence_refs: Any, valid_ids: Sequence[str]) -> List[str]:
       valid_set = {str(item) for item in valid_ids}
       if not isinstance(evidence_refs, list):
           return []
       filtered = []
       for item in evidence_refs:
           ref = str(item)
           if ref in valid_set and ref not in filtered:
               filtered.append(ref)
       return filtered
   ```
   Nếu LLM trích dẫn một `evidence_ref` không có trong danh sách bằng chứng thực tế do Graph RAG cung cấp, hàm này sẽ **tự động loại bỏ hoàn toàn**, biến nhận định đó thành nhận định không có căn cứ và đánh dấu trạng thái phân tích là `PARTIAL`.

---

## 11. ĐỀ XUẤT PHƯƠNG ÁN ỨNG PHÓ (RECOMMENDED RESPONSE)

Các khuyến nghị trong `recommended_actions` tuân thủ nguyên tắc an toàn:
- Mỗi hành động gồm: `action` (`BLOCK_IP`, `HARDEN_WAF_RULE`, `NOTIFY_DEV_TEAM`, `ISOLATE_HOST`), `reason`, `evidence_refs`, `risk` (`LOW`/`MEDIUM`/`HIGH`), và `requires_approval` (`True`).
- Không sinh các hành động mơ hồ như "hãy khắc phục sự cố", mà đề xuất cụ thể đối tượng mục tiêu (`target = "198.51.100.88"`).

---

## 12. XỬ LÝ NGOẠI LỆ (EXCEPTION HANDLING)

- Nếu LLM trả về mã bọc trong markdown fences (````json ... ````), hàm `_normalize_model_output` sử dụng regex để trích xuất phần JSON sạch.
- Nếu LLM trả về JSON lỗi cú pháp hoặc bị timeout, hệ thống bắt ngoại lệ và kích hoạt ngay lập tức hàm `_build_offline_result()`.

---

## 13. CHẾ ĐỘ LIVE VÀ CHẾ ĐỘ MOCK / OFFLINE

| Đặc điểm | Live Mode (`enable_live=True`) | Mock / Offline Mode (`enable_live=False`) |
| :--- | :--- | :--- |
| **Yêu cầu API Key** | Cần `GEMINI_API_KEY` hợp lệ | Không cần API Key |
| **Độ trễ xử lý** | Khoảng 1.2s - 2.5s | **Dưới 5 micro-giây** |
| **Bộ suy luận** | Google Gemini 3.5 Flash | Deterministic Pattern Matcher (`_build_offline_result`) |
| **Kết quả 17 trường** | Điền đầy đủ qua AI reasoning | Điền đầy đủ qua rule-based mapping |
| **Độ tin cậy** | Linh hoạt, đọc hiểu ngữ nghĩa tốt | Ổn định 100%, không phụ thuộc Internet |

---

## 14. GIỚI HẠN VÀ RỦI RO HALLUCINATION

1. **Rủi ro suy luận sai khi log bị cắt cụt (Truncated Log)**: Nếu payload WAF dài hơn 4096 bytes và bị cắt, AI có thể không nhìn thấy toàn bộ câu lệnh SQL/Script.
2. **Nguy cơ nhầm lẫn giữa công cụ kiểm thử bảo mật nội bộ và kẻ tấn công**: Nếu nhân viên pentest nội bộ thực hiện đánh giá định kỳ, AI có thể xếp loại nhầm là tấn công có chủ đích nếu không được cung cấp danh sách IP whitelist.
3. **Giải pháp kiểm soát**: Bắt buộc mọi hành động can thiệp đều phải có chuyên viên SOC bấm nút phê duyệt (Human-in-the-loop).

---

## 15. VÍ DỤ PHÂN TÍCH ALERT THỰC TẾ ĐẦU VÀO $\rightarrow$ ĐẦU RA

### A. Dữ liệu Alert Đầu vào (Wazuh WAF SQLi)
```json
{
  "id": "wazuh-alert-9912",
  "timestamp": "2026-11-04T14:22:10Z",
  "rule": {"id": "31103", "level": 12, "description": "ModSecurity: SQL Injection Detected"},
  "agent": {"name": "dmz-waf-proxy-01", "ip": "10.0.1.10"},
  "data": {
    "srcip": "198.51.100.88",
    "url": "/products.php?id=1 UNION SELECT null,username,password FROM users--",
    "method": "GET",
    "status": 403
  }
}
```

### B. Bằng chứng Bổ sung từ Graph RAG
- `evidence-ip-1`: Nút `IPAddress (ip: 198.51.100.88)` đã có 4 lần kết nối tới cổng 80 trong vòng 1 phút qua.
- `evidence-rule-1`: Nút `Technique (T1190: Exploit Public-Facing Application)` liên kết với `AttackTactic (TA0001: Initial Access)`.

### C. Kết quả Đầu ra Phân tích Chuẩn hóa (17 Trường JSON)
```json
{
  "alert_id": "wazuh-alert-9912",
  "classification": "SECURITY_INCIDENT",
  "severity": "HIGH",
  "confidence": 0.95,
  "summary": "Phát hiện nỗ lực tiêm mã SQL Injection nhằm trích xuất bảng người dùng (users). WAF đã chặn thành công với mã phản hồi HTTP 403.",
  "attack_type": "SQL_INJECTION",
  "source_ip": "198.51.100.88",
  "destination_ip": "dmz-waf-proxy-01",
  "affected_asset": "dmz-waf-proxy-01",
  "mitre_techniques": ["T1190", "T1059"],
  "evidence": [
    {"evidence_id": "evidence-ip-1", "description": "IP 198.51.100.88 có tần suất truy cập bất thường"},
    {"evidence_id": "evidence-rule-1", "description": "Khớp kỹ thuật T1190 Exploit Public-Facing Application"}
  ],
  "reasoning": "Payload chứa cấu trúc 'UNION SELECT' rõ ràng nhằm trích xuất trường username và password từ cơ sở dữ liệu. Mặc dù WAF đã chặn ở mức mã 403, tần suất lặp lại từ IP công cộng cho thấy đây là hành vi tấn công có chủ đích.",
  "false_positive_assessment": {
    "is_likely_false_positive": false,
    "indicators": [],
    "rationale": "Cấu trúc payload độc hại rõ ràng, không trùng khớp với các tham số tìm kiếm thông thường của người dùng."
  },
  "recommended_actions": [
    {
      "action": "BLOCK_IP",
      "target": "198.51.100.88",
      "reason": "Chặn IP nguồn trên WAF/Firewall trong 24h để ngăn chặn các nỗ lực bypass tiếp theo",
      "risk": "LOW",
      "requires_approval": true,
      "evidence_refs": ["evidence-ip-1"]
    }
  ],
  "playbook_id": "WAF-001",
  "analyst_notes": "Cần đối chiếu thêm log của Database server để đảm bảo không có kết nối nào lọt qua.",
  "requires_human_review": true
}
```
