# Knowledge Base Sources — trạng thái thực tế

> Kiểm kê read-only ngày 2026-11-06. Không có dữ liệu nào được tải mới hoặc ghi vào DB trong phiên này.

## 1. Nguồn đang được hệ thống sử dụng

| Nguồn | Vị trí | Số lượng | knowledge_class | Provenance có sẵn | Ghi chú |
|---|---|---|---|---|---|
| WAF Playbook Library | `playbooks/waf/waf_001..010*.yaml` + `manifest.yaml` (v2.0) | 10 playbook, chunk theo section | `curated_knowledge` | path, sha256 file, version manifest, doc_id, chunk_id | Tự biên soạn trong dự án (license: project-internal). Có `trigger_conditions.rule_ids` gồm cả CRS rule id |
| ChromaDB collection `langchain` | `chroma_db/chroma.sqlite3` | 24 chunk, embedding 3072-d | `unverified_knowledge` | chỉ `source` | 5 nguồn: mitre_attack_techniques (8), soc_analysis_guide (5), wfp_events_guide (5), windows_security_events (4), network_forensics (2). **Thiếu** URL, version, license, ngày, sha256 → chưa được coi là tri thức chuẩn. Nội dung thiên về Windows/WFP, gần như không liên quan WAF |
| Mapping MITRE tĩnh | `soar/knowledge_retriever.py:WAF_ATTACK_MITRE_MAPPING` | 11 lớp tấn công | `curated_static_mapping` | ghi `provenance` trong metadata evidence | ID ATT&CK Enterprise chuẩn (T1190, T1059.007, T1083, T1595, T1499, T1505.003, T1110.003, T1027, ...) |
| Neo4j graph | `NEO4J_URI` trong `.env` | chưa kiểm tra | `curated_knowledge` (khi live) | — | Live bị tắt; không truy vấn trong phiên này |
| Dữ liệu vận hành | `datatest.zip` (8 alert lab), `data/recommendations.db` (11 bản ghi), `data/Security-Datasets/` (596 MB, OTRF) | — | `operational_log` | — | **Không** được dùng làm tri thức. `datatest.zip` README được dùng làm nhãn chuẩn cho test |

## 2. Phân biệt operational log và curated knowledge

- Evidence từ alert: `origin=alert_log`, `knowledge_class=operational_log`.
- Hybrid RAG chỉ coi recommendation có "tri thức hỗ trợ" khi có ít nhất một evidence `knowledge_class ≠ operational_log`; nếu chỉ có log → `DEGRADED`.
- Pipeline `data/knowledge_sources/` (soc_knowledge dry-run/mock import) đã có sẵn từ trước và **chặn** đưa log vận hành vào KB (xem `data/knowledge_sources/README.md`).

## 3. Nguồn đề xuất bổ sung (chưa thực hiện — cần duyệt license/phiên bản)

Theo `soc_knowledge/catalog.py`, đã có spec cho: MITRE ATT&CK Enterprise STIX, SigmaHQ (DRL-1.1), NVD CVE API 2.0, CISA KEV (CC0-1.0).
Liên quan trực tiếp nhất tới phạm vi phát hiện thực tế (ModSecurity + CRS trên DVWA):

1. **OWASP CRS** (Apache-2.0) — file rule `REQUEST-9xx-*.conf` của đúng phiên bản CRS đang chạy trên WAF lab → map `modsec_id` → mô tả rule, paranoia level. Ưu tiên cao nhất.
2. **MITRE ATT&CK Enterprise STIX** (bản pin version) — thay mapping tĩnh bằng dữ liệu có version.
3. **Wazuh ruleset** (GPLv2) — `0245-web_rules.xml`, `0250-apache_rules.xml` để xác thực ý nghĩa rule 31xxx/30xxx (hiện test/simulator dùng 30101/31109 làm "brute force" **chưa được xác minh** với ruleset chính thức).
4. CISA KEV / NVD — chỉ khi alert có dấu hiệu khai thác CVE cụ thể.

Mỗi nguồn mới cần: source URL, version/commit, license, ngày phát hành, thời điểm ingest, sha256, doc_id/chunk_id — theo `docs/knowledge-base-schema.md`.
