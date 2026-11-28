# 🕸️ KIẾN TRÚC HYBRID RAG & FUSION (HYBRID RAG ARCHITECTURE)
## Dự án: SOC – AI-SOAR-HybridRAG
**Kiến trúc**: Graph-grounded Vector-enriched Context Retrieval Subsystem

---

## 1. NGUYÊN LÝ HOẠT ĐỘNG CỦA HYBRID RAG

Hệ thống kết hợp hai phương thức truy xuất tri thức bổ trợ nhau để neo giữ ngữ cảnh và triệt tiêu hiện tượng ảo giác của mô hình ngôn ngữ lớn (LLM):

1. **Graph RAG (Đồ thị Tri thức mạng Neo4j)**:
   * **Bản chất**: Truy xuất cấu trúc quan hệ tất định dựa trên mạng máy tính thực tế.
   * **Mô hình thực thể (Graph Schema)**:
     * `(Host)-[:RUNS]->(Process)`
     * `(Process)-[:TRIGGERED]->(NetworkConnection)`
     * `(NetworkConnection)-[:FROM_IP]->(IPAddress)`
     * `(NetworkConnection)-[:TO_IP]->(IPAddress)`
     * `(Process)-[:BINDS_TO]->(PortBind)-[:ON_PORT]->(Port)`
     * `(Alert)-[:MAPS_TO]->(Technique)`
   * **Phương thức truy vấn**: Sinh câu lệnh truy vấn Cypher thông qua template và ràng buộc tham số an toàn (Parameter Sanitization) chống Cypher Injection.
2. **Vector RAG (Không gian Ngữ nghĩa ChromaDB)**:
   * **Bản chất**: Truy xuất tài liệu tri thức phi cấu trúc theo độ tương đồng ngữ nghĩa cosine.
   * **Nội dung nhúng (Embeddings)**: 104 kịch bản Atomic Red Team, tài liệu kỹ thuật MITRE ATT&CK Enterprise Matrix, hướng dẫn phòng chống OWASP CRS ModSecurity, và các quy tắc Sigma.
3. **Context Fusion & Provenance Tracking**:
   * Hợp nhất bằng chứng từ Đồ thị và Vector thành danh sách `evidence` có nguồn gốc xuất xứ rõ ràng (`source`: `neo4j_live`, `chroma_vector`, hoặc `local_kb_fallback`).
   * Gắn nhãn chứng cứ xác thực (Citations) để AI Analyst trích dẫn chính xác, tuyệt đối không bịa đặt số liệu khi đồ thị không có dữ liệu.

```mermaid
flowchart TD
    QUERY["Alert Telemetry / User Investigation Question"]

    subgraph DUAL_RETRIEVAL["Cơ chế Truy xuất Kép (Dual Retrieval)"]
        GRAPH_Q["Cypher Query Generator"]
        VEC_Q["Semantic Vector Query"]
    end

    subgraph STORES["Kho Lưu Trữ"]
        NEO4J[("Neo4j Bolt :7687\nTopology Knowledge Graph")]
        CHROMA[("ChromaDB Local\nSemantic Vector Store")]
    end

    subgraph FUSION_LAYER["Context Fusion & Provenance"]
        MERGE["Cross-Context Synthesizer"]
        PROV["Provenance Tracker (Evidence ID & Source Tag)"]
    end

    subgraph OUTPUT["Đầu ra Ngữ cảnh"]
        CTX["Fused Security Context"]
        FALLBACK["Local KB Fallback\n(Khi Offline)"]
    end

    QUERY --> GRAPH_Q
    QUERY --> VEC_Q
    GRAPH_Q --> NEO4J
    VEC_Q --> CHROMA
    NEO4J --> MERGE
    CHROMA --> MERGE
    MERGE --> PROV --> CTX
    NEO4J -.->|Khi Mất Kết Nối| FALLBACK
    CHROMA -.->|Khi Mất Kết Nối| FALLBACK
    FALLBACK --> PROV
```
