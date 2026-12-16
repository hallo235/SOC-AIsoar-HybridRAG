# graph_rag.py
"""
Graph RAG (Neo4j) + vector context cho chế độ hỏi đáp (Streamlit) và ContextEngine.

An toàn (xem soar/cypher_guard.py):
- Cypher do LLM sinh ra phải qua read-only guard, rồi được thực thi trong transaction READ.
- Khi Cypher lỗi/bị chặn: trả về rỗng + thông báo lỗi rõ ràng. KHÔNG fallback sang node ngẫu nhiên.
- LLM được khởi tạo lười (lazy) để import module không cần API key.
- Vector context giữ provenance (source, doc_id) cho từng chunk.
"""
import os
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple, cast

if TYPE_CHECKING:
    from typing import LiteralString  # Python >= 3.11; type checking only


from dotenv import load_dotenv
from pydantic import SecretStr
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

load_dotenv()

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
NEO4J_URI = os.getenv("NEO4J_URI") or ""
NEO4J_USER = os.getenv("NEO4J_USER") or os.getenv("NEO4J_USERNAME") or ""
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD") or ""
NEO4J_DATABASE = os.getenv("NEO4J_DATABASE") or None
DB_DIR = os.getenv("CHROMA_DB_DIR", "./chroma_db")
EMBEDDING_MODELS = list(dict.fromkeys(m for m in [os.getenv("EMBEDDING_MODEL"), "models/gemini-embedding-001"] if m))
CYPHER_TIMEOUT_S = 5.0

_llm = None


def get_llm():
    """Khởi tạo LLM khi cần (lazy)."""
    global _llm
    if _llm is None:
        from langchain_google_genai import ChatGoogleGenerativeAI
        from soar.gemini_models import Workload, fallback_for, resolve
        model = resolve(Workload.CYPHER)  # Cypher output is still validated read-only by soar/cypher_guard.py
        timeout = float(os.getenv("SOAR_GEMINI_CYPHER_TIMEOUT_SECONDS", "30") or 30)
        primary = ChatGoogleGenerativeAI(model=model, temperature=0.1, max_retries=1, timeout=timeout)
        fb = fallback_for(model, Workload.CYPHER)
        _llm = primary.with_fallbacks([ChatGoogleGenerativeAI(model=fb, temperature=0.1, max_retries=1, timeout=timeout)]) if fb else primary
    return _llm


def run_read_only_cypher(raw_cypher: str, params: Optional[Dict[str, Any]] = None) -> Tuple[str, List[str], Optional[str]]:
    """
    Kiểm tra và thực thi Cypher ở chế độ chỉ-đọc (guard tĩnh + READ transaction + timeout).
    `params` được truyền như tham số Cypher ($name) — KHÔNG bao giờ nối chuỗi dữ liệu vào câu truy vấn.
    Returns (cypher_đã_kiểm_tra, records_as_str, error_or_None).
    """
    # Import lười để tránh vòng import soar/__init__ -> context_engine -> graph_rag.
    from soar.cypher_guard import UnsafeCypherError, guard_cypher
    try:
        guarded = guard_cypher(raw_cypher)
    except UnsafeCypherError as exc:
        return raw_cypher, [], f"Cypher bị chặn bởi read-only guard: {exc}"
    if not all((NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD)):
        return guarded.query, [], "Neo4j chưa được cấu hình (NEO4J_URI/USER/PASSWORD)."

    from neo4j import GraphDatabase, Query
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    try:
        with driver.session(database=NEO4J_DATABASE, default_access_mode="READ") as session:
            def _work(tx):
                return [str(rec.data()) for rec in tx.run(Query(cast("LiteralString", guarded.query), timeout=CYPHER_TIMEOUT_S), **(params or {}))]
            return guarded.query, session.execute_read(_work), None
    except Exception as exc:
        return guarded.query, [], f"Lỗi thực thi Cypher (read-only): {type(exc).__name__}: {exc}"
    finally:
        driver.close()


# ── Truy vấn ngữ cảnh theo indicator bằng TEMPLATE tham số hóa (không dùng LLM) ─────────────────
# Dùng cho enrichment tự động của alert (ContextEngine): giá trị lấy từ alert (có thể do attacker kiểm soát) chỉ đi vào
# tham số $value, không bao giờ vào văn bản Cypher hay prompt LLM. Schema: xem cypher prompt bên dưới.
INDICATOR_QUERY_TEMPLATES: Dict[str, str] = {
    "ip": (
        "MATCH (ip:IPAddress {ip: $value})<-[:FROM_IP|TO_IP|ON_IP]-(e) "
        "OPTIONAL MATCH (p:Process)-[:TRIGGERED]->(e) "
        "OPTIONAL MATCH (h:Host)-[:RUNS]->(p) "
        "OPTIONAL MATCH (e)-[:TO_PORT|ON_PORT]->(pt:Port) "
        "RETURN labels(e)[0] AS event_type, e.timestamp AS timestamp, e.direction AS direction, "
        "p.name AS process, h.name AS host, pt.number AS port, e.source AS source LIMIT 20"
    ),
    "process": (
        "MATCH (p:Process {name: $value}) "
        "OPTIONAL MATCH (h:Host)-[:RUNS]->(p) "
        "OPTIONAL MATCH (p)-[:ASSOCIATED_WITH_ATTACK]->(t:Technique) "
        "RETURN p.name AS process, p.pid AS pid, p.path AS path, h.name AS host, "
        "collect(DISTINCT t.id) AS techniques, p.source AS source LIMIT 20"
    ),
}
_IP_VALUE_RE = __import__("re").compile(r"^[0-9A-Fa-f:.]{2,45}$")


def _valid_indicator(entity_type: str, value: str) -> bool:
    if not value or len(value) > 256 or any(ord(c) < 32 for c in value):
        return False
    if entity_type == "ip":
        return bool(_IP_VALUE_RE.match(value))
    return True


def query_indicator_context(entity_type: str, value: str) -> Tuple[str, str, List[str]]:
    """
    Tra ngữ cảnh đồ thị cho một indicator bằng template cố định + tham số. Không gọi LLM, không gọi embedding.
    Cùng dạng kết quả với query_graph_rag: (answer, cypher, graph_data). answer bắt đầu bằng "[LỖI" khi lỗi.
    """
    template = INDICATOR_QUERY_TEMPLATES.get(entity_type)
    if template is None:
        return f"Không có template truy vấn cho indicator '{entity_type}'.", "", []
    if not _valid_indicator(entity_type, str(value)):
        return f"Giá trị indicator '{entity_type}' không hợp lệ cho truy vấn; bỏ qua.", template, []
    query, rows, error = run_read_only_cypher(template, {"value": str(value)})
    if error:
        return f"[LỖI GRAPH RAG - truy vấn mẫu]: {error}", query, []
    return f"{len(rows)} bản ghi từ template '{entity_type}' (parameterized, read-only)", query, rows


def _generate_cypher(prompt_template: str, user_question: str) -> str:
    chain = ChatPromptTemplate.from_template(prompt_template) | get_llm() | StrOutputParser()
    return chain.invoke({"question": user_question}).strip()


def query_graph_database(user_question):
    cypher_prompt_template = """Bạn là một chuyên gia cơ sở dữ liệu Neo4j chuyên phân tích log an toàn thông tin.
    Nhiệm vụ của bạn là dịch câu hỏi của người dùng thành một câu truy vấn Cypher duy nhất dựa trên cấu trúc đồ thị (Schema) sau:

    Nodes và thuộc tính:
    - Host {{name, source}} (ví dụ: source = 'historical_dataset' hoặc tên file log như 'test_sample_log.json')
    - Process {{pid, path, name, source}}
    - IPAddress {{ip, source}}
    - Port {{number, protocol, source}}
    - NetworkConnection {{timestamp, event_id, direction, source}}
    - PortBind {{timestamp, event_id, source}}
    - Technique {{id, title, source}}

    Relationships:
    - (h:Host)-[:RUNS]->(p:Process)
    - (p:Process)-[:TRIGGERED]->(e:NetworkConnection)
    - (p:Process)-[:TRIGGERED]->(e:PortBind)
    - (p:Process)-[:ASSOCIATED_WITH_ATTACK]->(t:Technique)
    - (e:NetworkConnection)-[:FROM_IP]->(src:IPAddress)
    - (e:NetworkConnection)-[:TO_IP]->(dst:IPAddress)
    - (e:NetworkConnection)-[:TO_PORT]->(dst_port:Port)
    - (e:PortBind)-[:ON_IP]->(src_ip:IPAddress)
    - (e:PortBind)-[:ON_PORT]->(src_port:Port)

    QUY TẮC PHÂN TÁCH DỮ LIỆU BẮT BUỘC KHI DỊCH CYPHER:
    1. Thuộc tính `source` dùng để phân biệt nguồn log:
       - 'historical_dataset': Dữ liệu log lịch sử làm nền.
       - Tên file JSON (ví dụ: 'test_sample_log.json'): Dữ liệu người dùng vừa tải lên để điều tra.
    2. Khi người dùng hỏi về "file json vừa gửi", "file log mới tải lên", "dữ liệu vừa nạp":
       BẮT BUỘC phải lọc các Node theo điều kiện: `WHERE n.source <> 'historical_dataset'` hoặc `WHERE n.source = 'test_sample_log.json'`.
    3. Chỉ trả về duy nhất câu lệnh Cypher, không giải thích gì thêm, không bọc trong ký tự ```.

    Câu hỏi của người dùng: {question}

    Cypher Query:"""

    cypher_query = _generate_cypher(cypher_prompt_template, user_question)
    checked_query, graph_context, error = run_read_only_cypher(cypher_query)
    print(f"\n[*] Cypher Query (đã kiểm tra read-only): \n    {checked_query}")
    if error:
        return f"[LỖI GRAPH RAG]: {error}"
    return "\n".join(graph_context) if graph_context else "Không tìm thấy dữ liệu tương ứng trong Graph DB."


def query_vector_documents(user_question: str, k: int = 2) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Semantic retrieval trên ChromaDB, trả về từng chunk kèm provenance."""
    if not os.path.exists(DB_DIR):
        return [], "Chưa cấu hình cơ sở dữ liệu Vector (ChromaDB)."
    from langchain_chroma import Chroma
    from langchain_google_genai import GoogleGenerativeAIEmbeddings
    last_error = None
    for model in EMBEDDING_MODELS:
        try:
            embeddings = GoogleGenerativeAIEmbeddings(model=model, api_key=SecretStr(GOOGLE_API_KEY) if GOOGLE_API_KEY else None)
            store = Chroma(persist_directory=DB_DIR, embedding_function=embeddings)
            hits = store.similarity_search_with_score(user_question, k=k)
            return [
                {
                    "content": doc.page_content,
                    "source": (doc.metadata or {}).get("source", "unknown"),
                    "doc_id": getattr(doc, "id", None),
                    "metadata": dict(doc.metadata or {}),
                    "distance": float(score),
                    "embedding_model": model,
                }
                for doc, score in hits
            ], None
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
    return [], f"Lỗi kết nối Embedding: {last_error}"


def query_vector_database(user_question):
    docs, error = query_vector_documents(user_question)
    if error:
        return f"[CẢNH BÁO] {error}"
    return "\n\n".join(f"[source={d['source']} doc_id={d['doc_id']}]\n{d['content']}" for d in docs)


def hybrid_graph_rag_chatbot(question):
    print(f"\n[+] Đang xử lý câu hỏi: '{question}'")

    graph_context = query_graph_database(question)
    vector_context = query_vector_database(question)

    final_prompt_template = """Bạn là một Chuyên gia An toàn thông tin.
    Hãy dựa vào DỮ LIỆU ĐỒ THỊ (Graph Context) và TÀI LIỆU LÝ THUYẾT (Vector Context) dưới đây để trả lời TRỰC TIẾP, NGẮN GỌN và ĐÚNG TRỌNG TÂM câu hỏi của người dùng.

    DỮ LIỆU ĐỒ THỊ (Graph Context):
    {graph_context}

    TÀI LIỆU LÝ THUYẾT (Vector Context):
    {vector_context}

    Quy tắc trả lời:
    1. Trả lời thẳng vào câu hỏi, không chia nhỏ thành các mục báo cáo rườm rà trừ khi người dùng yêu cầu rõ ràng.
    2. Nêu cụ thể thông tin (tên tiến trình, PID, địa chỉ IP, cổng mạng, hoặc số lượng đếm được) dựa trên dữ liệu thực tế.

    Câu hỏi của người dùng: {question}

    Trả lời:"""

    prompt = ChatPromptTemplate.from_template(final_prompt_template)
    final_chain = prompt | get_llm() | StrOutputParser()

    return final_chain.invoke({
        "graph_context": graph_context,
        "vector_context": vector_context,
        "question": question
    })


def query_graph_rag(user_question: str) -> tuple[str, str, list[str]]:
    """
    Wrapper gọn cho UI/ContextEngine: thực thi Hybrid Graph RAG và trả về tuple.

    Returns
    -------
    (answer: str, cypher: str, graph_data: list[str])
    Khi lỗi: answer bắt đầu bằng "[LỖI" và graph_data rỗng (không có node thay thế).
    """
    cypher_prompt_template = """Bạn là một chuyên gia cơ sở dữ liệu Neo4j chuyên phân tích log an toàn thông tin.
    Nhiệm vụ của bạn là dịch câu hỏi của người dùng thành một câu truy vấn Cypher duy nhất dựa trên Schema sau:

    Nodes: Host{{name,source}}, Process{{pid,path,name,source}}, IPAddress{{ip,source}},
           Port{{number,protocol,source}}, NetworkConnection{{timestamp,event_id,direction,source}},
           PortBind{{timestamp,event_id,source}}, Technique{{id,title,source}}

    Relationships:
    - (h:Host)-[:RUNS]->(p:Process)
    - (p:Process)-[:TRIGGERED]->(e:NetworkConnection)
    - (p:Process)-[:TRIGGERED]->(e:PortBind)
    - (p:Process)-[:ASSOCIATED_WITH_ATTACK]->(t:Technique)
    - (e:NetworkConnection)-[:FROM_IP]->(src:IPAddress)
    - (e:NetworkConnection)-[:TO_IP]->(dst:IPAddress)
    - (e:NetworkConnection)-[:TO_PORT]->(dst_port:Port)
    - (e:PortBind)-[:ON_IP]->(src_ip:IPAddress)
    - (e:PortBind)-[:ON_PORT]->(src_port:Port)

    QUY TẮC BẮT BUỘC:
    1. `source` phân biệt nguồn: 'historical_dataset' = dữ liệu nền; tên file / 'user_upload' = log mới nạp.
    2. Khi hỏi về "file log mới", "vừa nạp", "vừa gửi": BẮT BUỘC WHERE n.source <> 'historical_dataset'.
    3. KHÔNG dùng [:ASSOCIATED_WITH_ATTACK] hay Technique nếu câu hỏi không đề cập rõ.
    4. Chỉ trả về duy nhất câu Cypher, không giải thích, không bọc trong ```.

    HƯỚNG DẪN KHI HỎI "ĐÁNG NGỜ" / "NGUY HIỂM" / "BẤT THƯỜNG":
    → Đánh giá dựa trên:
      a) Cổng nguy hiểm: 4444, 4445, 1337, 9999, 8080, 5555, 6666, 7777, 8888, 31337
      b) Process từ thư mục tạm: path chứa 'temp', 'tmp', 'appdata'
      c) Process đang bind port (PortBind) — dấu hiệu reverse shell / backdoor

    Ví dụ khi hỏi "IP nào đáng ngờ":
    MATCH (p:Process)-[:TRIGGERED]->(nc:NetworkConnection)-[:TO_PORT]->(pt:Port)
    WHERE pt.number IN ['4444','4445','1337','9999','8080','5555','6666','7777','8888','31337']
    AND p.source <> 'historical_dataset'
    MATCH (nc)-[:TO_IP]->(ip:IPAddress)
    RETURN DISTINCT ip.ip, p.name, pt.number ORDER BY pt.number

    Ví dụ khi hỏi "process nào đáng ngờ":
    MATCH (p:Process)-[:TRIGGERED]->(e)
    WHERE (toLower(p.path) CONTAINS 'temp' OR toLower(p.path) CONTAINS 'appdata')
    AND p.source <> 'historical_dataset'
    RETURN DISTINCT p.name, p.path, p.pid LIMIT 20

    Câu hỏi: {question}

    Cypher Query:"""

    try:
        cypher_query = _generate_cypher(cypher_prompt_template, user_question)
    except Exception as e:
        return f"[LỖI GRAPH RAG - sinh Cypher]: {e}", "", []

    cypher_query, graph_data, graph_error = run_read_only_cypher(cypher_query)
    if graph_error:
        # Không fallback sang node ngẫu nhiên: báo lỗi rõ để ContextEngine đánh dấu ERROR.
        return f"[LỖI GRAPH RAG - truy vấn đồ thị]: {graph_error}", cypher_query, []

    graph_context = "\n".join(graph_data) if graph_data else "Không tìm thấy dữ liệu tương ứng trong Graph DB."

    # --- 2. Lấy Vector context ---
    vector_context = query_vector_database(user_question)

    # --- 3. Tổng hợp câu trả lời ---
    final_template = """Bạn là một Chuyên gia An toàn thông tin.
    Hãy dựa vào DỮ LIỆU ĐỒ THỊ và TÀI LIỆU LÝ THUYẾT để trả lời TRỰC TIẾP và ĐÚNG TRỌNG TÂM.

    DỮ LIỆU ĐỒ THỊ (Graph Context):
    {graph_context}

    TÀI LIỆU LÝ THUYẾT (Vector Context):
    {vector_context}

    Quy tắc trả lời:
    1. Liệt kê ĐẦY ĐỦ tất cả IP, process, port có trong Graph Context — không được bỏ sót.
    2. Trả lời thẳng vào câu hỏi, không thêm mục báo cáo rườm rà trừ khi được yêu cầu.

    Câu hỏi: {question}

    Trả lời:"""

    try:
        final_prompt = ChatPromptTemplate.from_template(final_template)
        final_chain = final_prompt | get_llm() | StrOutputParser()
        answer = final_chain.invoke({
            "graph_context": graph_context,
            "vector_context": vector_context,
            "question": user_question,
        })
    except Exception as e:
        answer = f"[LỖI GRAPH RAG - tổng hợp]: {e}"

    return answer, cypher_query, graph_data


if __name__ == "__main__":
    print("--- CHƯƠNG TRÌNH DEMO HYBRID GRAPH RAG SẴN SÀNG ---")
    test_question = "Có bao nhiêu địa chỉ IP trong file log test_sample_log.json?"
    answer = hybrid_graph_rag_chatbot(test_question)
    print("\n================== KẾT QUẢ PHÂN TÍCH ==================")
    print(answer)
    print("=======================================================")
