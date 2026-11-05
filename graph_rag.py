# graph_rag.py
import os
from dotenv import load_dotenv
from neo4j import GraphDatabase
from langchain_chroma import Chroma
from langchain_google_genai import GoogleGenerativeAIEmbeddings, ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

load_dotenv()

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
NEO4J_URI = os.getenv("NEO4J_URI")
NEO4J_USER = os.getenv("NEO4J_USER")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")
DB_DIR = "./chroma_db"

primary_llm = ChatGoogleGenerativeAI(model=os.getenv("GEMINI_MODEL", "models/gemini-2.5-flash"), temperature=0.1, max_retries=1, timeout=5.0)
fallback_llm_1 = ChatGoogleGenerativeAI(model="models/gemini-2.5-flash", temperature=0.1, max_retries=1, timeout=5.0)
llm = primary_llm.with_fallbacks([fallback_llm_1])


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

    prompt = ChatPromptTemplate.from_template(cypher_prompt_template)
    chain = prompt | llm | StrOutputParser()

    cypher_query = chain.invoke({"question": user_question}).strip()
    print(f"\n[*] Cypher Query sinh bởi Gemini: \n    {cypher_query}")

    graph_context = []
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    try:
        with driver.session() as session:
            result = session.run(cypher_query)
            for record in result:
                graph_context.append(str(record.data()))
    except Exception as e:
        print(f"[!] Lỗi khi chạy Cypher trên Neo4j: {e}")
        with driver.session() as session:
            backup_result = session.run("MATCH (p:Process) RETURN p.name, p.pid LIMIT 5")
            graph_context = [str(rec.data()) for rec in backup_result]
    finally:
        driver.close()

    return "\n".join(graph_context) if graph_context else "Không tìm thấy dữ liệu tương ứng trong Graph DB."


def query_vector_database(user_question):
    if not os.path.exists(DB_DIR):
        return "Chưa cấu hình cơ sở dữ liệu Vector (ChromaDB)."

    try:
        embeddings = GoogleGenerativeAIEmbeddings(model="models/gemini-embedding-2", google_api_key=GOOGLE_API_KEY)
        vectorstore = Chroma(persist_directory=DB_DIR, embedding_function=embeddings)
        retriever = vectorstore.as_retriever(search_kwargs={"k": 2})
        docs = retriever.invoke(user_question)
        return "\n\n".join(doc.page_content for doc in docs)
    except Exception:
        try:
            embeddings = GoogleGenerativeAIEmbeddings(model="models/gemini-embedding-001", google_api_key=GOOGLE_API_KEY)
            vectorstore = Chroma(persist_directory=DB_DIR, embedding_function=embeddings)
            retriever = vectorstore.as_retriever(search_kwargs={"k": 2})
            docs = retriever.invoke(user_question)
            return "\n\n".join(doc.page_content for doc in docs)
        except Exception as fallback_error:
            return f"[CẢNH BÁO] Lỗi kết nối Embedding: {fallback_error}"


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
    final_chain = prompt | llm | StrOutputParser()

    return final_chain.invoke({
        "graph_context": graph_context,
        "vector_context": vector_context,
        "question": question
    })


def query_graph_rag(user_question: str) -> tuple[str, str, list[str]]:
    """
    Wrapper gọn cho UI: thực thi Hybrid Graph RAG và trả về tuple.

    Returns
    -------
    (answer: str, cypher: str, graph_data: list[str])
    """
    # --- 1. Sinh Cypher và truy vấn Neo4j ---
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
        cypher_prompt = ChatPromptTemplate.from_template(cypher_prompt_template)
        cypher_chain = cypher_prompt | llm | StrOutputParser()
        cypher_query = cypher_chain.invoke({"question": user_question}).strip()
    except Exception as e:
        return f"[LỖI GRAPH RAG - sinh Cypher]: {e}", "", []

    graph_data: list[str] = []
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    try:
        with driver.session() as session:
            result = session.run(cypher_query)
            for record in result:
                graph_data.append(str(record.data()))
    except Exception as e:
        try:
            with driver.session() as session:
                backup = session.run("MATCH (p:Process) RETURN p.name, p.pid LIMIT 5")
                graph_data = [str(rec.data()) for rec in backup]
        except Exception:
            graph_data = [f"[Lỗi Neo4j]: {e}"]
    finally:
        driver.close()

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
        final_chain = final_prompt | llm | StrOutputParser()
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