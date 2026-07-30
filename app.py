# app.py
import streamlit as st
import os
import json
from dotenv import load_dotenv
from neo4j import GraphDatabase
from langchain_chroma import Chroma
from langchain_google_genai import GoogleGenerativeAIEmbeddings, ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

# Tải cấu hình bảo mật từ .env
load_dotenv()

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
NEO4J_URI = os.getenv("NEO4J_URI")
NEO4J_USER = os.getenv("NEO4J_USER")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")
DB_DIR = "./chroma_db"

# Khởi tạo LLM với cơ chế tự phục hồi (Fallback)
primary_llm = ChatGoogleGenerativeAI(model="gemini-3.5-flash", temperature=0.1)
fallback_llm_1 = ChatGoogleGenerativeAI(model="gemini-2.5-flash", temperature=0.1)
fallback_llm_2 = ChatGoogleGenerativeAI(model="gemini-1.5-flash", temperature=0.1)
llm = primary_llm.with_fallbacks([fallback_llm_1, fallback_llm_2])

# ==========================================
# CẤU HÌNH CYPHER BATCHING CÓ GẮN THUỘC TÍNH SOURCE
# ==========================================
CYPHER_5156 = """
UNWIND $batch AS row
MERGE (h:Host {name: row.hostname, source: row.source})
MERGE (p:Process {pid: row.pid, path: row.path, source: row.source})
  ON CREATE SET p.name = row.proc_name
MERGE (h)-[:RUNS]->(p)

MERGE (src_ip:IPAddress {ip: row.src_ip, source: row.source})
MERGE (dst_ip:IPAddress {ip: row.dst_ip, source: row.source})
MERGE (dst_port:Port {number: row.dst_port, protocol: row.protocol, source: row.source})

CREATE (e:NetworkConnection {
    timestamp: row.timestamp,
    event_id: row.event_id,
    direction: row.direction,
    source: row.source
})
CREATE (p)-[:TRIGGERED]->(e)
CREATE (e)-[:FROM_IP]->(src_ip)
CREATE (e)-[:TO_IP]->(dst_ip)
CREATE (e)-[:TO_PORT]->(dst_port)
"""

CYPHER_5158 = """
UNWIND $batch AS row
MERGE (h:Host {name: row.hostname, source: row.source})
MERGE (p:Process {pid: row.pid, path: row.path, source: row.source})
  ON CREATE SET p.name = row.proc_name
MERGE (h)-[:RUNS]->(p)

MERGE (src_ip:IPAddress {ip: row.src_ip, source: row.source})
MERGE (src_port:Port {number: row.src_port, protocol: row.protocol, source: row.source})

CREATE (e:PortBind {
    timestamp: row.timestamp,
    event_id: row.event_id,
    source: row.source
})
CREATE (p)-[:TRIGGERED]->(e)
CREATE (e)-[:ON_IP]->(src_ip)
CREATE (e)-[:ON_PORT]->(src_port)
"""


def check_neo4j_connection():
    try:
        driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
        driver.verify_connectivity()
        driver.close()
        return True
    except Exception:
        return False


def get_embeddings():
    try:
        return GoogleGenerativeAIEmbeddings(model="text-embedding-004", google_api_key=GOOGLE_API_KEY)
    except Exception:
        return GoogleGenerativeAIEmbeddings(model="text-multilingual-embedding-002", google_api_key=GOOGLE_API_KEY)


def query_vector_db(question):
    if not os.path.exists(DB_DIR):
        return "Chưa cấu hình cơ sở dữ liệu Vector."
    try:
        embeddings = get_embeddings()
        vectorstore = Chroma(persist_directory=DB_DIR, embedding_function=embeddings)
        retriever = vectorstore.as_retriever(search_kwargs={"k": 2})
        docs = retriever.invoke(question)
        return [{"content": doc.page_content, "source": doc.metadata.get("source", "Unknown")} for doc in docs]
    except Exception as e:
        return f"Lỗi truy xuất Vector DB: {e}"


def generate_cypher_query(question):
    cypher_prompt_template = """Bạn là một chuyên gia cơ sở dữ liệu Neo4j chuyên phân tích log an toàn thông tin.
    Nhiệm vụ của bạn là dịch câu hỏi của người dùng thành một câu truy vấn Cypher duy nhất dựa trên cấu trúc đồ thị (Schema) sau:

    Nodes và thuộc tính:
    - Host {{name, source}} (ví dụ: source = 'historical_dataset' hoặc tên file log như 'test_sample_log.json' / 'user_upload')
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
       - Tên file JSON (ví dụ: 'test_sample_log.json') hoặc 'user_upload': Dữ liệu người dùng vừa tải lên để điều tra.
    2. Khi người dùng hỏi về "file json vừa gửi", "file log mới tải lên", "dữ liệu vừa nạp":
       BẮT BUỘC phải lọc các Node theo điều kiện: `WHERE n.source <> 'historical_dataset'` hoặc `WHERE n.source = 'user_upload'` (hoặc đúng tên file log nếu người dùng có đề cập).
    3. Chỉ trả về duy nhất câu lệnh Cypher, không giải thích gì thêm, không bọc trong ký tự ```.

    Câu hỏi của người dùng: {question}

    Cypher Query:"""

    prompt = ChatPromptTemplate.from_template(cypher_prompt_template)
    chain = prompt | llm | StrOutputParser()
    return chain.invoke({"question": question}).strip()


def query_graph_db(cypher_query):
    graph_context = []
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    try:
        with driver.session() as session:
            result = session.run(cypher_query)
            for record in result:
                graph_context.append(str(record.data()))
    except Exception:
        with driver.session() as session:
            backup = session.run("MATCH (p:Process) RETURN p.name, p.pid LIMIT 3")
            graph_context = [str(rec.data()) for rec in backup]
    finally:
        driver.close()
    return graph_context


def send_batch(driver, event_id, batch):
    query = CYPHER_5156 if event_id == 5156 else CYPHER_5158
    with driver.session() as session:
        session.run(query, batch=batch)


def process_and_ingest_log(uploaded_file):
    try:
        bytes_data = uploaded_file.getvalue()
        lines = bytes_data.decode("utf-8").splitlines()
        driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

        batch_5156 = []
        batch_5158 = []
        total_processed = 0
        MAX_LOGS = 10000
        BATCH_SIZE = 1000
        
        # Đánh nhãn source bằng chính tên file upload
        file_source = uploaded_file.name

        progress_bar = st.sidebar.progress(0)
        status_text = st.sidebar.empty()
        status_text.info("[*] Đang phân tích file log...")

        for idx, line in enumerate(lines):
            if total_processed >= MAX_LOGS:
                break
            line = line.strip()
            if not line:
                continue

            try:
                log_data = json.loads(line)
                event_id = int(log_data.get("EventID", 0))

                if event_id not in [5156, 5158]:
                    continue

                pid = log_data.get("ProcessID") or log_data.get("ProcessId") or "Unknown"
                app_path = log_data.get("Application", "Unknown")
                proc_name = app_path.split("\\")[-1] if app_path else "Unknown"

                common_data = {
                    "event_id": event_id,
                    "timestamp": log_data.get("TimeCreated"),
                    "hostname": log_data.get("Hostname", "Unknown"),
                    "pid": pid,
                    "path": app_path,
                    "proc_name": proc_name,
                    "protocol": log_data.get("Protocol", "Unknown"),
                    "src_ip": log_data.get("SourceAddress", "0.0.0.0"),
                    "source": file_source
                }

                if event_id == 5156:
                    common_data.update({
                        "dst_ip": log_data.get("DestAddress", "0.0.0.0"),
                        "dst_port": log_data.get("DestPort", "0"),
                        "direction": "Outbound" if log_data.get("Direction") == "%%14593" else "Inbound"
                    })
                    batch_5156.append(common_data)
                elif event_id == 5158:
                    common_data.update({
                        "src_port": log_data.get("SourcePort", "0")
                    })
                    batch_5158.append(common_data)

                total_processed += 1

                if len(batch_5156) >= BATCH_SIZE:
                    send_batch(driver, 5156, batch_5156)
                    batch_5156.clear()

                if len(batch_5158) >= BATCH_SIZE:
                    send_batch(driver, 5158, batch_5158)
                    batch_5158.clear()

                progress_percent = min(100, int((idx / len(lines)) * 100))
                progress_bar.progress(progress_percent)
                status_text.text(f"Đang nạp: {total_processed} dòng log...")

            except json.JSONDecodeError:
                continue

        if batch_5156:
            send_batch(driver, 5156, batch_5156)
        if batch_5158:
            send_batch(driver, 5158, batch_5158)

        driver.close()
        progress_bar.progress(100)
        status_text.success(f"🎉 Đã nạp thành công {total_processed} sự kiện (Nguồn: {file_source})!")
        st.balloons()

    except Exception as e:
        st.sidebar.error(f"Lỗi nạp log: {e}")


# ==========================================
# GIAO DIỆN WEB STREAMLIT UI
# ==========================================

st.set_page_config(page_title="SOC AI Assistant - Graph RAG", layout="wide", page_icon="🛡️")

st.title("🛡️ SOC AI Assistant - Hệ Thống Điều Tra Sự Cố An Toàn Thông Tin")
st.markdown("Hệ thống chatbot thông minh hỗ trợ điều tra vết log hệ thống kết hợp tri thức An toàn thông tin sử dụng kỹ thuật lai **Hybrid Graph RAG**.")

with st.sidebar:
    st.header("⚙️ Trạng thái hệ thống")

    if check_neo4j_connection():
        st.success("● Neo4j Cloud: Đã kết nối")
    else:
        st.error("● Neo4j Cloud: Mất kết nối")

    if os.path.exists(DB_DIR):
        st.success("● ChromaDB (Vector): Sẵn sàng")
    else:
        st.warning("● ChromaDB (Vector): Chưa khởi tạo")

    st.markdown("---")

    # Nút bấm tiện ích reset database nếu muốn
    if st.button("🧹 Reset/Xóa dữ liệu trên Neo4j"):
        try:
            driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
            with driver.session() as session:
                session.run("MATCH (n) DETACH DELETE n")
            driver.close()
            st.success("Đã dọn dẹp sạch sẽ Neo4j!")
        except Exception as ex:
            st.error(f"Lỗi reset: {ex}")

    st.markdown("---")

    rag_mode = st.radio(
        "🎯 Chọn chế độ truy vấn:",
        ("RAG Truyền thống (Chỉ Vector)", "Hybrid Graph RAG (Vector + Đồ thị)")
    )

    st.markdown("---")

    st.header("📥 Tải lên vết Log mới")
    uploaded_file = st.file_uploader(
        "Chọn tệp log JSON (WFP Network log) để nạp dữ liệu trực tiếp vào đồ thị:",
        type=["json"]
    )

    if uploaded_file is not None:
        if st.button("🚀 Bắt đầu nạp dữ liệu lên Neo4j"):
            process_and_ingest_log(uploaded_file)

    st.markdown("---")
    st.info("**Mẹo hỏi thử:**\n- *Có bao nhiêu địa chỉ IP trong file JSON mà tôi vừa tải lên?*\n- *Tiến trình powershell.exe trong file log mới đang kết nối tới IP nào?*")

if "messages" not in st.session_state:
    st.session_state.messages = []

for message in st.session_state.messages:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])
        if "expander_data" in message:
            for title, content in message["expander_data"].items():
                with st.expander(title):
                    st.code(content)

if user_query := st.chat_input("Nhập câu hỏi phân tích bảo mật tại đây..."):
    st.session_state.messages.append({"role": "user", "content": user_query})
    with st.chat_message("user"):
        st.markdown(user_query)

    with st.chat_message("assistant"):
        response_placeholder = st.empty()
        expander_data = {}

        if rag_mode == "RAG Truyền thống (Chỉ Vector)":
            with st.spinner("Đang tìm kiếm tài liệu hướng dẫn lý thuyết..."):
                vector_results = query_vector_db(user_query)
                if isinstance(vector_results, list):
                    vector_context = "\n\n".join([doc["content"] for doc in vector_results])
                    expander_data["📚 Tri thức lý thuyết tìm thấy (ChromaDB)"] = vector_context
                else:
                    vector_context = vector_results

                rag_prompt_template = """Bạn là một trợ lý AI chuyên nghiệp về an toàn thông tin.
                Hãy trả lời TRỰC TIẾP và NGẮN GỌN câu hỏi của người dùng dựa trên tài liệu lý thuyết dưới đây.

                Ngữ cảnh tài liệu:
                {context}

                Câu hỏi: {question}

                Trả lời:"""

                prompt = ChatPromptTemplate.from_template(rag_prompt_template)
                chain = prompt | llm | StrOutputParser()
                response = chain.invoke({"context": vector_context, "question": user_query})

        else:
            with st.spinner("Đang phân tích hành vi thực tế trên Đồ thị Log (Neo4j)..."):
                cypher_query = generate_cypher_query(user_query)
                graph_raw = query_graph_db(cypher_query)
                graph_context = "\n".join(graph_raw) if graph_raw else "Không tìm thấy vết log tương ứng trên đồ thị."

                expander_data["💻 Câu lệnh Cypher được sinh tự động"] = cypher_query
                expander_data["📊 Dữ liệu thô phản hồi từ Neo4j AuraDB"] = graph_context

            with st.spinner("Đang đối chiếu tài liệu tri thức ATTT (ChromaDB)..."):
                vector_results = query_vector_db(user_query)
                if isinstance(vector_results, list):
                    vector_context = "\n\n".join([doc["content"] for doc in vector_results])
                    expander_data["📚 Tri thức lý thuyết tìm thấy (ChromaDB)"] = vector_context
                else:
                    vector_context = vector_results

            with st.spinner("Gemini đang tổng hợp câu trả lời..."):
                final_prompt_template = """Bạn là một Chuyên gia An toàn thông tin.
                Hãy dựa vào DỮ LIỆU ĐỒ THỊ (Graph Context) và TÀI LIỆU LÝ THUYẾT (Vector Context) dưới đây để trả lời TRỰC TIẾP, NGẮN GỌN và ĐÚNG TRỌNG TÂM câu hỏi của người dùng.

                DỮ LIỆU ĐỒ THỊ (Graph Context):
                {graph_context}

                TÀI LIỆU LÝ THUYẾT (Vector Context):
                {vector_context}

                Quy tắc trả lời:
                1. Trả lời thẳng vào câu hỏi, không tự tiện vẽ ra báo cáo 4 mục rườm rà (như Đánh giá nguy hiểm, Lý thuyết, Khuyến nghị) trừ khi người dùng yêu cầu.
                2. Nêu chính xác tên tiến trình, PID, địa chỉ IP, cổng mạng hoặc số lượng đếm được dựa trên dữ liệu thực tế thu được.

                Câu hỏi từ người dùng: {question}

                Trả lời:"""

                prompt = ChatPromptTemplate.from_template(final_prompt_template)
                chain = prompt | llm | StrOutputParser()

                response = chain.invoke({
                    "graph_context": graph_context,
                    "vector_context": vector_context,
                    "question": user_query
                })

        response_placeholder.markdown(response)

        for title, content in expander_data.items():
            with st.expander(title):
                st.code(content)

        st.session_state.messages.append({
            "role": "assistant",
            "content": response,
            "expander_data": expander_data
        })