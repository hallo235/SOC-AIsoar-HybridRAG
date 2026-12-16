# app.py
import streamlit as st
import os
import json
from pathlib import Path
from typing import TYPE_CHECKING, cast
from dotenv import load_dotenv
from pydantic import SecretStr
from neo4j import GraphDatabase
from langchain_chroma import Chroma
from langchain_google_genai import GoogleGenerativeAIEmbeddings, ChatGoogleGenerativeAI
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from base_rag import query_base_rag

if TYPE_CHECKING:
    from typing import LiteralString  # Python >= 3.11; type checking only

# Tải cấu hình bảo mật từ .env
load_dotenv()

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
NEO4J_URI = os.getenv("NEO4J_URI") or ""
NEO4J_USER = os.getenv("NEO4J_USER") or ""
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD") or ""
DB_DIR = "./chroma_db"

# Khởi tạo LLM với cơ chế tự phục hồi (Fallback)
from soar.gemini_models import Workload, fallback_for, resolve as _resolve_model  # noqa: E402

_MODEL = _resolve_model(Workload.INVESTIGATION)
primary_llm = ChatGoogleGenerativeAI(model=_MODEL, temperature=0.1)
fallback_llm_1 = ChatGoogleGenerativeAI(model=fallback_for(_MODEL) or _MODEL, temperature=0.1)
llm = primary_llm.with_fallbacks([fallback_llm_1])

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

MERGE (e:NetworkConnection {
    event_id: row.event_id,
    timestamp: row.timestamp,
    source: row.source
})
ON CREATE SET e.direction = row.direction
MERGE (p)-[:TRIGGERED]->(e)
MERGE (e)-[:FROM_IP]->(src_ip)
MERGE (e)-[:TO_IP]->(dst_ip)
MERGE (e)-[:TO_PORT]->(dst_port)
"""

CYPHER_5158 = """
UNWIND $batch AS row
MERGE (h:Host {name: row.hostname, source: row.source})
MERGE (p:Process {pid: row.pid, path: row.path, source: row.source})
  ON CREATE SET p.name = row.proc_name
MERGE (h)-[:RUNS]->(p)

MERGE (src_ip:IPAddress {ip: row.src_ip, source: row.source})
MERGE (src_port:Port {number: row.src_port, protocol: row.protocol, source: row.source})

MERGE (e:PortBind {
    event_id: row.event_id,
    timestamp: row.timestamp,
    source: row.source
})
MERGE (p)-[:TRIGGERED]->(e)
MERGE (e)-[:ON_IP]->(src_ip)
MERGE (e)-[:ON_PORT]->(src_port)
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
        return GoogleGenerativeAIEmbeddings(model="models/gemini-embedding-2", api_key=SecretStr(GOOGLE_API_KEY) if GOOGLE_API_KEY else None)
    except Exception:
        return GoogleGenerativeAIEmbeddings(model="models/gemini-embedding-001", api_key=SecretStr(GOOGLE_API_KEY) if GOOGLE_API_KEY else None)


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


def generate_cypher_query(question, uploaded_source: str = ""):
    # Xây source_hint riêng rồi nối chuỗi — tránh .format() parse {name,source} trong schema
    if uploaded_source:
        source_hint = (
            f"\n    FILE LOG ĐANG ĐIỀU TRA: '{uploaded_source}'\n"
            f"    - Hỏi về 'file vừa tải lên / log mới / vừa nạp' → WHERE n.source = '{uploaded_source}'\n"
            f"    - Hỏi chung không đề cập file → WHERE n.source <> 'historical_dataset'\n"
        )
    else:
        source_hint = ""

    # Dùng nối chuỗi để tránh .format() nhầm {name,source} trong schema
    cypher_prompt_template = (
        "Bạn là một chuyên gia Neo4j chuyên phân tích log an toàn thông tin.\n"
        "Dịch câu hỏi thành MỘT câu Cypher duy nhất dựa trên Schema:\n\n"
        "Nodes:\n"
        "- Host (name, source)\n"
        "- Process (pid, path, name, source)\n"
        "- IPAddress (ip, source)\n"
        "- Port (number, protocol, source)\n"
        "- NetworkConnection (timestamp, event_id, direction, source)\n"
        "- PortBind (timestamp, event_id, source)\n\n"
        "Relationships:\n"
        "- (h:Host)-[:RUNS]->(p:Process)\n"
        "- (p:Process)-[:TRIGGERED]->(e:NetworkConnection)\n"
        "- (p:Process)-[:TRIGGERED]->(e:PortBind)\n"
        "- (e:NetworkConnection)-[:FROM_IP]->(src:IPAddress)\n"
        "- (e:NetworkConnection)-[:TO_IP]->(dst:IPAddress)\n"
        "- (e:NetworkConnection)-[:TO_PORT]->(dst_port:Port)\n"
        "- (e:PortBind)-[:ON_IP]->(src_ip:IPAddress)\n"
        "- (e:PortBind)-[:ON_PORT]->(src_port:Port)\n"
        + source_hint +
        "\nQUY TẮC:\n"
        "1. KHÔNG dùng [:ASSOCIATED_WITH_ATTACK] hay Technique nếu không đề cập rõ.\n"
        "2. Chỉ trả về câu Cypher, không giải thích, không bọc trong ```.\n\n"
        "KHI HỎI 'ĐÁNG NGỜ' / 'NGUY HIỂM' / 'BẤT THƯỜNG':\n"
        "→ Cổng nguy hiểm: 4444, 4445, 1337, 9999, 8080, 5555, 6666, 7777, 8888, 31337\n"
        "→ Process từ thư mục tạm: path chứa 'temp', 'tmp', 'appdata'\n"
        "→ Process bind port (PortBind) = dấu hiệu reverse shell\n\n"
        "Ví dụ - 'IP đáng ngờ':\n"
        "MATCH (p:Process)-[:TRIGGERED]->(nc:NetworkConnection)-[:TO_PORT]->(pt:Port)\n"
        "WHERE pt.number IN ['4444','4445','1337','9999','8080','5555','6666','7777','8888','31337']\n"
        "AND p.source <> 'historical_dataset'\n"
        "MATCH (nc)-[:TO_IP]->(ip:IPAddress)\n"
        "RETURN DISTINCT ip.ip, p.name, pt.number ORDER BY pt.number\n\n"
        "Câu hỏi: {question}\n\n"
        "Cypher Query:"
    )

    prompt = ChatPromptTemplate.from_template(cypher_prompt_template)
    chain = prompt | llm | StrOutputParser()
    return chain.invoke({"question": question}).strip()


def query_graph_db(cypher_query, uploaded_source: str = ""):
    """
    Chạy Cypher và tự động đảm bảo kết quả từ data mới (không phải historical).
    Chiến lược:
      1. Chạy Cypher gốc do LLM sinh
      2. Nếu Cypher không có filter 'source' → chạy lại với WHERE source <> 'historical_dataset'
      3. Nếu kết quả lọc có data → dùng kết quả lọc (ưu tiên data mới)
    """
    import re

    def add_source_filter(cypher: str, condition: str) -> str:
        """Thêm điều kiện source vào Cypher bằng cách tìm biến node đầu tiên."""
        # Tìm tất cả biến node trong MATCH: (varname) hoặc (varname:Label)
        node_vars = re.findall(r'\((\w+)(?::\w+)?\)', cypher)
        # Loại bỏ biến rỗng và biến là keyword
        node_vars = [v for v in node_vars if v and v not in ('n', 'e', 'r')]
        var = node_vars[0] if node_vars else None
        if not var:
            return cypher  # không inject được, trả về nguyên gốc

        src_cond = f"{var}.source {condition}"
        if re.search(r'\bWHERE\b', cypher, re.IGNORECASE):
            return re.sub(r'\bWHERE\b', f'WHERE {src_cond} AND ', cypher, count=1, flags=re.IGNORECASE)
        else:
            return re.sub(r'\bRETURN\b', f'WHERE {src_cond}\nRETURN', cypher, count=1, flags=re.IGNORECASE)

    # Zero-Trust Cypher Guard: Strictly block any mutating or destructive Cypher statements
    forbidden_cypher = [r"\bcreate\b", r"\bmerge\b", r"\bdelete\b", r"\bdetach\b", r"\bset\b", r"\bremove\b", r"\bdrop\b", r"\balter\b", r"\bcall\s+dbms\b"]
    if any(re.search(pat, cypher_query, re.IGNORECASE) for pat in forbidden_cypher):
        st.warning("⚠️ Cypher Guard: Câu truy vấn chứa lệnh chỉnh sửa dữ liệu đồ thị bị cấm.")
        return []

    graph_context = []
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    try:
        with driver.session() as session:
            # Nếu LLM quên filter source → tự inject "source <> 'historical_dataset'"
            if "source" not in cypher_query.lower():
                filtered_cypher = add_source_filter(
                    cypher_query, "<> 'historical_dataset'"
                )
                try:
                    rows = [str(r.data()) for r in session.run(cast("LiteralString", filtered_cypher))]
                    if rows:
                        graph_context = rows
                        driver.close()
                        return graph_context
                except Exception:
                    pass  # fallback sang Cypher gốc

            # Cypher đã có source filter hoặc inject thất bại → chạy gốc
            graph_context = [str(r.data()) for r in session.run(cypher_query)]

    except Exception:
        try:
            with driver.session() as session:
                backup = session.run(
                    "MATCH (p:Process) WHERE p.source <> 'historical_dataset' "
                    "RETURN p.name AS process, p.pid AS pid LIMIT 10"
                )
                graph_context = [str(rec.data()) for rec in backup]
        except Exception:
            graph_context = []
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

st.set_page_config(page_title="SOC-AIsoar-HybridRAG", layout="wide", page_icon="🛡️")

st.title("🛡️ SOC-AIsoar-HybridRAG - Hệ Thống Điều Tra Sự Cố An Toàn Thông Tin")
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

    # Xóa chỉ dữ liệu người dùng upload (giữ lại historical)
    if st.button("🧹 Xóa log vừa upload (giữ dữ liệu lịch sử)"):
        try:
            uploaded_src = st.session_state.get("uploaded_source_name", "")
            driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
            with driver.session() as session:
                if uploaded_src:
                    # Xóa đúng file đang upload
                    deleted = session.run(
                        "MATCH (n) WHERE n.source = $src DETACH DELETE n RETURN count(n) AS cnt",
                        src=uploaded_src
                    ).single()
                    st.success(f"✅ Đã xóa dữ liệu nguồn '{uploaded_src}' khỏi Neo4j!")
                else:
                    # Xóa tất cả trừ historical_dataset
                    session.run(
                        "MATCH (n) WHERE n.source <> 'historical_dataset' DETACH DELETE n"
                    )
                    st.success("✅ Đã xóa toàn bộ log upload, giữ lại dữ liệu lịch sử!")
            driver.close()
            st.session_state.pop("uploaded_source_name", None)
            st.session_state.pop("uploaded_json_path", None)
        except Exception as ex:
            st.error(f"Lỗi xóa: {ex}")

    # Xóa toàn bộ (kể cả historical) — dùng khi muốn reset hoàn toàn
    with st.expander("⚠️ Xóa toàn bộ Neo4j (kể cả dữ liệu lịch sử)"):
        st.warning("Hành động này sẽ xóa **tất cả** dữ liệu trong Neo4j, bao gồm cả dữ liệu lịch sử nền!")
        if st.button("🗑️ Xóa tất cả"):
            try:
                driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
                with driver.session() as session:
                    session.run("MATCH (n) DETACH DELETE n")
                driver.close()
                st.success("Đã xóa toàn bộ Neo4j!")
                st.session_state.pop("uploaded_source_name", None)
                st.session_state.pop("uploaded_json_path", None)
            except Exception as ex:
                st.error(f"Lỗi reset: {ex}")

    st.markdown("---")

    rag_mode = st.radio(
        "🎯 Chọn chế độ truy vấn:",
        ("Base RAG (Vector + JSON)", "Hybrid Graph RAG (Cypher tự động)")
    )

    st.markdown("---")

    st.header("📥 Tải lên vết Log mới")
    uploaded_file = st.file_uploader(
        "Chọn tệp log JSON (WFP Network log) để nạp dữ liệu trực tiếp vào đồ thị:",
        type=["json"]
    )

    if uploaded_file is not None:
        # Lưu file ra disk để base_rag đọc trực tiếp
        tmp_dir = Path(".streamlit_uploads")
        tmp_dir.mkdir(exist_ok=True)
        saved_path = tmp_dir / uploaded_file.name
        with open(saved_path, "wb") as f:
            f.write(uploaded_file.getbuffer())
        st.session_state["uploaded_json_path"]   = str(saved_path)
        st.session_state["uploaded_source_name"] = uploaded_file.name  # dùng cho Graph RAG filter

        if st.button("🚀 Bắt đầu nạp dữ liệu lên Neo4j"):
            process_and_ingest_log(uploaded_file)

    st.markdown("---")
    st.info("**Mẹo hỏi thử:**\n- *Có bao nhiêu địa chỉ IP trong file JSON mà tôi vừa tải lên?*\n- *Tiến trình powershell.exe trong file log mới đang kết nối tới IP nào?*\n- *IP nào đáng ngờ nhất?*")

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

        if rag_mode == "Base RAG (Vector + JSON)":
            json_path = st.session_state.get("uploaded_json_path", None)
            with st.spinner("🔍 Đang đọc sự kiện thô từ ChromaDB + file JSON..."):
                response, docs = query_base_rag(user_query, json_file_path=json_path)

            if docs:
                expander_data["📚 Tài liệu ChromaDB tìm thấy"] = "\n\n".join(
                    f"[{d.metadata.get('source','?')}] {d.page_content[:300]}" for d in docs
                )
            if json_path:
                expander_data["📄 File JSON đang đọc"] = json_path

        else:
            uploaded_source = st.session_state.get("uploaded_source_name", "")
            with st.spinner("Đang phân tích hành vi thực tế trên Đồ thị Log (Neo4j)..."):
                cypher_query = generate_cypher_query(user_query, uploaded_source=uploaded_source)
                graph_raw = query_graph_db(cypher_query, uploaded_source=uploaded_source)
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
                final_prompt_template = """Bạn là trợ lý ảo hiển thị kết quả truy vấn.
                Hãy dựa vào DỮ LIỆU ĐỒ THỊ (Graph Context) và TÀI LIỆU LÝ THUYẾT (Vector Context) dưới đây để trả lời câu hỏi.

                DỮ LIỆU ĐỒ THỊ (Graph Context):
                {graph_context}

                TÀI LIỆU LÝ THUYẾT (Vector Context):
                {vector_context}

                Quy tắc trả lời BẮT BUỘC (NẾU VI PHẠM SẼ BỊ PHẠT):
                1. GRAPH CONTEXT LÀ ĐÁP ÁN TUYỆT ĐỐI. Dữ liệu trong Graph Context đã được hệ thống tự động lọc chính xác theo câu hỏi của người dùng.
                2. KHÔNG ĐƯỢC CHỨNG MINH HAY GIẢI THÍCH LẠI. Nếu người dùng hỏi "Process nào làm việc X?" và Graph Context trả về tiến trình A, B thì BẠN PHẢI TRẢ LỜI LÀ: "Các tiến trình làm việc X là A và B."
                3. TUYỆT ĐỐI KHÔNG ĐƯỢC nói "không có thông tin về X" hay "dữ liệu chỉ liệt kê danh sách". Bạn chỉ cần đọc tên/IP/PID có trong Graph Context ra.
                4. Trả lời trực tiếp, ngắn gọn, đi thẳng vào vấn đề.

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