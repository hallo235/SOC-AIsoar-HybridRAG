# base_rag.py
# Base RAG: đọc sự kiện thô (ChromaDB + JSON file)
# Không đọc quan hệ đồ thị (Neo4j) — việc đó thuộc về graph_rag.py

import os
import json
from pathlib import Path
from dotenv import load_dotenv

from langchain_chroma import Chroma
from langchain_google_genai import (
    GoogleGenerativeAIEmbeddings,
    ChatGoogleGenerativeAI
)
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

load_dotenv()

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
DB_DIR = "./chroma_db"

# ============================================================
# LLM
# ============================================================

from soar.gemini_models import Workload, fallback_for, resolve as _resolve_model  # noqa: E402

_MODEL = _resolve_model(Workload.INVESTIGATION)
primary_llm = ChatGoogleGenerativeAI(
    model=_MODEL,
    temperature=0.1
)

fallback_llm = ChatGoogleGenerativeAI(
    model=fallback_for(_MODEL) or _MODEL,
    temperature=0.1
)

llm = primary_llm.with_fallbacks([fallback_llm])


# ============================================================
# Nguồn 1: ChromaDB
# ============================================================

def get_embeddings():
    """
    Khởi tạo embedding model.
    Sử dụng gemini-embedding-2 làm model chính,
    fallback sang gemini-embedding-001 nếu xảy ra lỗi.
    """
    try:
        return GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-2",
            google_api_key=GOOGLE_API_KEY
        )

    except Exception:
        return GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-001",
            google_api_key=GOOGLE_API_KEY
        )


def _query_chroma(question: str, k: int = 2) -> tuple[str, list]:
    """
    Tìm kiếm semantic trong ChromaDB.

    Parameters
    ----------
    question : str
        Câu hỏi của người dùng.

    k : int
        Số lượng document/chunk có độ tương đồng cao nhất
        được lấy từ ChromaDB.

        Base RAG sử dụng mặc định k = 2.

    Returns
    -------
    tuple[str, list]
        context_text: nội dung các document tìm được
        docs: danh sách Document
    """

    if not os.path.exists(DB_DIR):
        return "", []

    try:
        embeddings = get_embeddings()

        vectorstore = Chroma(
            persist_directory=DB_DIR,
            embedding_function=embeddings
        )

        # ====================================================
        # SEMANTIC RETRIEVAL - TOP 2
        # ====================================================

        retriever = vectorstore.as_retriever(
            search_kwargs={"k": k}
        )

        docs = retriever.invoke(question)

        # Ghép nội dung các chunk thành context
        context = "\n\n".join(
            doc.page_content
            for doc in docs
        )

        return context, docs

    except Exception as e:
        return f"[ChromaDB lỗi]: {e}", []


# ============================================================
# Nguồn 2: JSON file
# ============================================================

def _read_json_events(
    filepath: str,
    max_records: int = 200
) -> str:

    """
    Đọc file JSON/JSONL và trích xuất các sự kiện thô
    EventID 5156 và 5158.

    Không xử lý quan hệ giữa các node.
    """

    path = Path(filepath)

    if not path.exists():
        return f"[Không tìm thấy file: {filepath}]"

    events = []

    try:
        with open(path, "r", encoding="utf-8") as f:

            for i, raw in enumerate(f):

                if len(events) >= max_records:
                    break

                raw = raw.strip()

                if not raw:
                    continue

                try:
                    rec = json.loads(raw)

                except json.JSONDecodeError:
                    continue

                try:
                    eid = int(rec.get("EventID", 0))

                except (TypeError, ValueError):
                    continue

                hostname = rec.get(
                    "Hostname",
                    "?"
                )

                timestamp = rec.get(
                    "TimeCreated",
                    "?"
                )

                app = rec.get(
                    "Application",
                    "?"
                ).split("\\")[-1]

                pid = rec.get(
                    "ProcessID",
                    "?"
                )

                proto = rec.get(
                    "Protocol",
                    "?"
                )

                # ====================================================
                # EVENT 5156 - NETWORK CONNECTION
                # ====================================================

                if eid == 5156:

                    direction = (
                        "Outbound"
                        if rec.get("Direction") == "%%14593"
                        else "Inbound"
                    )

                    src = rec.get(
                        "SourceAddress",
                        "?"
                    )

                    dst = rec.get(
                        "DestAddress",
                        "?"
                    )

                    dport = rec.get(
                        "DestPort",
                        "?"
                    )

                    events.append(
                        f"[Event 5156 | {timestamp}] "
                        f"Host={hostname} | "
                        f"Process={app}(PID={pid}) | "
                        f"{src} --{direction}--> "
                        f"{dst}:{dport} | "
                        f"Protocol={proto}"
                    )

                # ====================================================
                # EVENT 5158 - PORT BIND
                # ====================================================

                elif eid == 5158:

                    src = rec.get(
                        "SourceAddress",
                        "?"
                    )

                    sport = rec.get(
                        "SourcePort",
                        "?"
                    )

                    events.append(
                        f"[Event 5158 | {timestamp}] "
                        f"Host={hostname} | "
                        f"Process={app}(PID={pid}) | "
                        f"Bind {src}:{sport} | "
                        f"Protocol={proto}"
                    )

    except Exception as e:

        return f"[Lỗi đọc file JSON]: {e}"

    if not events:

        return (
            "File JSON không chứa "
            "EventID 5156 hoặc 5158."
        )

    summary = (
        f"Tổng số sự kiện đọc được: "
        f"{len(events)}\n"
    )

    return summary + "\n".join(events)


# ============================================================
# HÀM CHÍNH - BASE RAG
# ============================================================

def query_base_rag(
    question: str,
    json_file_path: str | None = None,
) -> tuple[str, list]:

    """
    Base RAG đọc dữ liệu từ hai nguồn:

    1. ChromaDB:
       - Tài liệu lý thuyết ATTT
       - Semantic retrieval Top-2

    2. JSON file:
       - EventID 5156
       - EventID 5158

    Không truy vấn Neo4j.
    """

    # ========================================================
    # SOURCE 1: CHROMADB
    # ========================================================

    chroma_context, docs = _query_chroma(
        question,
        k=2
    )

    # ========================================================
    # SOURCE 2: JSON
    # ========================================================

    json_context = ""

    if json_file_path:

        json_context = _read_json_events(
            json_file_path
        )

    # ========================================================
    # PROMPT
    # ========================================================

    template = """
Bạn là một Chuyên gia An toàn thông tin
phân tích log mạng.

══════════════════════════════════════════
📄 SỰ KIỆN THÔ TỪ FILE LOG
(EventID 5156/5158):
══════════════════════════════════════════

{json_context}


══════════════════════════════════════════
📚 TÀI LIỆU LÝ THUYẾT ATTT
(Top-2 từ ChromaDB):
══════════════════════════════════════════

{chroma_context}


QUY TẮC TRẢ LỜI:

1. Dựa vào SỰ KIỆN THÔ để trả lời câu hỏi
   về dữ liệu log cụ thể.

2. Dùng TÀI LIỆU LÝ THUYẾT để giải thích
   ý nghĩa bảo mật nếu cần.

3. Liệt kê ĐẦY ĐỦ các sự kiện liên quan,
   không bỏ sót.

4. Nếu không có dữ liệu, nói rõ:
   "Không tìm thấy trong file log".

5. Không tự suy diễn dữ liệu log
   không xuất hiện trong context.


Câu hỏi:
{question}


Trả lời:
"""

    prompt = ChatPromptTemplate.from_template(
        template
    )

    chain = (
        prompt
        | llm
        | StrOutputParser()
    )

    try:

        answer = chain.invoke({
            "json_context":
                json_context
                or "Không có file JSON được cung cấp.",

            "chroma_context":
                chroma_context
                or "Không có tài liệu lý thuyết.",

            "question":
                question,
        })

    except Exception as e:

        answer = f"[LỖI BASE RAG]: {e}"

    return answer, docs


# ============================================================
# TEST
# ============================================================

if __name__ == "__main__":

    test_q = (
        "powershell.exe thực hiện "
        "những sự kiện gì?"
    )

    ans, docs = query_base_rag(
        test_q,
        json_file_path="data/test_sample_log.json"
    )

    print(ans)

    print("\n==============================")
    print("Số chunk được retrieve:", len(docs))
    print("==============================")