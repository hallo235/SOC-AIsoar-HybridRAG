# base_rag.py
# Base RAG: đọc sự kiện thô (ChromaDB + JSON file)
# Không đọc quan hệ đồ thị (Neo4j) — việc đó thuộc về graph_rag.py

import os
import json
import logging
from pathlib import Path
from typing import Any, cast

from dotenv import load_dotenv
from pydantic import SecretStr

from langchain_chroma import Chroma
from langchain_core.documents import Document
from langchain_core.language_models import BaseChatModel
from langchain_core.runnables import Runnable
from langchain_google_genai import (
    GoogleGenerativeAIEmbeddings,
    ChatGoogleGenerativeAI
)
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser

from soar.gemini_models import Workload, fallback_for, resolve as _resolve_model

load_dotenv()

logger = logging.getLogger(__name__)

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
# HEALTH-01: cùng biến môi trường với graph_rag.py, để test/demo trỏ được sang thư mục cô lập (mặc định giữ nguyên).
DB_DIR = os.getenv("CHROMA_DB_DIR", "./chroma_db")

# ============================================================
# LLM
# ============================================================

_llm: Runnable[Any, Any] | None = None


def get_llm() -> Runnable[Any, Any]:
    """Khởi tạo LLM khi cần (lazy).

    HEALTH-01: ChatGoogleGenerativeAI ném ValidationError khi thiếu GOOGLE_API_KEY. Trước đây LLM được tạo ở cấp
    module nên `import base_rag` (và app.py) hỏng ngay khi chưa có key; nay lỗi chỉ xảy ra trong query_base_rag và
    được trả về như mọi lỗi Base RAG khác.
    """
    global _llm
    if _llm is None:
        model = _resolve_model(Workload.INVESTIGATION)
        primary: BaseChatModel = ChatGoogleGenerativeAI(model=model, temperature=0.1)
        fallback: BaseChatModel = ChatGoogleGenerativeAI(model=fallback_for(model) or model, temperature=0.1)
        _llm = primary.with_fallbacks([fallback])
    return _llm


# ============================================================
# Nguồn 1: ChromaDB
# ============================================================

def get_embeddings() -> GoogleGenerativeAIEmbeddings:
    """
    Khởi tạo embedding model.
    Sử dụng gemini-embedding-2 làm model chính,
    fallback sang gemini-embedding-001 nếu việc khởi tạo lỗi.

    Lưu ý: hàm khởi tạo không gọi API, nên model không tồn tại chỉ lộ ra khi truy vấn
    (lỗi đó được _query_chroma bắt). Model ở đây phải trùng model đã dùng khi ingest
    (scripts/ingest_knowledge.py dùng gemini-embedding-2).
    """
    # `api_key` là alias công khai của trường google_api_key (cùng giá trị khi chạy, đúng kiểu với Pylance).
    try:
        return GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-2",
            api_key=SecretStr(GOOGLE_API_KEY) if GOOGLE_API_KEY else None
        )

    except Exception:
        return GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-001",
            api_key=SecretStr(GOOGLE_API_KEY) if GOOGLE_API_KEY else None
        )


def _query_chroma(question: str, k: int = 2) -> tuple[str, list[Document]]:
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
    tuple[str, list[Document]]
        context_text: nội dung các document tìm được ("" khi không có DB hoặc truy vấn lỗi)
        docs: danh sách Document
    """

    if not os.path.isdir(DB_DIR):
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
        # HEALTH-01: không đưa chuỗi lỗi vào prompt như thể đó là "tài liệu lý thuyết" (grounding);
        # ghi log và để prompt nói rõ "Không có tài liệu lý thuyết."
        logger.warning("Base RAG: truy vấn ChromaDB thất bại: %s: %s", type(e).__name__, e)
        return "", []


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

    events: list[str] = []

    try:
        with open(path, "r", encoding="utf-8") as f:

            for raw in f:

                if len(events) >= max_records:
                    break

                raw = raw.strip()

                if not raw:
                    continue

                try:
                    parsed: Any = json.loads(raw)

                except json.JSONDecodeError:
                    continue

                # HEALTH-01: một dòng JSON hợp lệ nhưng không phải object (vd. mảng, số) trước đây làm
                # rec.get(...) ném AttributeError và hủy việc đọc CẢ file; nay chỉ bỏ qua dòng đó.
                if not isinstance(parsed, dict):
                    continue
                rec = cast(dict[str, Any], parsed)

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

                # HEALTH-01: "Application": null (hoặc không phải chuỗi) trước đây ném AttributeError
                # và hủy việc đọc cả file.
                app = str(
                    rec.get("Application") or "?"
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
) -> tuple[str, list[Document]]:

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

    try:

        chain = (
            prompt
            | get_llm()
            | StrOutputParser()
        )

        answer: str = chain.invoke({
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