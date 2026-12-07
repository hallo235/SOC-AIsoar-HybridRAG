# ingest_log_chroma.py
"""
Đọc file JSONL/JSON log (WFP Network log), chuyển thành Document,
và nạp vào ChromaDB để phục vụ Vector RAG.
"""

import json
import os
from pathlib import Path
from dotenv import load_dotenv
from pydantic import SecretStr
from langchain_core.documents import Document
from langchain_chroma import Chroma
from langchain_google_genai import GoogleGenerativeAIEmbeddings

load_dotenv()

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")
DB_DIR = "./chroma_db"


def get_embeddings():
    """Khởi tạo Embedding với cơ chế dự phòng an toàn."""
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


def _log_record_to_text(record: dict) -> str:
    """Chuyển một bản ghi log JSON thành chuỗi văn bản mô tả."""
    event_id = record.get("EventID", "?")
    hostname = record.get("Hostname", "Unknown")
    timestamp = record.get("TimeCreated", "?")
    app = record.get("Application", "?")
    src = record.get("SourceAddress", "?")
    src_port = record.get("SourcePort", "?")
    dst = record.get("DestAddress", "?")
    dst_port = record.get("DestPort", "?")
    protocol = record.get("Protocol", "?")
    direction_raw = record.get("Direction", "?")
    direction = "Outbound" if direction_raw == "%%14593" else "Inbound"

    if int(event_id) == 5156:
        return (
            f"[EventID={event_id}] [{timestamp}] Host={hostname} | "
            f"App={app} | {src}:{src_port} --({direction})--> {dst}:{dst_port} | Protocol={protocol}"
        )
    elif int(event_id) == 5158:
        return (
            f"[EventID={event_id}] [{timestamp}] Host={hostname} | "
            f"App={app} | Bind {src}:{src_port} | Protocol={protocol}"
        )
    else:
        # Sự kiện không xác định — serialize toàn bộ
        return json.dumps(record, ensure_ascii=False)


def ingest_json_to_chroma(
    filepath: str,
    source_name: str | None = None,
    batch_size: int = 200,
    max_records: int = 5000,
) -> int:
    """
    Đọc file JSONL/JSON log và nạp vào ChromaDB.

    Parameters
    ----------
    filepath   : Đường dẫn đến file log (.json / .jsonl).
    source_name: Nhãn nguồn lưu vào metadata (mặc định = tên file).
    batch_size : Số Document nạp mỗi lần vào Chroma.
    max_records: Giới hạn tổng số bản ghi xử lý.

    Returns
    -------
    Số lượng Document đã nạp thành công.
    """
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Không tìm thấy file: {filepath}")

    source = source_name or path.name
    embeddings = get_embeddings()
    vectorstore = Chroma(persist_directory=DB_DIR, embedding_function=embeddings)

    documents: list[Document] = []
    total_ingested = 0
    skipped = 0

    with open(path, "r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            if total_ingested + len(documents) >= max_records:
                break

            raw_line = raw_line.strip()
            if not raw_line:
                continue

            try:
                record = json.loads(raw_line)
            except json.JSONDecodeError:
                skipped += 1
                continue

            # Lọc chỉ lấy event 5156 và 5158
            event_id = record.get("EventID")
            try:
                event_id = int(event_id)
            except (TypeError, ValueError):
                skipped += 1
                continue

            if event_id not in (5156, 5158):
                skipped += 1
                continue

            text = _log_record_to_text(record)
            doc = Document(
                page_content=text,
                metadata={
                    "source": source,
                    "event_id": event_id,
                    "hostname": record.get("Hostname", "Unknown"),
                    "timestamp": record.get("TimeCreated", ""),
                    "line": line_no,
                },
            )
            documents.append(doc)

            # Nạp theo batch
            if len(documents) >= batch_size:
                vectorstore.add_documents(documents)
                total_ingested += len(documents)
                print(f"  [chroma] Đã nạp {total_ingested} documents...")
                documents.clear()

    # Nạp phần còn lại
    if documents:
        vectorstore.add_documents(documents)
        total_ingested += len(documents)

    print(f"[chroma] Hoàn tất: {total_ingested} documents từ '{source}' (bỏ qua {skipped} dòng).")
    return total_ingested


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Dùng: python ingest_log_chroma.py <path_to_log.json> [source_name]")
        sys.exit(1)

    fp = sys.argv[1]
    src = sys.argv[2] if len(sys.argv) > 2 else None
    count = ingest_json_to_chroma(fp, source_name=src)
    print(f"Kết quả: {count} documents đã được nạp vào ChromaDB.")