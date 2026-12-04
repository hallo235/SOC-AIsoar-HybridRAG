"""
soar/cypher_guard.py
Kiểm soát an toàn cho Cypher do LLM sinh ra (Graph RAG).

Lớp bảo vệ 1 (tĩnh): chỉ cho phép một câu truy vấn đọc duy nhất — chặn mọi mệnh đề ghi/xóa,
thủ tục (CALL/apoc/dbms), LOAD CSV, nhiều statement; bắt buộc RETURN; tự thêm LIMIT.
Lớp bảo vệ 2 (runtime, xem graph_rag.py): thực thi trong transaction READ (`execute_read`),
Neo4j sẽ từ chối mọi thao tác ghi kể cả khi lớp 1 bị vượt qua.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

DEFAULT_MAX_LIMIT = 50

FORBIDDEN_PATTERNS = [
    r"\bCREATE\b", r"\bMERGE\b", r"\bDELETE\b", r"\bDETACH\b", r"\bSET\b", r"\bREMOVE\b",
    r"\bDROP\b", r"\bLOAD\s+CSV\b", r"\bCALL\b", r"\bFOREACH\b", r"\bGRANT\b", r"\bREVOKE\b",
    r"\bDENY\b", r"\bALTER\b", r"\bRENAME\b", r"\bSTART\s+DATABASE\b", r"\bSTOP\s+DATABASE\b",
    r"\bUSE\b", r"\bapoc\.", r"\bdbms\.", r"\bdb\.(create|index|drop)", r"\bPERIODIC\s+COMMIT\b",
    r"\bIN\s+TRANSACTIONS\b",
]
ALLOWED_START = re.compile(r"^\s*(OPTIONAL\s+MATCH|MATCH|WITH|UNWIND|RETURN)\b", re.IGNORECASE)


class UnsafeCypherError(ValueError):
    """Cypher bị từ chối bởi read-only guard."""


@dataclass
class GuardedCypher:
    query: str
    limit_appended: bool


def _strip_literals_and_comments(query: str) -> str:
    q = re.sub(r"/\*.*?\*/", " ", query, flags=re.DOTALL)
    q = re.sub(r"//[^\n]*", " ", q)
    q = re.sub(r"'(?:\\.|[^'\\])*'", "''", q)
    q = re.sub(r'"(?:\\.|[^"\\])*"', '""', q)
    q = re.sub(r"`[^`]*`", "``", q)
    return q


def clean_llm_cypher(raw: str) -> str:
    text = (raw or "").strip()
    fence = re.search(r"```(?:cypher)?\s*(.*?)```", text, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        text = fence.group(1).strip()
    if text.lower().startswith("cypher"):
        text = text[6:].strip()
    return text.rstrip().rstrip(";").strip()


def guard_cypher(raw: str, *, max_limit: int = DEFAULT_MAX_LIMIT) -> GuardedCypher:
    query = clean_llm_cypher(raw)
    if not query:
        raise UnsafeCypherError("Cypher rỗng.")
    scan = _strip_literals_and_comments(query)
    if ";" in scan:
        raise UnsafeCypherError("Không cho phép nhiều câu lệnh Cypher.")
    if not ALLOWED_START.match(scan):
        raise UnsafeCypherError("Cypher phải bắt đầu bằng MATCH/OPTIONAL MATCH/WITH/UNWIND/RETURN.")
    for pattern in FORBIDDEN_PATTERNS:
        m = re.search(pattern, scan, flags=re.IGNORECASE)
        if m:
            raise UnsafeCypherError(f"Mệnh đề bị cấm trong chế độ read-only: '{m.group(0).strip()}'.")
    if not re.search(r"\bRETURN\b", scan, flags=re.IGNORECASE):
        raise UnsafeCypherError("Cypher phải có RETURN.")

    limit_match = re.search(r"\bLIMIT\s+(\d+)\s*$", scan, flags=re.IGNORECASE)
    appended = False
    if limit_match:
        if int(limit_match.group(1)) > max_limit:
            query = re.sub(r"\bLIMIT\s+\d+\s*$", f"LIMIT {max_limit}", query, flags=re.IGNORECASE)
    else:
        query = f"{query} LIMIT {max_limit}"
        appended = True
    return GuardedCypher(query=query, limit_appended=appended)


def is_read_only_cypher(raw: str) -> bool:
    try:
        guard_cypher(raw)
        return True
    except UnsafeCypherError:
        return False


def explain_rejection(raw: str) -> Optional[str]:
    try:
        guard_cypher(raw)
        return None
    except UnsafeCypherError as exc:
        return str(exc)
