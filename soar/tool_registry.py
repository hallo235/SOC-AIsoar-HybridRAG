"""
soar/tool_registry.py
Mission: Zero-Trust Security Hardening & Agent Tool Governance (Mission 4N.31).

Enforces:
1. Strict read-only whitelist of SOC L1 tools with role/permission gating.
2. Hard blocks against command execution, shell spawning, SQL/Cypher writes, firewall blocks, or network sockets.
3. Strict parameter validation, execution timeouts, secret redaction, output size bounds, and audit logging.
4. Non-negotiable advisory invariant: AI Agent tools cannot perform direct containment or state mutation.
"""

from __future__ import annotations

import json
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as _FutureTimeout
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set


logger = logging.getLogger("soar.tool_registry")

# Thực thi tool có timeout thật (Mission 4N.32: timeout_seconds trước đây chỉ khai báo, không được áp dụng).
_TOOL_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="soar-tool")

# Regex patterns for detecting and redacting sensitive credentials in tool arguments and outputs
_SECRET_PATTERNS = [
    (re.compile(r"(?i)(bearer\s+)[a-zA-Z0-9_\-\.]{15,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key[\s:=]+['\"]?)[a-zA-Z0-9_\-]{16,}(['\"]?)"), r"\1[REDACTED]\2"),
    (re.compile(r"(?i)(password[\s:=]+['\"]?)[^\s'\"]{6,}(['\"]?)"), r"\1[REDACTED]\2"),
    (re.compile(r"(?i)(secret[\s:=]+['\"]?)[^\s'\"]{8,}(['\"]?)"), r"\1[REDACTED]\2"),
]


def redact_secrets(data: Any) -> Any:
    """Recursively redacts secrets and authentication tokens from objects."""
    if isinstance(data, str):
        redacted = data
        for pattern, replacement in _SECRET_PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        return redacted
    if isinstance(data, dict):
        clean = {}
        for k, v in data.items():
            key = str(k).lower()
            secret_key = any(s in key for s in ("password", "secret", "token", "api_key", "apikey", "credential"))
            # numeric counters such as input_tokens/output_tokens are not secrets (QA-ADM-7)
            if secret_key and not (isinstance(v, (int, float)) and not isinstance(v, bool)):
                clean[k] = "[REDACTED]"
            else:
                clean[k] = redact_secrets(v)
        return clean
    if isinstance(data, list):
        return [redact_secrets(item) for item in data]
    return data


class AgentPolicyViolationError(PermissionError):
    """Raised when an AI Agent attempts to invoke an unauthorized or destructive capability."""
    pass


@dataclass
class ToolDefinition:
    name: str
    classification: str  # "READ_ONLY_KNOWLEDGE", "READ_ONLY_INVESTIGATION"
    required_permission: str
    allowed_roles: Set[str]
    allowed_params: Set[str]
    timeout_seconds: float = 5.0
    max_output_bytes: int = 65536
    requires_human_approval: bool = False
    description: str = ""


class BoundedToolRegistry:
    """
    Server-side governed read-only tool registry for SOC Analyst L1/L2.
    Zero-Trust enforcement for autonomous and human-assisted tool invocations.
    """

    ALLOWED_TOOLS: Set[str] = {
        "read_mitre_graph_readonly",
        "search_knowledge_chroma",
        "search_sigma_bm25",
        "get_case_evidence",
        "get_alert_context",
    }

    FORBIDDEN_OPERATIONS: Set[str] = {
        "shell_exec",
        "raw_sql_write",
        "raw_cypher_write",
        "direct_process_kill",
        "direct_firewall_block",
        "arbitrary_network_outbound",
        "modify_iam_permissions",
        "isolate_host",
    }

    TOOL_METADATA: Dict[str, ToolDefinition] = {
        "read_mitre_graph_readonly": ToolDefinition(
            name="read_mitre_graph_readonly",
            classification="READ_ONLY_KNOWLEDGE",
            required_permission="rag.query",
            allowed_roles={"SOC_ANALYST_L1", "SENIOR_SOC_ANALYST", "SOAR_ADMINISTRATOR", "SOAR_DEVELOPER", "SUPER_ADMIN"},
            allowed_params={"technique_id", "query"},
            timeout_seconds=3.0,
            max_output_bytes=32768,
            description="Retrieve MITRE ATT&CK technique details from curated read-only knowledge.",
        ),
        "search_knowledge_chroma": ToolDefinition(
            name="search_knowledge_chroma",
            classification="READ_ONLY_KNOWLEDGE",
            required_permission="rag.query",
            allowed_roles={"SOC_ANALYST_L1", "SENIOR_SOC_ANALYST", "SOAR_ADMINISTRATOR", "SOAR_DEVELOPER", "SUPER_ADMIN"},
            allowed_params={"query", "limit"},
            timeout_seconds=5.0,
            max_output_bytes=65536,
            description="Semantic search over read-only ChromaDB chunks.",
        ),
        "search_sigma_bm25": ToolDefinition(
            name="search_sigma_bm25",
            classification="READ_ONLY_KNOWLEDGE",
            required_permission="rag.query",
            allowed_roles={"SOC_ANALYST_L1", "SENIOR_SOC_ANALYST", "SOAR_ADMINISTRATOR", "SOAR_DEVELOPER", "SUPER_ADMIN"},
            allowed_params={"query", "limit"},
            timeout_seconds=3.0,
            max_output_bytes=32768,
            description="BM25 lexical search over Sigma rules and curated playbooks.",
        ),
        "get_case_evidence": ToolDefinition(
            name="get_case_evidence",
            classification="READ_ONLY_INVESTIGATION",
            required_permission="case.view",
            allowed_roles={"SOC_ANALYST_L1", "SENIOR_SOC_ANALYST", "SOAR_ADMINISTRATOR", "SUPER_ADMIN"},
            allowed_params={"case_id"},
            timeout_seconds=3.0,
            max_output_bytes=32768,
            description="Read-only retrieval of existing case evidence items.",
        ),
        "get_alert_context": ToolDefinition(
            name="get_alert_context",
            classification="READ_ONLY_INVESTIGATION",
            required_permission="alert.view",
            allowed_roles={"SOC_ANALYST_L1", "SENIOR_SOC_ANALYST", "SOAR_ADMINISTRATOR", "SUPER_ADMIN"},
            allowed_params={"alert_id"},
            timeout_seconds=3.0,
            max_output_bytes=32768,
            description="Read-only retrieval of normalized alert context.",
        ),
    }

    def __init__(self) -> None:
        self._handlers: Dict[str, Callable[..., Any]] = {}
        self._execution_audit: List[Dict[str, Any]] = []
        self._register_default_handlers()

    def _register_default_handlers(self) -> None:
        self._handlers["read_mitre_graph_readonly"] = self._tool_read_mitre_graph
        self._handlers["search_knowledge_chroma"] = self._tool_search_knowledge_chroma
        self._handlers["search_sigma_bm25"] = self._tool_search_sigma_bm25
        self._handlers["get_case_evidence"] = self._tool_get_case_evidence
        self._handlers["get_alert_context"] = self._tool_get_alert_context

    def register_tool(self, tool_name: str, handler: Callable[..., Any], description: str = "") -> None:
        """Allows registering custom handlers for permitted read-only tools."""
        tname = str(tool_name or "").strip().lower()
        self.validate_tool_call(tname)
        self._handlers[tname] = handler

    def validate_tool_call(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> bool:
        """Enforces tool whitelist, blocks prohibited actions, and validates argument schema."""
        tname = str(tool_name or "").strip().lower()
        if tname in self.FORBIDDEN_OPERATIONS or any(bad in tname for bad in ("shell", "exec", "kill", "block", "drop", "delete", "write", "isolate")):
            raise AgentPolicyViolationError(
                f"Tool '{tool_name}' is forbidden by Bounded AI Agent Policy. Destructive or mutating actions are prohibited."
            )
        if tname not in self.ALLOWED_TOOLS:
            raise AgentPolicyViolationError(
                f"Tool '{tool_name}' is not in the allowed SOC L1 tool whitelist: {sorted(self.ALLOWED_TOOLS)}"
            )

        if arguments is not None and isinstance(arguments, dict):
            meta = self.TOOL_METADATA.get(tname)
            if meta:
                # Disallow unexpected parameters
                for param_name in arguments.keys():
                    if param_name not in meta.allowed_params and param_name not in ("request_id", "caller"):
                        raise AgentPolicyViolationError(
                            f"Unexpected parameter '{param_name}' for tool '{tool_name}'. Allowed: {sorted(meta.allowed_params)}"
                        )
                    val = arguments[param_name]
                    if isinstance(val, str) and len(val) > 1000:
                        raise AgentPolicyViolationError(
                            f"Parameter '{param_name}' exceeds maximum allowed length of 1000 characters."
                        )

        return True

    def execute_tool(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        caller_permissions: Optional[Set[str]] = None,
        caller_roles: Optional[Set[str]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Executes a permitted tool under strict boundaries, timeouts, and audit logging.
        """
        tname = str(tool_name).strip().lower()
        args = dict(arguments or {})

        # 1. Zero-Trust Tool & Argument Validation
        self.validate_tool_call(tname, args)

        # 2. Authorization Check
        meta = self.TOOL_METADATA.get(tname)
        # Mission 4N.32: tool đọc DỮ LIỆU VẬN HÀNH (case/alert) là fail-closed — bắt buộc có danh tính người gọi
        # để chống IDOR/cross-user. Tool tri thức công khai (MITRE/Sigma/Chroma) không chứa dữ liệu vận hành.
        if meta and meta.classification == "READ_ONLY_INVESTIGATION" and caller_permissions is None:
            raise AgentPolicyViolationError(
                f"Tool '{tool_name}' đọc dữ liệu vận hành và yêu cầu danh tính người gọi (caller_permissions)."
            )
        if meta and caller_permissions is not None:
            if meta.required_permission not in caller_permissions:
                raise AgentPolicyViolationError(
                    f"Caller lacks required permission '{meta.required_permission}' to execute tool '{tool_name}'."
                )
        if meta and caller_roles is not None:
            if not meta.allowed_roles.intersection(caller_roles):
                raise AgentPolicyViolationError(
                    f"Caller roles do not permit execution of tool '{tool_name}'. Allowed roles: {sorted(meta.allowed_roles)}."
                )

        started_at = time.time()
        handler = self._handlers.get(tname)
        if not handler:
            raise AgentPolicyViolationError(f"No handler registered for tool: {tool_name}")

        clean_args = redact_secrets(args)

        try:
            timeout = meta.timeout_seconds if meta else 5.0
            future = _TOOL_EXECUTOR.submit(handler, **args)
            try:
                result = future.result(timeout=timeout)
            except _FutureTimeout:
                future.cancel()
                raise TimeoutError(f"Tool '{tname}' vượt timeout {timeout}s")
            duration_ms = round((time.time() - started_at) * 1000, 2)
            clean_output = redact_secrets(result)

            # Output size bounding
            output_json = json.dumps(clean_output, default=str)
            if meta and len(output_json) > meta.max_output_bytes:
                clean_output = {
                    "warning": f"Output truncated at {meta.max_output_bytes} bytes",
                    "truncated": True,
                    "preview": output_json[:meta.max_output_bytes],
                }

            audit_record = {
                "tool_name": tname,
                "arguments": clean_args,
                "status": "SUCCESS",
                "duration_ms": duration_ms,
                "timestamp": started_at,
            }
            self._execution_audit.append(audit_record)
            return {
                "tool_name": tname,
                "status": "SUCCESS",
                "success": True,
                "output": clean_output,
                "duration_ms": duration_ms,
            }
        except Exception as exc:
            duration_ms = round((time.time() - started_at) * 1000, 2)
            audit_record = {
                "tool_name": tname,
                "arguments": clean_args,
                "status": "ERROR",
                "error": str(exc),
                "duration_ms": duration_ms,
                "timestamp": started_at,
            }
            self._execution_audit.append(audit_record)
            logger.error("Error executing tool %s: %s", tname, exc)
            return {
                "tool_name": tname,
                "status": "ERROR",
                "error": str(exc),
                "duration_ms": duration_ms,
            }

    # --- Tool Handlers (Strictly Read-Only) ---

    def _tool_read_mitre_graph(self, technique_id: str, **kwargs: Any) -> Dict[str, Any]:
        """Retrieves MITRE ATT&CK technique details from curated knowledge."""
        tid = str(technique_id or "").strip().upper()
        if not tid:
            return {"error": "technique_id is required"}
        
        # Read from static knowledge mapping / local dictionary
        from soar.knowledge_retriever import WAF_ATTACK_MITRE_MAPPING
        for attack_type, spec in WAF_ATTACK_MITRE_MAPPING.items():
            if spec.get("technique_id") == tid or tid in str(spec.get("technique_id")):
                return {
                    "technique_id": spec.get("technique_id"),
                    "title": spec.get("technique_title"),
                    "tactic": spec.get("tactic_name"),
                    "category": spec.get("category"),
                    "description": spec.get("description"),
                    "tools": spec.get("tools", []),
                    "source": "curated_mitre_skg",
                }
        return {
            "technique_id": tid,
            "status": "NOT_FOUND_IN_LOCAL_MAPPING",
            "note": "Technique is not in local curated subset; query graph live if enabled",
        }

    def _tool_search_knowledge_chroma(self, query: str, limit: int = 3, **kwargs: Any) -> Dict[str, Any]:
        """
        Tìm kiếm trên các chunk ChromaDB cục bộ (đọc trực tiếp SQLite, chế độ read-only).
        Mission 4N.32: bản cũ bỏ qua `query` (luôn trả N chunk đầu) và đọc thuộc tính không tồn tại `ch.source`.
        Embedding truy vấn cần gọi Gemini (live) nên tool dùng xếp hạng BM25 trên chính các chunk Chroma và
        ghi rõ phương pháp — không tự nhận là "semantic".
        """
        from soar.hybrid_rag import BM25Index, load_chroma_chunks

        q = str(query or "").strip()
        lim = min(max(1, int(limit)), 5)
        if not q:
            return {"method": "lexical_bm25_over_chroma_chunks", "results": [], "note": "query rỗng"}
        chunks = load_chroma_chunks()
        hits = BM25Index(chunks).search(q, k=lim) if chunks else []
        return {
            "method": "lexical_bm25_over_chroma_chunks",
            "corpus_size": len(chunks),
            "results": [
                {"chunk_id": ch.chunk_id, "doc_id": ch.doc_id, "title": ch.title, "text": ch.text[:300],
                 "knowledge_class": ch.knowledge_class, "score": round(score, 4)}
                for ch, score in hits
            ],
        }

    def _tool_search_sigma_bm25(self, query: str, limit: int = 3, **kwargs: Any) -> Dict[str, Any]:
        """BM25 lexical search over playbooks and Sigma rules.
        Mission 4N.32: bản cũ gọi search(top_k=...) trong khi chữ ký là search(k=...) và đọc h.chunk trên tuple
        -> tool luôn trả ERROR."""
        from soar.hybrid_rag import get_default_index

        q = str(query or "").strip()
        lim = min(max(1, int(limit)), 5)
        hits = get_default_index().search(q, k=lim) if q else []
        return {
            "method": "lexical_bm25",
            "results": [{"chunk_id": ch.chunk_id, "title": ch.title, "score": round(score, 4)} for ch, score in hits],
        }

    @staticmethod
    def _recommendation_store() -> Any:
        from soar.recommendation.store import recommendation_store

        return recommendation_store

    def _tool_get_case_evidence(self, case_id: str, **kwargs: Any) -> Dict[str, Any]:
        """
        Đọc (read-only) hồ sơ case từ recommendation store. Mission 4N.32: bản cũ trả dữ liệu hard-code
        ("evidence_count": 0, "status": "OPEN") như thể lấy từ CSDL -> AI nhận "bằng chứng" bịa.
        """
        cid = str(case_id or "").strip()
        alert_id = cid[5:] if cid.upper().startswith("CASE-") else cid
        rec = self._recommendation_store().get_by_alert_id(alert_id) if alert_id else None
        if not rec:
            return {"case_id": cid, "status": "NOT_FOUND", "provenance": "recommendation_store"}
        case_file = (rec.get("analyst_review") or {}).get("case_file") or {}
        return {
            "case_id": case_file.get("case_id") or cid,
            "status": case_file.get("status"),
            "severity": case_file.get("severity") or rec.get("severity"),
            "verdict": case_file.get("verdict"),
            "observables": case_file.get("observables") or [],
            "evidence": rec.get("evidence") or [],
            "provenance": "recommendation_store",
        }

    def _tool_get_alert_context(self, alert_id: str, **kwargs: Any) -> Dict[str, Any]:
        """Đọc (read-only) ngữ cảnh alert đã chuẩn hóa. Mission 4N.32: thay dữ liệu hard-code bằng tra cứu thật."""
        aid = str(alert_id or "").strip()
        rec = self._recommendation_store().get_by_alert_id(aid) if aid else None
        if not rec:
            return {"alert_id": aid, "status": "NOT_FOUND", "provenance": "recommendation_store"}
        return {
            "alert_id": aid,
            "status": rec.get("status"),
            "severity": rec.get("severity"),
            "attack_type": rec.get("attack_type"),
            "summary": rec.get("summary"),
            "source_mode": rec.get("source_mode"),
            "provenance": "recommendation_store",
        }

    def get_audit_trail(self) -> List[Dict[str, Any]]:
        return list(self._execution_audit)


# Global tool registry singleton
bounded_tool_registry = BoundedToolRegistry()
