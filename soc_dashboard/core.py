from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from soar.ingestion import ingest_wazuh_alert


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_ROOTS = (
    BASE_DIR / "data" / "extracted_logs",
    BASE_DIR / "data" / "Security-Datasets",
)
SUPPORTED_DATA_EXTENSIONS = {".json", ".jsonl", ".ndjson", ".txt", ".md", ".zip"}
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_DIRECTORY_BYTES = 20 * 1024 * 1024
MAX_DIRECTORY_FILES = 20
MAX_RECORDS = 10_000
MAX_PREVIEW_RECORDS = 5
MAX_CATALOG_FILES = 500

DEFAULT_WFA_MAPPING: Dict[str, Any] = {
    "event_id": "EventID",
    "timestamp": "TimeCreated",
    "hostname": "Hostname",
    "pid": ["ProcessID", "ProcessId"],
    "path": "Application",
    "protocol": "Protocol",
    "src_ip": "SourceAddress",
    "dst_ip": "DestAddress",
    "dst_port": "DestPort",
    "direction": "Direction",
    "src_port": "SourcePort",
}

WFA_REQUIRED_FIELDS = {
    5156: ("event_id", "timestamp", "hostname", "pid", "path", "protocol", "src_ip", "dst_ip", "dst_port", "direction"),
    5158: ("event_id", "timestamp", "hostname", "pid", "path", "protocol", "src_ip", "src_port"),
}
MAPPING_FIELDS = set(DEFAULT_WFA_MAPPING)
GRAPH_LABELS = ("Host", "Process", "IPAddress", "Port", "NetworkConnection", "PortBind")
GRAPH_RELATIONSHIPS = (
    "RUNS", "TRIGGERED", "FROM_IP", "TO_IP", "TO_PORT", "ON_IP", "ON_PORT"
)
SENSITIVE_KEY = re.compile(r"password|secret|token|authorization|credential|api.?key", re.IGNORECASE)
SENSITIVE_VALUE = re.compile(r"(?i)\b(password|secret|token|authorization|credential|api[_ -]?key)\b(\s*[:=]\s*)[^\s,;]+")
BEARER_VALUE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
FIELD_PATH = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


def _new_run_id() -> str:
    return f"run-{uuid.uuid4().hex[:12]}"


def _stable_id(value: Any) -> str:
    return hashlib.sha256(str(value).encode("utf-8", errors="replace")).hexdigest()[:20]


def _safe_value(value: Any, limit: int = 180) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        text = str(value) if value is not None else ""
        text = SENSITIVE_VALUE.sub(r"\1\2[REDACTED]", text)
        text = BEARER_VALUE.sub("Bearer [REDACTED]", text)
        return text[:limit] + ("..." if len(text) > limit else "")
    return f"<{type(value).__name__}>"


def safe_preview(record: Dict[str, Any]) -> Dict[str, Any]:
    preview: Dict[str, Any] = {}
    for key, value in list(record.items())[:30]:
        if SENSITIVE_KEY.search(str(key)):
            preview[str(key)] = "[REDACTED]"
        else:
            preview[str(key)] = _safe_value(value)
    return preview


def _allowed_path(path: Path) -> bool:
    resolved = path.resolve()
    if resolved == (BASE_DIR / "datatest.zip").resolve():
        return True
    return any(resolved == root.resolve() or root.resolve() in resolved.parents for root in DATA_ROOTS)


def _is_supported_file(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in SUPPORTED_DATA_EXTENSIONS and not any(
        part.startswith(".") for part in path.parts
    )


def _iter_directory_files(directory: Path, limit: int = MAX_DIRECTORY_FILES) -> List[Path]:
    candidates: List[Path] = []
    for current, dirnames, filenames in os.walk(directory):
        current_path = Path(current)
        depth = len(current_path.relative_to(directory).parts)
        dirnames[:] = [
            name for name in dirnames
            if not name.startswith(".") and name not in {".git", "node_modules", "__pycache__", "chroma_db"}
            and depth < 5
        ]
        for filename in filenames:
            candidate = current_path / filename
            if _is_supported_file(candidate):
                candidates.append(candidate)
                if len(candidates) >= limit:
                    return sorted(candidates)
    return sorted(candidates)


def dataset_catalog() -> Dict[str, Any]:
    files: List[Dict[str, Any]] = []
    directories: List[Dict[str, str]] = []
    dt_zip = BASE_DIR / "datatest.zip"
    if dt_zip.exists():
        files.append({
            "path": "datatest.zip",
            "name": "datatest.zip (Wazuh WAF Real Dataset - 8 Alerts)",
            "size_bytes": dt_zip.stat().st_size,
            "format": "zip",
            "classification": "decoded_wazuh_alerts",
        })
    for root in DATA_ROOTS:
        if not root.exists():
            continue
        directories.append({"path": root.relative_to(BASE_DIR).as_posix(), "label": root.name})
        for path in _iter_directory_files(root, MAX_CATALOG_FILES - len(files)):
            try:
                size = path.stat().st_size
            except OSError:
                continue
            files.append({
                "path": path.relative_to(BASE_DIR).as_posix(),
                "name": path.name,
                "size_bytes": size,
                "format": path.suffix.lower().lstrip("."),
                "classification": classify_file(path),
            })
            if len(files) >= MAX_CATALOG_FILES:
                break
    return {"files": files, "directories": directories, "truncated": len(files) >= MAX_CATALOG_FILES}


def classify_file(path: Path, records: Optional[Sequence[Dict[str, Any]]] = None) -> str:
    suffix = path.suffix.lower()
    if suffix in {".txt", ".md"}:
        return "knowledge_document"
    if suffix == ".zip" or "datatest" in path.name.lower():
        return "decoded_wazuh_alerts"
    for record in records or []:
        if "EventID" in record:
            return "raw_windows_logs"
        if isinstance(record.get("rule"), dict) and isinstance(record.get("agent"), dict):
            return "decoded_wazuh_alerts"
    return "structured_security_events"


def validate_mapping(mapping: Any) -> Dict[str, Any]:
    if mapping is None:
        return dict(DEFAULT_WFA_MAPPING)
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError("mapping must be a non-empty object of canonical fields to source paths")
    unknown = set(mapping) - MAPPING_FIELDS
    if unknown:
        raise ValueError(f"unsupported mapping fields: {', '.join(sorted(unknown))}")
    validated: Dict[str, Any] = {}
    for field_name, source_paths in mapping.items():
        paths = source_paths if isinstance(source_paths, list) else [source_paths]
        if not paths or any(not isinstance(path, str) or not FIELD_PATH.fullmatch(path) for path in paths):
            raise ValueError(f"mapping for {field_name} must contain valid dotted JSON paths")
        validated[field_name] = paths if isinstance(source_paths, list) else source_paths
    return validated


def _read_path(record: Dict[str, Any], path: str) -> Any:
    value: Any = record
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def map_wfa_record(record: Dict[str, Any], mapping: Dict[str, Any]) -> Dict[str, Any]:
    mapped: Dict[str, Any] = {}
    for target, paths in mapping.items():
        for path in paths if isinstance(paths, list) else [paths]:
            value = _read_path(record, path)
            if value is not None and str(value).strip():
                mapped[target] = value
                break
    try:
        event_id = int(mapped["event_id"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("event_id must be 5156 or 5158") from None
    if event_id not in WFA_REQUIRED_FIELDS:
        raise ValueError(f"unsupported WFA EventID: {event_id}")
    missing = [field_name for field_name in WFA_REQUIRED_FIELDS[event_id] if field_name not in mapped]
    if missing:
        raise ValueError(f"EventID {event_id} missing required fields: {', '.join(missing)}")
    mapped["event_id"] = event_id
    for field_name in ("hostname", "pid", "path", "protocol", "src_ip", "dst_ip", "dst_port", "direction", "src_port"):
        if field_name in mapped:
            mapped[field_name] = str(mapped[field_name]).strip()
    if mapped.get("direction") not in (None, "%%14592", "%%14593", "Inbound", "Outbound"):
        raise ValueError("direction must be %%14592, %%14593, Inbound, or Outbound")
    return mapped


def _is_wfa_record(record: Dict[str, Any], mapping: Dict[str, Any]) -> bool:
    try:
        map_wfa_record(record, mapping)
    except ValueError:
        return False
    return True


def _records_from_text(text: str, file_name: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    records: List[Dict[str, Any]] = []
    errors: List[str] = []
    suffix = Path(file_name).suffix.lower()
    if suffix in {".txt", ".md"}:
        if not text.strip():
            errors.append("Knowledge document is empty")
        return ([{"content": text}] if text.strip() else []), errors
    if suffix not in {".json", ".jsonl", ".ndjson"}:
        return [], [f"Unsupported format: {suffix or '<no extension>'}"]
    if suffix == ".json":
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            payload = None
            line_errors: List[str] = []
            for line_number, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    line_errors.append(f"Line {line_number}: invalid JSON")
                    continue
                if isinstance(item, dict):
                    records.append(item)
                else:
                    line_errors.append(f"Line {line_number}: record must be a JSON object")
            if payload is None:
                if records:
                    return records[:MAX_RECORDS], line_errors
                return [], [f"Invalid JSON at line {exc.lineno}, column {exc.colno}"]
        payload = payload if isinstance(payload, list) else [payload]
        if len(payload) > MAX_RECORDS:
            errors.append(f"Record limit reached ({MAX_RECORDS})")
        for index, item in enumerate(payload, 1):
            if index > MAX_RECORDS:
                break
            if isinstance(item, dict):
                records.append(item)
            else:
                errors.append(f"Record {index} must be a JSON object")
        return records[:MAX_RECORDS], errors
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"Line {line_number}: invalid JSON")
            continue
        if not isinstance(item, dict):
            errors.append(f"Line {line_number}: record must be a JSON object")
            continue
        records.append(item)
        if len(records) >= MAX_RECORDS:
            errors.append(f"Record limit reached ({MAX_RECORDS})")
            break
    return records, errors


def _resolve_source(source: str) -> Path:
    path = Path(source)
    if not path.is_absolute():
        path = BASE_DIR / path
    resolved = path.resolve()
    if not _allowed_path(resolved):
        raise ValueError("Selected source must be inside an explicitly configured data directory")
    if not resolved.exists():
        raise FileNotFoundError("Selected dataset source does not exist")
    return resolved


def load_source(source_path: Optional[str] = None, *, file_name: Optional[str] = None, content: Optional[str] = None) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[str], str, int]:
    if content is not None:
        encoded_size = len(content.encode("utf-8"))
        if encoded_size > MAX_FILE_BYTES:
            raise ValueError(f"Upload exceeds the {MAX_FILE_BYTES // (1024 * 1024)} MiB limit")
        name = Path(file_name or "upload.json").name
        parsed, errors = _records_from_text(content, name)
        return [(name, row) for row in parsed], errors, name, encoded_size
    if not source_path:
        raise ValueError("source_path or uploaded content is required")
    path = _resolve_source(source_path)
    if path.is_file():
        if path.suffix.lower() == ".zip":
            from soar.dataset_loader import load_dataset
            zip_records = []
            for item in load_dataset(path):
                if item.normalized_record:
                    zip_records.append((f"{path.name}#{item.index}", item.normalized_record))
            return zip_records, [], path.name, path.stat().st_size
        if not _is_supported_file(path):
            return [], [f"Unsupported format: {path.suffix or '<no extension>'}"], path.relative_to(BASE_DIR).as_posix(), path.stat().st_size
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            raise ValueError(f"Selected file exceeds the {MAX_FILE_BYTES // (1024 * 1024)} MiB limit")
        text = path.read_text(encoding="utf-8", errors="strict")
        parsed, errors = _records_from_text(text, path.name)
        return [(path.relative_to(BASE_DIR).as_posix(), row) for row in parsed], errors, path.relative_to(BASE_DIR).as_posix(), size
    candidates = _iter_directory_files(path)
    total_size = sum(item.stat().st_size for item in candidates)
    if total_size > MAX_DIRECTORY_BYTES:
        raise ValueError("Selected dataset directory exceeds the 20 MiB preview limit")
    rows: List[Tuple[str, Dict[str, Any]]] = []
    errors: List[str] = []
    if len(candidates) >= MAX_DIRECTORY_FILES:
        errors.append(f"Directory scan capped at {MAX_DIRECTORY_FILES} files; additional files may be omitted")
    for candidate in candidates:
        text = candidate.read_text(encoding="utf-8", errors="replace")
        parsed, file_errors = _records_from_text(text, candidate.name)
        relative = candidate.relative_to(BASE_DIR).as_posix()
        rows.extend((relative, row) for row in parsed)
        errors.extend(f"{relative}: {error}" for error in file_errors)
        if len(rows) >= MAX_RECORDS:
            errors.append(f"Record limit reached ({MAX_RECORDS})")
            rows = rows[:MAX_RECORDS]
            break
    return rows, errors, str(path.relative_to(BASE_DIR)), total_size


def _matches_patterns(origin: str, patterns: Sequence[str]) -> bool:
    relative = Path(origin).as_posix()
    basename = Path(origin).name
    return any(fnmatch.fnmatchcase(relative, pattern) or fnmatch.fnmatchcase(basename, pattern) for pattern in patterns)


def _load_knowledge_directory(
    directory: Path,
    include: Sequence[str],
    exclude: Sequence[str],
) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[str], str, int]:
    candidates = [
        candidate for candidate in _iter_directory_files(directory)
        if candidate.suffix.lower() in {".md", ".txt"}
        and (not include or _matches_patterns(candidate.relative_to(BASE_DIR).as_posix(), include))
        and not _matches_patterns(candidate.relative_to(BASE_DIR).as_posix(), exclude)
        and _allowed_path(candidate)
    ]
    total_size = sum(candidate.stat().st_size for candidate in candidates)
    if total_size > MAX_DIRECTORY_BYTES:
        raise ValueError("Selected knowledge directory exceeds the 20 MiB preview limit")
    rows: List[Tuple[str, Dict[str, Any]]] = []
    errors: List[str] = []
    if len(candidates) >= MAX_DIRECTORY_FILES:
        errors.append(f"Knowledge scan capped at {MAX_DIRECTORY_FILES} files; additional files may be omitted")
    for candidate in candidates:
        relative = candidate.relative_to(BASE_DIR).as_posix()
        text = candidate.read_text(encoding="utf-8", errors="replace")
        if text.strip():
            rows.append((relative, {"content": text}))
    return rows, errors, directory.relative_to(BASE_DIR).as_posix(), total_size


def _graph_entities(mapped: Dict[str, Any], source: str, run_id: str) -> Tuple[List[Tuple[str, str, Dict[str, Any]]], List[Tuple[str, str, str, str, str]]]:
    mapped_fingerprint = _stable_id(json.dumps(mapped, sort_keys=True, separators=(",", ":"), default=str))
    source_id = f"{source}:{mapped['event_id']}:{mapped_fingerprint}"
    host_key = f"{source}:{mapped['hostname']}"
    process_key = f"{source}:{mapped['pid']}:{mapped['path']}"
    entities: List[Tuple[str, str, Dict[str, Any]]] = [
        ("Host", host_key, {"name": mapped["hostname"], "source": source}),
        ("Process", process_key, {"pid": mapped["pid"], "path": mapped["path"], "name": Path(mapped["path"].replace("\\", "/")).name, "source": source}),
        ("IPAddress", f"{source}:{mapped['src_ip']}", {"ip": mapped["src_ip"], "source": source}),
    ]
    relationships = [("Host", host_key, "RUNS", "Process", process_key), ("Process", process_key, "TRIGGERED", "", "")]
    if mapped["event_id"] == 5156:
        dst_key = f"{source}:{mapped['dst_ip']}"
        port_key = f"{source}:{mapped['dst_port']}:{mapped['protocol']}"
        event_key = f"{source}:{source_id}"
        entities.extend([
            ("IPAddress", dst_key, {"ip": mapped["dst_ip"], "source": source}),
            ("Port", port_key, {"number": mapped["dst_port"], "protocol": mapped["protocol"], "source": source}),
            ("NetworkConnection", event_key, {"timestamp": mapped["timestamp"], "event_id": mapped["event_id"], "direction": mapped["direction"], "source": source, "source_id": source_id, "ingestion_run_id": run_id}),
        ])
        relationships[1] = ("Process", process_key, "TRIGGERED", "NetworkConnection", event_key)
        relationships.extend([
            ("NetworkConnection", event_key, "FROM_IP", "IPAddress", f"{source}:{mapped['src_ip']}"),
            ("NetworkConnection", event_key, "TO_IP", "IPAddress", dst_key),
            ("NetworkConnection", event_key, "TO_PORT", "Port", port_key),
        ])
    else:
        port_key = f"{source}:{mapped['src_port']}:{mapped['protocol']}"
        event_key = f"{source}:{source_id}"
        entities.extend([
            ("Port", port_key, {"number": mapped["src_port"], "protocol": mapped["protocol"], "source": source}),
            ("PortBind", event_key, {"timestamp": mapped["timestamp"], "event_id": mapped["event_id"], "source": source, "source_id": source_id, "ingestion_run_id": run_id}),
        ])
        relationships[1] = ("Process", process_key, "TRIGGERED", "PortBind", event_key)
        relationships.extend([
            ("PortBind", event_key, "ON_IP", "IPAddress", f"{source}:{mapped['src_ip']}"),
            ("PortBind", event_key, "ON_PORT", "Port", port_key),
        ])
    return entities, relationships


@dataclass
class DryRun:
    run_id: str
    source: str
    classification: str
    status: str
    records_read: int
    valid_records: int
    rejected_records: int
    parse_errors: List[str]
    validation_errors: List[str]
    preview: List[Dict[str, Any]]
    expected_nodes: Optional[int]
    expected_relationships: Optional[int]
    mapping: Dict[str, Any]
    records: List[Dict[str, Any]] = field(repr=False)
    knowledge_chunks: List[Dict[str, Any]] = field(default_factory=list, repr=False)
    uploaded: bool = False

    def public_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "source": self.source,
            "classification": self.classification,
            "status": self.status,
            "records_read": self.records_read,
            "valid_records": self.valid_records,
            "rejected_records": self.rejected_records,
            "parse_errors": list(self.parse_errors),
            "validation_errors": list(self.validation_errors),
            "preview": self.preview,
            "expected_nodes": self.expected_nodes,
            "expected_relationships": self.expected_relationships,
            "mapping": self.mapping,
            "mode": "MOCK_ONLY",
        }


class MockGraphStore:
    """In-memory graph store using the repository's existing WFA graph contract."""

    def __init__(self) -> None:
        self.nodes: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.relationships: set[Tuple[str, str, str, str, str]] = set()

    def counts(self) -> Dict[str, int]:
        return {"nodes": len(self.nodes), "relationships": len(self.relationships)}

    def plan(self, rows: Sequence[Tuple[str, Dict[str, Any]]], mapping: Dict[str, Any]) -> Tuple[int, int, List[Dict[str, Any]], List[str]]:
        nodes: Dict[Tuple[str, str], Dict[str, Any]] = {}
        relationships: set[Tuple[str, str, str, str, str]] = set()
        mapped_rows: List[Dict[str, Any]] = []
        errors: List[str] = []
        for source, row in rows:
            try:
                mapped = map_wfa_record(row, mapping)
                mapped_rows.append({"source": Path(source).name, "raw": row, "mapped": mapped})
                entities, edges = _graph_entities(mapped, Path(source).name, "preview")
                nodes.update({(label, key): props for label, key, props in entities})
                for start_label, start_key, rel_type, end_label, end_key in edges:
                    if end_label:
                        relationships.add((start_label, start_key, rel_type, end_label, end_key))
            except ValueError as exc:
                errors.append(f"{Path(source).name}: {exc}")
        return len(nodes), len(relationships), mapped_rows, errors

    def ingest(self, records: Sequence[Dict[str, Any]], run_id: str) -> Dict[str, int]:
        before = self.counts()
        for entry in records:
            entities, edges = _graph_entities(entry["mapped"], Path(entry["source"]).name, run_id)
            self.nodes.update({(label, key): props for label, key, props in entities})
            for start_label, start_key, rel_type, end_label, end_key in edges:
                if end_label:
                    self.relationships.add((start_label, start_key, rel_type, end_label, end_key))
        after = self.counts()
        return {
            "created_nodes": after["nodes"] - before["nodes"],
            "created_relationships": after["relationships"] - before["relationships"],
            "total_nodes": after["nodes"],
            "total_relationships": after["relationships"],
        }

    def retrieve(self, alert: Dict[str, Any], limit: int = 5) -> List[Dict[str, Any]]:
        values = {str(alert.get(key, "")).casefold() for key in ("host", "ip", "process") if alert.get(key)}
        matches = []
        for (label, _key), properties in self.nodes.items():
            if any(str(value).casefold() in values for value in properties.values() if isinstance(value, (str, int))):
                evidence_key = f"{label}:{properties.get('source')}:{properties.get('name') or properties.get('ip') or properties.get('pid') or properties.get('timestamp')}"
                matches.append({
                    "evidence_id": f"mock-evidence-{_stable_id(evidence_key)}",
                    "source": "mock_graph_repository",
                    "entity_type": label,
                    "entity_value": str(properties.get("name") or properties.get("ip") or properties.get("pid") or properties.get("timestamp")),
                    "description": f"Mock graph match: {label} entity from the selected fixture.",
                    "metadata": {"source": properties.get("source"), "is_mock": True},
                })
            if len(matches) >= limit:
                break
        return matches


def _decode_wfa_alert(mapped: Dict[str, Any], raw: Dict[str, Any]) -> Dict[str, Any]:
    event_id = mapped["event_id"]
    event_name = "network connection allowed" if event_id == 5156 else "port bind allowed"
    alert_raw = dict(raw)
    source_identity = json.dumps(mapped, sort_keys=True, separators=(",", ":"), default=str)
    alert_raw.update({
        "id": f"wfa-{_stable_id(source_identity)}",
        "timestamp": mapped["timestamp"],
        "source_type": "windows_wfa",
        "rule": {"id": f"WFA-{event_id}", "description": f"WFA network event: {event_name} (EventID {event_id})", "level": 3},
        "agent": {"name": mapped["hostname"], "ip": mapped["src_ip"]},
        "data": {
            "srcip": mapped["src_ip"],
            "user": raw.get("SubjectUserName", "unknown"),
            "process": Path(mapped["path"].replace("\\", "/")).name,
        },
    })
    return alert_raw


def analyze_mock(alert: Dict[str, Any], evidence: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    evidence_refs = [item["evidence_id"] for item in evidence]
    return {
        "status": "SUCCESS" if evidence else "PARTIAL",
        "provider": "mock",
        "analysis_mode": "mock_evidence_grounded",
        "summary": f"Mock analysis of {alert.get('description', 'the selected alert')}.",
        "verdict": str(alert.get("severity", "unknown")).upper(),
        "observations": [{"statement": str(alert.get("description", "Alert normalized by the selected decoder.")), "evidence_refs": evidence_refs[:3]}],
        "uncertainties": ["This is deterministic mock output; no live model was called."],
        "limitations": ["No security action is available in this demo."],
        "evidence": list(evidence),
    }


class MockPipeline:
    def __init__(self) -> None:
        self.graph = MockGraphStore()
        self.dry_runs: Dict[str, DryRun] = {}
        self.alerts: Dict[str, Dict[str, Any]] = {}
        self.analyses: Dict[str, Dict[str, Any]] = {}
        self.documents: List[Dict[str, Any]] = []
        self.index_runs: Dict[str, Dict[str, Any]] = {}
        self.knowledge_config: Dict[str, Any] = {
            "graph_source": "existing_graph_rag",
            "vector_store": "./chroma_db",
            "knowledge_sources": ["data/Security-Datasets/docs"],
            "embedding_provider": "google_generative_ai (configured existing provider; inactive in mock mode)",
            "embedding_model": "models/gemini-embedding-2",
            "chunk_size": 1000,
            "chunk_overlap": 120,
            "include": ["*.md", "*.txt"],
            "exclude": ["**/.git/**", "**/secrets/**"],
        }

    def dry_run(self, *, source_path: Optional[str] = None, file_name: Optional[str] = None, content: Optional[str] = None, mapping: Any = None) -> Dict[str, Any]:
        selected_path = _resolve_source(source_path) if source_path else None
        approved_roots = [_resolve_source(item) for item in self.knowledge_config["knowledge_sources"]]
        is_approved_document_directory = selected_path is not None and selected_path.is_dir() and any(
            selected_path == root or root in selected_path.parents for root in approved_roots
        )
        if selected_path is not None and is_approved_document_directory:
            rows, parse_errors, source, size = _load_knowledge_directory(
                selected_path,
                self.knowledge_config["include"],
                self.knowledge_config["exclude"],
            )
        else:
            rows, parse_errors, source, size = load_source(source_path, file_name=file_name, content=content)
        run_id = _new_run_id()
        is_document_source = Path(source).suffix.lower() in {".txt", ".md"} or (
            is_approved_document_directory
        )
        if is_document_source:
            selected_rows = []
            for origin, row in rows:
                included = not self.knowledge_config["include"] or _matches_patterns(origin, self.knowledge_config["include"])
                excluded = _matches_patterns(origin, self.knowledge_config["exclude"])
                if included and not excluded:
                    selected_rows.append((origin, row))
            if not selected_rows:
                parse_errors.append("No knowledge documents matched the configured include/exclude rules")
            full_text = "\n".join(str(row.get("content", "")) for _origin, row in selected_rows)
            chunks = [full_text[index:index + self.knowledge_config["chunk_size"]] for index in range(0, len(full_text), self.knowledge_config["chunk_size"] - self.knowledge_config["chunk_overlap"])]
            doc_chunks = [{"chunk_id": f"chunk-{_stable_id(f'{source}:{index}:{chunk}')}", "source": source, "content": str(_safe_value(chunk, limit=5000))} for index, chunk in enumerate(chunks) if chunk.strip()]
            document_status = "READY" if doc_chunks and not parse_errors else "PARTIAL" if doc_chunks else "ERROR"
            dry_run = DryRun(run_id, source, "knowledge_document", document_status, len(rows), len(doc_chunks), len(parse_errors), parse_errors, [], [{"source": source, "chunk": chunk["content"][:240]} for chunk in doc_chunks[:MAX_PREVIEW_RECORDS]], None, None, {}, [], doc_chunks, uploaded=content is not None)
            self.dry_runs[run_id] = dry_run
            return {**dry_run.public_dict(), "size_bytes": size, "expected_chunks": len(doc_chunks)}

        mapping_config = validate_mapping(mapping)
        raw_records = [row for _origin, row in rows]
        classification = classify_file(Path(source), raw_records)
        if classification == "structured_security_events" and any(
            _is_wfa_record(row, mapping_config) for row in raw_records
        ):
            classification = "raw_windows_logs"
        valid_records: List[Dict[str, Any]] = []
        validation_errors: List[str] = []
        if classification == "decoded_wazuh_alerts":
            seen: set[str] = set()
            for origin, row in rows:
                result = ingest_wazuh_alert(row, source="wazuh", is_mock=True, seen_alerts=seen)
                if result["status"] == "accepted":
                    valid_records.append({"source": origin, "raw": row, "normalized_alert": result["normalized_alert"], "graph_mapped": None})
                else:
                    validation_errors.extend(f"{Path(origin).name}: {item}" for item in result["errors"])
        elif classification == "raw_windows_logs":
            _nodes, _relationships, mapped_rows, graph_errors = self.graph.plan(rows, mapping_config)
            validation_errors.extend(graph_errors)
            mapped_by_origin = {(item["source"], item["mapped"]["event_id"], item["mapped"]["timestamp"]): item for item in mapped_rows}
            for origin, row in rows:
                try:
                    mapped = map_wfa_record(row, mapping_config)
                    entry = mapped_by_origin[(Path(origin).name, mapped["event_id"], mapped["timestamp"])]
                    normalized = ingest_wazuh_alert(_decode_wfa_alert(mapped, row), source="windows_wfa", is_mock=True)
                    if normalized["status"] != "accepted":
                        raise ValueError("WFA decoder rejected the record")
                    valid_records.append({"source": origin, "raw": row, "mapped": mapped, "normalized_alert": normalized["normalized_alert"], "graph_mapped": entry})
                except (ValueError, KeyError) as exc:
                    if not any(Path(origin).name in error and str(exc) in error for error in validation_errors):
                        validation_errors.append(f"{Path(origin).name}: {exc}")
        else:
            for _origin, row in rows:
                if any(key in row for key in ("id", "event_id", "alert_id")):
                    validation_errors.append("Structured security event requires a declared compatible decoder before alert analysis")
                else:
                    validation_errors.append("No compatible decoder or graph mapping is configured for this input")

        expected_nodes: Optional[int] = None
        expected_relationships: Optional[int] = None
        graph_entries = [entry["graph_mapped"] for entry in valid_records if entry.get("graph_mapped")]
        if graph_entries:
            expected_nodes, expected_relationships, _mapped, _errors = self.graph.plan(
                [(entry["source"], entry["raw"]) for entry in valid_records if entry.get("graph_mapped")], mapping_config
            )
        status = "READY" if valid_records and not parse_errors and not validation_errors else "PARTIAL" if valid_records else "ERROR"
        preview = [safe_preview(entry["raw"]) for entry in valid_records[:MAX_PREVIEW_RECORDS]]
        dry_run = DryRun(run_id, source, classification, status, len(rows), len(valid_records), len(rows) - len(valid_records), parse_errors, validation_errors, preview, expected_nodes, expected_relationships, mapping_config, valid_records)
        self.dry_runs[run_id] = dry_run
        return {**dry_run.public_dict(), "size_bytes": size}

    def ingest_mock(self, run_id: str, *, confirmed: bool) -> Dict[str, Any]:
        if not confirmed:
            raise PermissionError("Explicit mock ingestion confirmation is required")
        dry_run = self.dry_runs.get(run_id)
        if dry_run is None:
            raise KeyError("Dry-run ID was not found")
        if dry_run.classification == "knowledge_document":
            return self.index_mock(run_id, confirmed=True)
        if not dry_run.records:
            raise ValueError("Dry-run has no valid records to ingest")
        graph_records = [entry["graph_mapped"] for entry in dry_run.records if entry.get("graph_mapped")]
        graph_counts = self.graph.ingest(graph_records, run_id) if graph_records else {**self.graph.counts(), "created_nodes": 0, "created_relationships": 0, "total_nodes": self.graph.counts()["nodes"], "total_relationships": self.graph.counts()["relationships"]}
        accepted = []
        for entry in dry_run.records:
            alert = entry.get("normalized_alert")
            if not alert:
                continue
            alert_id = str(alert["alert_id"])
            self.alerts[alert_id] = {"alert": alert, "raw": safe_preview(entry["raw"]), "run_id": run_id, "status": "INGESTED", "provider": "mock"}
            accepted.append(alert_id)
        return {"run_id": run_id, "status": "MOCK_INGESTED", "accepted_alerts": len(accepted), "graph": graph_counts, "alert_ids": accepted, "mode": "MOCK_ONLY"}

    def process_alert(self, alert_payload: Dict[str, Any], *, source: str = "wazuh") -> Dict[str, Any]:
        result = ingest_wazuh_alert(alert_payload, source=source, is_mock=True)
        if result["status"] != "accepted":
            raise ValueError("; ".join(result["errors"]))
        alert = result["normalized_alert"]
        alert_id = alert["alert_id"]
        evidence = self.graph.retrieve(alert)
        analysis = analyze_mock(alert, evidence)
        self.alerts[alert_id] = {"alert": alert, "raw": safe_preview(alert_payload), "run_id": result["trace_id"], "status": "ANALYZED", "provider": "mock"}
        self.analyses[alert_id] = analysis
        return {"alert": alert, "context": {"status": "SUCCESS" if evidence else "NOT_FOUND", "evidence": evidence, "mode": "mock_graph_repository"}, "analysis": analysis}

    def index_mock(self, run_id: str, *, confirmed: bool) -> Dict[str, Any]:
        if not confirmed:
            raise PermissionError("Explicit mock indexing confirmation is required")
        dry_run = self.dry_runs.get(run_id)
        if dry_run is None or dry_run.classification != "knowledge_document":
            raise ValueError("A document dry-run is required before indexing")
        if not dry_run.knowledge_chunks:
            raise ValueError("Dry-run has no valid document chunks")
        if not dry_run.uploaded:
            source_path = _resolve_source(dry_run.source)
            approved_roots = [_resolve_source(item) for item in self.knowledge_config["knowledge_sources"]]
            if not any(source_path == root or root in source_path.parents for root in approved_roots):
                raise PermissionError("Selected document source is not in the approved knowledge-source list")
        existing = {item["chunk_id"] for item in self.documents}
        new_docs = [item for item in dry_run.knowledge_chunks if item["chunk_id"] not in existing]
        self.documents.extend(new_docs)
        result = {"run_id": run_id, "status": "MOCK_INDEXED", "chunks_added": len(new_docs), "total_chunks": len(self.documents), "errors": [], "mode": "MOCK_ONLY"}
        self.index_runs[run_id] = result
        return result

    @staticmethod
    def _default_knowledge_chunks() -> List[Dict[str, Any]]:
        return [
            {
                "chunk_id": "kb-sqli-001",
                "source": "mitre-attack/T1190-sqli.md",
                "content": "SQL Injection (T1190) occurs when untrusted user input is directly concatenated into SQL queries (e.g. UNION SELECT, OR 1=1). Mitigation includes parameterized queries, input validation, and WAF rules (Rule 92213).",
            },
            {
                "chunk_id": "kb-bruteforce-002",
                "source": "mitre-attack/T1110-bruteforce.md",
                "content": "Brute Force (T1110) involves automated attempts to guess user credentials across SSH, RDP, or web logins (Event ID 4625, Wazuh rule 5710). Detection correlates multiple authentication failures within a sliding time window.",
            },
            {
                "chunk_id": "kb-powershell-003",
                "source": "mitre-attack/T1059.001-powershell.md",
                "content": "PowerShell Command Execution (T1059.001) is used by adversaries for execution and defense evasion using encoded commands (-enc, -encodedcommand, IEX, downloadstring). Look for suspicious parent-child processes.",
            },
            {
                "chunk_id": "kb-kerberoasting-004",
                "source": "mitre-attack/T1558.003-kerberoasting.md",
                "content": "Kerberoasting (T1558.003) targets Service Principal Names (SPNs) by requesting Kerberos TGS tickets (Event ID 4769 with encryption type 0x17) and cracking them offline.",
            },
            {
                "chunk_id": "kb-ransomware-005",
                "source": "mitre-attack/T1486-data-encrypted.md",
                "content": "Data Encrypted for Impact (T1486): Adversaries encrypt data on target systems to interrupt availability. Advisory response recommends isolating host and stopping malicious processes with senior analyst approval.",
            },
        ]

    def test_retrieval(self, question: str) -> Dict[str, Any]:
        normalized = question.casefold()
        terms = {term for term in re.findall(r"[a-z0-9_.-]+", normalized) if len(term) > 2}
        graph_hits = self.graph.retrieve({"description": question, "host": question, "ip": question, "process": question}, limit=5)
        doc_hits = []
        docs_to_search = self.documents if self.documents else self._default_knowledge_chunks()
        for document in docs_to_search:
            content = document["content"].casefold()
            score = sum(1 for term in terms if term in content)
            if score:
                doc_hits.append({"evidence_id": document["chunk_id"], "source": "mock_knowledge_index", "entity_type": "knowledge_chunk", "entity_value": document["source"], "description": document["content"][:240], "metadata": {"is_mock": True, "match_terms": score}})
        return {"mode": "MOCK_ONLY", "graph_source": "mock_graph_repository", "document_source": "mock_knowledge_index", "evidence": graph_hits + doc_hits[:5]}

    def set_knowledge_config(self, config: Any) -> Dict[str, Any]:
        if not isinstance(config, dict):
            raise ValueError("Knowledge configuration must be an object")
        allowed = set(self.knowledge_config)
        if set(config) - allowed:
            raise ValueError("Unsupported knowledge configuration keys")
        updated = {**self.knowledge_config, **config}
        for numeric in ("chunk_size", "chunk_overlap"):
            if not isinstance(updated[numeric], int) or updated[numeric] < 0:
                raise ValueError(f"{numeric} must be a non-negative integer")
        if updated["chunk_size"] < 100 or updated["chunk_size"] > 5000 or updated["chunk_overlap"] >= updated["chunk_size"]:
            raise ValueError("Chunk size must be 100..5000 and overlap must be smaller than the chunk size")
        if updated["graph_source"] != "existing_graph_rag" or updated["vector_store"] != "./chroma_db":
            raise ValueError("Only the existing Graph RAG source and ./chroma_db are supported")
        if updated["embedding_model"] not in {"models/gemini-embedding-2", "models/gemini-embedding-001"}:
            raise ValueError("Embedding model must be one of the existing configured models")
        if not isinstance(updated["knowledge_sources"], list) or any(not isinstance(item, str) for item in updated["knowledge_sources"]):
            raise ValueError("knowledge_sources must be a list of relative paths")
        for source in updated["knowledge_sources"]:
            _resolve_source(source)
        if not isinstance(updated["include"], list) or not isinstance(updated["exclude"], list) or any(
            not isinstance(pattern, str) or not pattern or len(pattern) > 200
            for pattern in updated["include"] + updated["exclude"]
        ):
            raise ValueError("include and exclude must be lists of glob patterns")
        self.knowledge_config = updated
        return dict(updated)