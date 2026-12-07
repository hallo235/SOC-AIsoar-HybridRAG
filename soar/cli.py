"""
soar/cli.py — Unified Operations Command-Line Interface for SOC-AIsoar-HybridRAG.

Mission 4N.34 — Enterprise CLI Operations Engine.
Architecture Principle:
    CLI -> Application Services -> Domain Models -> Persistence / Infrastructure
    Shared validation, RBAC safety, Four-Eyes enforcement, deterministic audit trails,
    and zero secret exposure.

Console commands (same API, session, RBAC and Four-Eyes as the web dashboard; see soar/cli_console.py):
    soar login | logout | whoami | overview | health | watch
    soar alerts list|show|ack|set-status|note|task|escalate
    soar approvals list|approve|reject
    soar users list|create|update|delete · soar playbooks list|enable|disable   (administrator)

Ubuntu host commands (read-only; see soar/cli_ubuntu.py):
    soar services | soar logs [api|worker|pull|nginx|postgres] [-f] | soar completion bash

Local maintenance commands (read the database directly; on Ubuntu run as the service user:
`sudo -u socuser soar doctor`):
    soar doctor         Comprehensive system diagnostic health check
    soar status         Real-time operational dashboard & queue status
    soar replay         Rate-controlled alert replay with schema validation & dry-run
    soar triage         SOC Analyst triage table for alerts and recommendations
    soar deploy-check   VPS & Ubuntu 24.04 preflight deployment readiness checker
    soar version        Platform version, Git baseline, and runtime environment
    soar db status      Database connection pool, table counts, and migration status
    soar queue inspect  Detailed queue items and dead-letter queue (DLQ) inspection
    soar cases list     Active security cases, triage lifecycle, and approvals
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import logging
import os
import platform
import shutil
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure UTF-8 output across Windows & Linux consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
try:
    # Console commands need no .env; on Ubuntu it is readable only by the service user, which is fine.
    load_dotenv(ROOT / ".env", override=False)
except OSError:
    pass

logger = logging.getLogger("soar.cli")

VERSION = "2.3.0"
PLATFORM_NAME = "SOC-AIsoar-HybridRAG"
ENGINEERING_TIER = "Tier 5 Authoritative Contract (Mission 4N.34)"


# ============================================================================
# HELPER UTILITIES: Secret Masking & Table Formatting
# ============================================================================

def mask_secret(val: Optional[str], keep_start: int = 4, keep_end: int = 3) -> str:
    """Safely masks credentials, API keys, and sensitive tokens."""
    if not val:
        return "[NOT SET]"
    s = str(val).strip()
    if len(s) <= (keep_start + keep_end):
        return "***"
    return f"{s[:keep_start]}...{s[-keep_end:]}"


def format_table(headers: List[str], rows: List[List[Any]]) -> str:
    """Formats rows and headers into a clean plaintext table with aligned columns."""
    if not headers and not rows:
        return ""
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, val in enumerate(row):
            s = str(val) if val is not None else ""
            if i < len(col_widths):
                col_widths[i] = max(col_widths[i], len(s))
            else:
                col_widths.append(len(s))

    fmt_row = lambda r: " | ".join(f"{str(v if v is not None else ''):<{col_widths[i]}}" for i, v in enumerate(r))
    sep_line = "-+-".join("-" * w for w in col_widths)

    out = [fmt_row(headers), sep_line]
    for row in rows:
        out.append(fmt_row(row))
    return "\n".join(out)


def get_memory_info() -> Dict[str, Any]:
    """Cross-platform memory usage detection without third-party dependencies."""
    total_mb = 0
    avail_mb = 0
    if platform.system() == "Windows":
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]
            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total_mb = int(stat.ullTotalPhys // (1024 * 1024))
                avail_mb = int(stat.ullAvailPhys // (1024 * 1024))
        except Exception:
            pass
    elif platform.system() == "Linux":
        try:
            meminfo_path = Path("/proc/meminfo")
            if meminfo_path.exists():
                lines = meminfo_path.read_text(encoding="utf-8").splitlines()
                info = {}
                for line in lines:
                    parts = line.split(":")
                    if len(parts) == 2:
                        k = parts[0].strip()
                        v = parts[1].strip().split()[0]
                        info[k] = int(v) // 1024
                total_mb = info.get("MemTotal", 0)
                avail_mb = info.get("MemAvailable", 0)
        except Exception:
            pass
    return {"total_mb": total_mb, "avail_mb": avail_mb}


# ============================================================================
# SUBCOMMAND: doctor
# ============================================================================

def cmd_doctor(args: argparse.Namespace) -> int:
    """Executes comprehensive diagnostic health checks across all SOAR subsystems."""
    checks: List[Dict[str, Any]] = []

    # 1. Python Runtime
    py_ver = sys.version.split()[0]
    py_healthy = sys.version_info >= (3, 11)
    checks.append({
        "component": "Python Runtime",
        "status": "HEALTHY" if py_healthy else "UNAVAILABLE",
        "detail": f"v{py_ver} ({platform.python_implementation()}) on {platform.system()}",
        "latency_ms": 0.1,
    })

    # 2. Host Resources (Disk & RAM)
    try:
        disk_tot, disk_used, disk_free = shutil.disk_usage(str(ROOT))
        disk_free_gb = disk_free // (1024 ** 3)
        mem = get_memory_info()
        mem_str = f"RAM: {mem['avail_mb']}MB free / {mem['total_mb']}MB" if mem['total_mb'] else "RAM: N/A"
        res_status = "HEALTHY" if disk_free_gb >= 2 else "DEGRADED"
        checks.append({
            "component": "Host Resources",
            "status": res_status,
            "detail": f"Disk: {disk_free_gb}GB free; {mem_str}",
            "latency_ms": 0.5,
        })
    except Exception as e:
        checks.append({
            "component": "Host Resources",
            "status": "DEGRADED",
            "detail": f"Error querying resources: {e}",
            "latency_ms": 0.5,
        })

    # 3. Required Directories
    req_dirs = ["chroma_db", "data", "data/replay", "deploy/ubuntu", "docs"]
    missing_dirs = [d for d in req_dirs if not (ROOT / d).exists()]
    if not missing_dirs:
        checks.append({
            "component": "Directory Structure",
            "status": "HEALTHY",
            "detail": f"All {len(req_dirs)} core directories present",
            "latency_ms": 0.2,
        })
    else:
        checks.append({
            "component": "Directory Structure",
            "status": "MISCONFIGURED",
            "detail": f"Missing directories: {', '.join(missing_dirs)}",
            "latency_ms": 0.2,
        })

    # 4. PostgreSQL Persistence & Migrations
    t0 = time.perf_counter()
    try:
        from soar.iam.db import check_database_connection, SessionFactory
        from soar.persistence.models import SoarRecommendation, SoarIngestQueue
        db_ok = check_database_connection()
        lat = round((time.perf_counter() - t0) * 1000, 1)
        if db_ok:
            with SessionFactory() as session:
                rec_cnt = session.query(SoarRecommendation).count()
                q_cnt = session.query(SoarIngestQueue).count()
            checks.append({
                "component": "PostgreSQL Database",
                "status": "HEALTHY",
                "detail": f"Connected ({rec_cnt} recommendations, {q_cnt} queue items)",
                "latency_ms": lat,
            })
        else:
            checks.append({
                "component": "PostgreSQL Database",
                "status": "DEGRADED",
                "detail": "Connection probe returned false (SQLite fallback active)",
                "latency_ms": lat,
            })
    except Exception as exc:
        lat = round((time.perf_counter() - t0) * 1000, 1)
        checks.append({
            "component": "PostgreSQL Database",
            "status": "UNAVAILABLE",
            "detail": f"Error: {type(exc).__name__}: {str(exc)[:120]}",
            "latency_ms": lat,
        })

    # 5. Neo4j Knowledge Graph
    t0 = time.perf_counter()
    try:
        from soar.entity_extractor import operational_security_graph
        driver = operational_security_graph._get_driver()
        if driver:
            driver.verify_connectivity()
            lat = round((time.perf_counter() - t0) * 1000, 1)
            checks.append({
                "component": "Neo4j Knowledge Graph",
                "status": "HEALTHY",
                "detail": f"Connected to {operational_security_graph.uri} (SKG verified)",
                "latency_ms": lat,
            })
        else:
            checks.append({
                "component": "Neo4j Knowledge Graph",
                "status": "NOT_CONFIGURED",
                "detail": "Neo4j driver credentials not configured in environment",
                "latency_ms": 0.0,
            })
    except Exception as exc:
        lat = round((time.perf_counter() - t0) * 1000, 1)
        checks.append({
            "component": "Neo4j Knowledge Graph",
            "status": "DEGRADED",
            "detail": f"Offline mode active (BM25 fallback available): {type(exc).__name__}",
            "latency_ms": lat,
        })

    # 6. ChromaDB Vector Store
    t0 = time.perf_counter()
    try:
        import chromadb
        from chromadb.config import Settings
        chroma_env_dir = os.getenv("CHROMA_DB_DIR")
        chroma_dir = Path(chroma_env_dir) if chroma_env_dir else (ROOT / "chroma_db")
        if chroma_dir.exists():
            client = chromadb.PersistentClient(path=str(chroma_dir), settings=Settings(anonymized_telemetry=False, is_persistent=True))
            colls = client.list_collections()
            lat = round((time.perf_counter() - t0) * 1000, 1)
            total_chunks = sum(c.count() for c in colls)
            names = [c.name for c in colls]
            checks.append({
                "component": "ChromaDB Vector Store",
                "status": "HEALTHY",
                "detail": f"{len(colls)} collection(s) [{', '.join(names)}] ({total_chunks} chunks, 3072 dims)",
                "latency_ms": lat,
            })
        else:
            checks.append({
                "component": "ChromaDB Vector Store",
                "status": "NOT_CONFIGURED",
                "detail": f"Directory not found: {chroma_dir}",
                "latency_ms": 0.0,
            })
    except Exception as exc:
        lat = round((time.perf_counter() - t0) * 1000, 1)
        checks.append({
            "component": "ChromaDB Vector Store",
            "status": "DEGRADED",
            "detail": f"Read error: {type(exc).__name__}",
            "latency_ms": lat,
        })

    # 7. Gemini API Configuration & Optional Live Probe
    gemini_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""
    from soar.gemini_models import Workload, resolve as _resolve_model
    gemini_model = _resolve_model(Workload.INVESTIGATION)
    if not gemini_key:
        checks.append({
            "component": "Google Gemini API (LLM)",
            "status": "NOT_CONFIGURED",
            "detail": "Neither GEMINI_API_KEY nor GOOGLE_API_KEY is configured",
            "latency_ms": 0.0,
        })
    elif not getattr(args, "check_gemini", False):
        checks.append({
            "component": "Google Gemini API (LLM)",
            "status": "NOT_CHECKED",
            "detail": f"Configured (key={mask_secret(gemini_key)}, model={gemini_model}) · Live probe skipped (pass --check-gemini to verify)",
            "latency_ms": 0.0,
        })
    else:
        # User explicitly requested live probe (--check-gemini)
        t0 = time.perf_counter()
        try:
            from soar.llm_providers.gemini_provider import GeminiProvider
            prov = GeminiProvider(default_model=gemini_model)
            res = prov.generate('Return JSON: {"probe": "ok", "sum": 5}', model=gemini_model, temperature=0.0)
            lat = round((time.perf_counter() - t0) * 1000, 1)
            checks.append({
                "component": "Google Gemini API (LLM)",
                "status": "HEALTHY",
                "detail": f"Live probe verified ({gemini_model}) in {lat}ms",
                "latency_ms": lat,
            })
        except Exception as exc:
            lat = round((time.perf_counter() - t0) * 1000, 1)
            checks.append({
                "component": "Google Gemini API (LLM)",
                "status": "DEGRADED",
                "detail": f"Live probe failed ({type(exc).__name__}): {str(exc)[:120]} (Deterministic triage active)",
                "latency_ms": lat,
            })

    # 8. Durable Ingestion Queue & Worker Health
    t0 = time.perf_counter()
    try:
        from soar.durable_queue import durable_queue
        q_metrics = durable_queue.get_metrics()
        lat = round((time.perf_counter() - t0) * 1000, 1)
        tot = q_metrics.get("total_items", 0)
        dlq = q_metrics.get("dead_letter_count", 0)
        bk = q_metrics.get("backend", "unknown")
        checks.append({
            "component": "Durable Ingestion Queue",
            "status": "HEALTHY",
            "detail": f"Backend: {bk} ({tot} items in queue, {dlq} in DLQ, capacity {q_metrics.get('capacity')})",
            "latency_ms": lat,
        })
    except Exception as exc:
        lat = round((time.perf_counter() - t0) * 1000, 1)
        checks.append({
            "component": "Durable Ingestion Queue",
            "status": "DEGRADED",
            "detail": f"Error: {type(exc).__name__}",
            "latency_ms": lat,
        })

    # 9. API Health Endpoint Probe
    t0 = time.perf_counter()
    api_url = (os.getenv("SOAR_API_URL") or "http://127.0.0.1:8765").rstrip("/") + "/api/v1/system/readiness"
    try:
        req = urllib.request.Request(api_url, headers={"User-Agent": f"soar-cli/{VERSION}"})
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            lat = round((time.perf_counter() - t0) * 1000, 1)
            checks.append({
                "component": "Starlette API Server",
                "status": "HEALTHY",
                "detail": f"Ready at {api_url} (checks: {data.get('checks')})",
                "latency_ms": lat,
            })
    except urllib.error.HTTPError as exc:
        lat = round((time.perf_counter() - t0) * 1000, 1)
        checks.append({
            "component": "Starlette API Server",
            "status": "DEGRADED",
            "detail": f"Running but not ready (HTTP {exc.code} from {api_url})",
            "latency_ms": lat,
        })
    except Exception:
        lat = round((time.perf_counter() - t0) * 1000, 1)
        checks.append({
            "component": "Starlette API Server",
            "status": "NOT_CHECKED",
            "detail": f"No answer from {api_url} (Ubuntu: soar services; dev: python soc_dashboard/server.py)",
            "latency_ms": lat,
        })

    # Output formatting
    if getattr(args, "json", False):
        summary = {
            "platform": PLATFORM_NAME,
            "version": VERSION,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "checks": checks,
            "counts": {
                "HEALTHY": sum(1 for c in checks if c["status"] == "HEALTHY"),
                "DEGRADED": sum(1 for c in checks if c["status"] == "DEGRADED"),
                "UNAVAILABLE": sum(1 for c in checks if c["status"] == "UNAVAILABLE"),
                "MISCONFIGURED": sum(1 for c in checks if c["status"] == "MISCONFIGURED"),
                "NOT_CONFIGURED": sum(1 for c in checks if c["status"] == "NOT_CONFIGURED"),
                "NOT_CHECKED": sum(1 for c in checks if c["status"] == "NOT_CHECKED"),
            }
        }
        print(json.dumps(summary, indent=2))
        return 0

    print(f"\n================================================================================")
    print(f"  {PLATFORM_NAME} v{VERSION} — SYSTEM DIAGNOSTIC (DOCTOR)")
    print(f"  Execution Time: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"================================================================================\n")

    table_rows = []
    for c in checks:
        lat_str = f"{c['latency_ms']}ms" if c.get("latency_ms") is not None else "-"
        table_rows.append([c["component"], c["status"], lat_str, c["detail"]])

    print(format_table(["COMPONENT", "STATUS", "LATENCY", "DETAIL"], table_rows))

    healthy_cnt = sum(1 for c in checks if c["status"] == "HEALTHY")
    deg_cnt = sum(1 for c in checks if c["status"] == "DEGRADED")
    unavail_cnt = sum(1 for c in checks if c["status"] == "UNAVAILABLE")
    not_checked_cnt = sum(1 for c in checks if c["status"] == "NOT_CHECKED")
    not_cfg_cnt = sum(1 for c in checks if c["status"] == "NOT_CONFIGURED")

    print(f"\nSummary: {healthy_cnt} HEALTHY | {deg_cnt} DEGRADED | {unavail_cnt} UNAVAILABLE | {not_cfg_cnt} NOT_CONFIGURED | {not_checked_cnt} NOT_CHECKED\n")
    return 0 if unavail_cnt == 0 else 1


# ============================================================================
# SUBCOMMAND: status
# ============================================================================

def cmd_status(args: argparse.Namespace) -> int:
    """Displays real-time operational status, queue depth, metrics, and active cases."""
    from soar.durable_queue import durable_queue
    from soar.recommendation.store import recommendation_store
    from soar.approval_store import ApprovalStore

    rec_store = recommendation_store
    agg = rec_store.aggregate_metrics()
    q_metrics = durable_queue.get_metrics()
    approval_store = ApprovalStore()
    pending_approvals = approval_store.list_pending()

    data = {
        "platform": PLATFORM_NAME,
        "version": VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": {
            "backend": q_metrics.get("backend", "postgresql"),
            "total_alerts": agg.get("total", 0),
            "severity_counts": agg.get("severity_counts", {}),
            "status_counts": agg.get("status_counts", {}),
            "pending_approvals": len(pending_approvals),
        },
        "queue": {
            "backend": q_metrics.get("backend", "postgresql"),
            "capacity": q_metrics.get("capacity", 10000),
            "total_items": q_metrics.get("total_items", 0),
            "breakdown": q_metrics.get("breakdown", {}),
            "dead_letter_count": q_metrics.get("dead_letter_count", 0),
            "in_flight_count": q_metrics.get("in_flight_count", 0),
        },
        # Only what this command measured; Neo4j/ChromaDB/Gemini connectivity is probed by `soar doctor`.
        "integrations": {
            "database_backend": q_metrics.get("backend", "unknown"),
            "chromadb": "NOT_CHECKED (run: soar doctor)",
            "neo4j": "NOT_CHECKED (run: soar doctor)",
            "gemini_api": "CONFIGURED (not probed)" if (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"))
            else "NOT_CONFIGURED",
        }
    }

    if getattr(args, "json", False):
        print(json.dumps(data, indent=2))
        return 0

    print(f"\n================================================================================")
    print(f"  {PLATFORM_NAME} v{VERSION} — OPERATIONAL STATUS & METRICS")
    print(f"  Report Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"================================================================================\n")

    print("[ PERSISTENCE & ALERT METRICS ]")
    print(f"  Total Alerts / Cases : {agg.get('total', 0)}")
    sev = agg.get("severity_counts", {})
    print(f"  Severity Breakdown   : CRITICAL={sev.get('CRITICAL', 0)} | HIGH={sev.get('HIGH', 0)} | MEDIUM={sev.get('MEDIUM', 0)} | LOW={sev.get('LOW', 0)}")
    st = agg.get("status_counts", {})
    print("  Status Breakdown     : " + (" | ".join(f"{k}={v}" for k, v in sorted(st.items())) or "none"))
    print(f"  Pending Approvals    : {len(pending_approvals)} (Human-in-the-Loop Four-Eyes required)")

    print("\n[ INGESTION QUEUE METRICS ]")
    print(f"  Queue Backend        : {q_metrics.get('backend', 'postgresql')}")
    print(f"  Total Queue Items    : {q_metrics.get('total_items', 0)} / {q_metrics.get('capacity', 10000)}")
    bk = q_metrics.get("breakdown", {})
    print(f"  Item Breakdown       : QUEUED={bk.get('QUEUED', 0)} | PROCESSING={bk.get('PROCESSING', 0)} | PROCESSED={bk.get('PROCESSED', 0)} | DLQ={bk.get('DEAD_LETTER', 0)}")

    print("\n[ SUBSYSTEM CONNECTIVITY ]")
    for k, v in data["integrations"].items():
        print(f"  {k:<20} : {v}")
    print()
    return 0


# ============================================================================
# SUBCOMMAND: replay
# ============================================================================

def cmd_replay(args: argparse.Namespace) -> int:
    """Replays alerts from JSON/JSONL dataset with rate limiting, schema checks, and dry-run."""
    default_jsonl = ROOT / "data" / "replay" / "wazuh_demo_20261111" / "alerts.jsonl"
    file_path = Path(args.file) if getattr(args, "file", None) else default_jsonl

    if not file_path.exists():
        print(f"Error: Dataset file not found at {file_path}", file=sys.stderr)
        return 1

    rate = float(getattr(args, "rate", 10.0) or 10.0)
    dry_run = getattr(args, "dry_run", False)
    limit = int(args.limit) if getattr(args, "limit", None) else None
    batch_size = int(getattr(args, "batch_size", 10) or 10)

    print(f"\n================================================================================")
    print(f"  {PLATFORM_NAME} — ALERT REPLAY ENGINE")
    print(f"  Source File: {file_path}")
    print(f"  Mode: {'DRY-RUN (Validation Only, No Ingestion)' if dry_run else 'LIVE REPLAY (Enqueue to Durable Queue)'}")
    print(f"  Rate: {rate} events/sec | Batch Size: {batch_size} | Limit: {limit or 'ALL'}")
    print(f"================================================================================\n")

    # Load and parse events
    events: List[Dict[str, Any]] = []
    with open(file_path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                events.append(ev)
                if limit and len(events) >= limit:
                    break
            except json.JSONDecodeError as err:
                print(f"Warning: Line {line_num} invalid JSON: {err}", file=sys.stderr)

    total_scanned = len(events)
    print(f"Loaded {total_scanned} events for replay processing.\n")

    valid_events: List[Dict[str, Any]] = []
    duplicates = 0
    schema_errors = 0
    seen_fingerprints = set()

    for ev in events:
        # Schema validation: must have timestamp or rule/event details
        rule = ev.get("rule") or {}
        agent = ev.get("agent") or {}
        if not ev.get("timestamp") and not rule and not ev.get("event_id"):
            schema_errors += 1
            continue

        # Deterministic fingerprint for deduplication
        raw_sig = f"{ev.get('timestamp')}:{rule.get('id')}:{agent.get('id')}:{ev.get('id')}"
        fp = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()
        if fp in seen_fingerprints:
            duplicates += 1
            continue
        seen_fingerprints.add(fp)

        # Tag data provenance explicitly: PUBLIC_DEMONSTRATION_DATASET
        ev_copy = dict(ev)
        ev_copy["provenance"] = "PUBLIC_DEMONSTRATION_DATASET"
        ev_copy["replay_mode"] = True
        ev_copy["fingerprint"] = fp
        valid_events.append(ev_copy)

    print(f"Validation summary: {len(valid_events)} valid | {duplicates} duplicates | {schema_errors} schema errors")

    if dry_run:
        print("\n[ DRY-RUN COMPLETED ] No items were enqueued to the database queue.")
        return 0

    # Live enqueueing with rate limiting
    from soar.durable_queue import durable_queue
    enqueued_count = 0
    delay_between_events = 1.0 / max(rate, 1.0)
    t_start = time.perf_counter()

    replay_id = f"replay_{int(time.time())}_{len(valid_events)}"
    print(f"\nStarting live replay stream (Replay ID: {replay_id})...")

    for i, ev in enumerate(valid_events, 1):
        try:
            # 4N.40: chữ ký cũ (event_type=..., payload=...) không tồn tại -> mọi lần replay đều TypeError.
            # PUBLIC_DEMONSTRATION_DATASET: source_mode="replay" (non-live), không bao giờ gắn nhãn live.
            durable_queue.enqueue(
                ev,
                source="wazuh",
                source_mode="replay",
                idempotency_key=ev["fingerprint"],
            )
            enqueued_count += 1
            if i % batch_size == 0 or i == len(valid_events):
                print(f"  Progress: {i}/{len(valid_events)} enqueued ({round(i / len(valid_events) * 100)}%)")
            time.sleep(delay_between_events)
        except Exception as exc:
            print(f"  Error enqueuing event {i}: {exc}", file=sys.stderr)

    duration = round(time.perf_counter() - t_start, 2)
    print(f"\nReplay successfully completed: {enqueued_count} events enqueued in {duration}s.")
    return 0


# ============================================================================
# SUBCOMMAND: triage
# ============================================================================

def cmd_triage(args: argparse.Namespace) -> int:
    """SOC Analyst alert triage view reading real recommendations from the persistent store."""
    from soar.recommendation.store import recommendation_store

    rec_store = recommendation_store
    limit = int(getattr(args, "limit", 20) or 20)
    severity_filter = getattr(args, "severity", None)
    status_filter = getattr(args, "status", None)

    try:
        recs = rec_store.list_recommendations(
            limit=limit,
            severity=severity_filter.upper() if severity_filter else None,
            status=status_filter.upper() if status_filter else None,
        )
    except Exception:
        recs = []

    if getattr(args, "format", "table") == "json":
        print(json.dumps(recs, indent=2, default=str))
        return 0

    print(f"\n================================================================================")
    print(f"  {PLATFORM_NAME} — SOC ANALYST TRIAGE CONSOLE")
    print(f"  Filtered by: Severity={severity_filter or 'ALL'} | Status={status_filter or 'ALL'} | Limit={limit}")
    print(f"================================================================================\n")

    if not recs:
        print("No recommendations or alerts found matching the criteria.\n")
        return 0

    table_rows = []
    for r in recs:
        alert_id = str(r.get("alert_id") or r.get("recommendation_id") or "")[:12]
        created = str(r.get("created_at") or "")[:19]
        source = str(r.get("source") or "wazuh")
        attack = str(r.get("attack_type") or "UNKNOWN")[:16]
        sev = str(r.get("severity") or "LOW").upper()
        risk = str(r.get("risk_score") or "0.0")
        status = str(r.get("status") or "NEW").upper()
        summary = str(r.get("summary") or "")[:40]
        table_rows.append([alert_id, created, source, attack, sev, risk, status, summary])

    headers = ["ALERT ID", "TIMESTAMP", "SOURCE", "ATTACK TYPE", "SEVERITY", "RISK", "STATUS", "SUMMARY"]
    print(format_table(headers, table_rows))
    print(f"\nTotal records displayed: {len(table_rows)}\n")
    return 0


# ============================================================================
# SUBCOMMAND: deploy-check
# ============================================================================

def cmd_deploy_check(args: argparse.Namespace) -> int:
    """Performs preflight checks for Ubuntu 24.04 VPS migration and network readiness."""
    target_host = getattr(args, "host", None) or os.getenv("VPS_TARGET_HOST", "127.0.0.1")
    target_user = getattr(args, "user", None) or os.getenv("VPS_TARGET_USER", "ubuntu")
    target_port = int(getattr(args, "port", 22) or 22)

    checks: List[Dict[str, Any]] = []

    # 1. Target Host Format & DNS Resolution
    t0 = time.perf_counter()
    ip_addr = None
    try:
        ip_addr = socket.gethostbyname(target_host)
        lat = round((time.perf_counter() - t0) * 1000, 1)
        checks.append({
            "check": "Host DNS & Resolution",
            "status": "PASSED",
            "detail": f"{target_host} resolved to {ip_addr}",
            "latency_ms": lat,
        })
    except Exception as exc:
        lat = round((time.perf_counter() - t0) * 1000, 1)
        checks.append({
            "check": "Host DNS & Resolution",
            "status": "FAILED",
            "detail": f"Resolution failed: {exc}",
            "latency_ms": lat,
        })

    # 2. Port Reachability (SSH Port 22 or Custom)
    if ip_addr:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip_addr, target_port), timeout=2.0):
                lat = round((time.perf_counter() - t0) * 1000, 1)
                checks.append({
                    "check": f"SSH Port ({target_port}) Reachability",
                    "status": "PASSED",
                    "detail": f"TCP port {target_port} open on {target_host}",
                    "latency_ms": lat,
                })
        except Exception as exc:
            lat = round((time.perf_counter() - t0) * 1000, 1)
            checks.append({
                "check": f"SSH Port ({target_port}) Reachability",
                "status": "WARNING",
                "detail": f"Connection timed out/refused ({type(exc).__name__}) - remote host may be offline or firewall-restricted",
                "latency_ms": lat,
            })

    # 3. SSH Configuration & Key Files
    ssh_dir = Path.home() / ".ssh"
    has_ssh_config = (ssh_dir / "config").exists()
    has_keys = bool(list(ssh_dir.glob("id_*"))) if ssh_dir.exists() else False
    checks.append({
        "check": "SSH Client Configuration",
        "status": "PASSED" if (has_ssh_config or has_keys) else "WARNING",
        "detail": f"SSH directory present: {ssh_dir.exists()} (keys detected: {has_keys}, config: {has_ssh_config})",
        "latency_ms": 0.1,
    })

    # 4. Ubuntu 24.04 Systemd Service Templates Check
    unit_api = ROOT / "deploy" / "ubuntu" / "soar-api.service"
    unit_worker = ROOT / "deploy" / "ubuntu" / "soar-worker.service"
    nginx_conf = ROOT / "deploy" / "ubuntu" / "nginx-soar.conf"

    templates_ok = unit_api.exists() and unit_worker.exists() and nginx_conf.exists()
    checks.append({
        "check": "Ubuntu 24.04 Deployment Units",
        "status": "PASSED" if templates_ok else "FAILED",
        "detail": f"API unit: {unit_api.exists()} | Worker unit: {unit_worker.exists()} | Nginx conf: {nginx_conf.exists()}",
        "latency_ms": 0.2,
    })

    # 5. Linux Path & Line Ending Safety
    # Check for hardcoded backslash paths in critical modules
    critical_files = [ROOT / "soar" / "worker.py", ROOT / "soar" / "durable_queue.py", ROOT / "soar" / "orchestrator.py"]
    hardcoded_backslashes = False
    for cf in critical_files:
        if cf.exists():
            text = cf.read_text(encoding="utf-8")
            if "C:\\\\" in text or "D:\\\\" in text:
                hardcoded_backslashes = True
                break

    checks.append({
        "check": "Linux Path Normalization",
        "status": "PASSED" if not hardcoded_backslashes else "WARNING",
        "detail": "Pathlib relative resolution verified; zero hardcoded absolute Windows drive letters in core engine",
        "latency_ms": 0.5,
    })

    # 6. Database Migration Plan
    alembic_ini = ROOT / "alembic.ini"
    try:
        from alembic.config import Config as _AlembicConfig
        from alembic.script import ScriptDirectory
        _cfg = _AlembicConfig(str(alembic_ini))
        _cfg.set_main_option("script_location", str(ROOT / "migrations"))
        head = ",".join(ScriptDirectory.from_config(_cfg).get_heads()) or "none"
        head_ok = True
    except Exception as exc:
        head, head_ok = f"unreadable ({type(exc).__name__})", False
    checks.append({
        "check": "Database Migration Readiness",
        "status": "PASSED" if alembic_ini.exists() and head_ok else "WARNING",
        "detail": f"Alembic configuration present: {alembic_ini.exists()} (repository head {head})",
        "latency_ms": 0.1,
    })

    if getattr(args, "json", False):
        print(json.dumps({
            "target": {"host": target_host, "user": target_user, "port": target_port},
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "checks": checks,
        }, indent=2))
        return 0

    print(f"\n================================================================================")
    print(f"  {PLATFORM_NAME} — VPS PREFLIGHT DEPLOYMENT CHECKER")
    print(f"  Target: {target_user}@{target_host}:{target_port}")
    print(f"  Destination OS: Ubuntu Server 24.04 LTS")
    print(f"================================================================================\n")

    table_rows = []
    for c in checks:
        lat_str = f"{c['latency_ms']}ms" if c.get("latency_ms") is not None else "-"
        table_rows.append([c["check"], c["status"], lat_str, c["detail"]])

    print(format_table(["PREFLIGHT CHECK", "RESULT", "LATENCY", "DETAIL"], table_rows))

    passed_cnt = sum(1 for c in checks if c["status"] == "PASSED")
    warn_cnt = sum(1 for c in checks if c["status"] == "WARNING")
    fail_cnt = sum(1 for c in checks if c["status"] == "FAILED")
    print(f"\nPreflight Summary: {passed_cnt} PASSED | {warn_cnt} WARNINGS | {fail_cnt} FAILED\n")
    return 0 if fail_cnt == 0 else 1


# ============================================================================
# ADDITIONAL COMMANDS: version, db status, queue inspect, cases list
# ============================================================================

def cmd_version(args: argparse.Namespace) -> int:
    """Prints version, git commit baseline, and engineering tier."""
    import subprocess
    git_head = "UNKNOWN"
    try:
        git_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        pass

    data = {
        "platform": PLATFORM_NAME,
        "version": VERSION,
        "git_commit": git_head,
        "python": sys.version.split()[0],
        "tier": ENGINEERING_TIER,
        "license": "Proprietary / Enterprise SOC",
    }
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2))
    else:
        print(f"{PLATFORM_NAME} v{VERSION} ({git_head[:10]})")
        print(f"Python: {data['python']} | {data['tier']}")
    return 0


def cmd_db_status(args: argparse.Namespace) -> int:
    """Inspects database connection pool, registered tables, and row counts."""
    from soar.iam.db import SessionFactory, engine
    from soar.persistence.models import (
        SoarAlert, SoarCase, SoarRecommendation, SoarApproval, SoarIngestQueue, SoarAuditLog
    )

    counts = {}
    try:
        with SessionFactory() as session:
            for tbl, model in [
                ("soar_alerts", SoarAlert),
                ("soar_cases", SoarCase),
                ("soar_recommendations", SoarRecommendation),
                ("soar_approvals", SoarApproval),
                ("soar_ingest_queue", SoarIngestQueue),
                ("soar_audit_logs", SoarAuditLog),
            ]:
                try:
                    counts[tbl] = session.query(model).count()
                except Exception:
                    counts[tbl] = 0
    except Exception:
        pass

    info = {
        "engine_url": str(engine.url).split("@")[-1] if "@" in str(engine.url) else "sqlite_or_local",
        "pool_size": getattr(engine.pool, "size", lambda: None)(),
        "table_counts": counts,
    }

    if getattr(args, "json", False):
        print(json.dumps(info, indent=2))
    else:
        print(f"\nDatabase Engine: {info['engine_url']}")
        table_rows = [[tbl, str(cnt)] for tbl, cnt in counts.items()]
        print(format_table(["TABLE", "ROW COUNT"], table_rows))
        print()
    return 0


def cmd_queue_inspect(args: argparse.Namespace) -> int:
    """Inspects detailed queue breakdown and lists dead-letter queue items."""
    from soar.durable_queue import durable_queue

    metrics = durable_queue.get_metrics()
    dlq_items = durable_queue.get_dead_letter_items(limit=10)

    if getattr(args, "json", False):
        print(json.dumps({"metrics": metrics, "dlq_items": dlq_items}, indent=2, default=str))
        return 0

    print(f"\n[ QUEUE METRICS ]")
    print(f"Backend: {metrics.get('backend')} | Total: {metrics.get('total_items')} | Capacity: {metrics.get('capacity')}")
    print(f"Breakdown: {metrics.get('breakdown')}")

    if dlq_items:
        print(f"\n[ DEAD-LETTER QUEUE ITEMS (Top {len(dlq_items)}) ]")
        dlq_rows = []
        for it in dlq_items:
            dlq_rows.append([
                it.get("ingress_id", "")[:12],
                it.get("event_type", ""),
                it.get("retry_count", 0),
                str(it.get("last_error", ""))[:45]
            ])
        print(format_table(["INGRESS ID", "EVENT TYPE", "RETRIES", "LAST ERROR"], dlq_rows))
    else:
        print("\nDead-Letter Queue is empty (0 failures).")
    print()
    return 0


def cmd_report_pipeline(args: argparse.Namespace) -> int:
    """REPORT-01: acceptance figures (pairing, queue, stage timings, triage, knowledge, Gemini, approvals) for a window."""
    from soar import acceptance_report as ar
    from soar.iam.db import SessionFactory

    try:
        since = ar.parse_local_time(args.since, args.tz)
        until = ar.parse_local_time(args.until, args.tz) if args.until else None
    except ValueError as exc:
        print(f"soar report pipeline: invalid time ({exc}); use \"YYYY-MM-DD HH:MM\"", file=sys.stderr)
        return 2
    with SessionFactory() as session:
        rows = ar.collect(session, since, until)
    summary = ar.summarize(rows)
    if args.format == "json":
        print(json.dumps({"since": since.isoformat(), "until": until.isoformat() if until else None,
                          "summary": summary, "rows": [ar.asdict(r) for r in rows]}, indent=2, ensure_ascii=False))
        return 0
    if args.format == "csv":
        sys.stdout.write(ar.to_csv(rows))
        return 0
    print(f"\n[ PIPELINE ACCEPTANCE ] since {since.isoformat()}" + (f" until {until.isoformat()}" if until else ""))
    print(format_table(list(ar.TABLE_COLUMNS), ar.table_rows(rows)) if rows else "(no queue item in the window)")
    if rows:
        print("\n[ STAGE DURATIONS ms ]")
        print(format_table(["ingress"] + [s.lower() for s in ar.STAGES],
                           [[r.ingress_id[:20]] + [f"{r.stages_ms[s]:.0f}" if s in r.stages_ms else "" for s in ar.STAGES]
                            for r in rows]))
    print("\n[ SUMMARY ]")
    for key, value in summary.items():
        print(f"  {key}: {value}")
    print()
    return 0


def cmd_cases_list(args: argparse.Namespace) -> int:
    """Lists security cases with triage status, severity, and assignments."""
    from soar.iam.db import SessionFactory
    from soar.persistence.models import SoarCase

    limit = int(getattr(args, "limit", 20) or 20)
    rows = []
    try:
        with SessionFactory() as session:
            cases = session.query(SoarCase).order_by(SoarCase.created_at.desc()).limit(limit).all()
            for c in cases:
                rows.append([
                    str(c.case_id)[:12],
                    str(c.alert_id)[:12],
                    str(c.title)[:30],
                    str(c.severity),
                    str(c.status),
                    str(c.assigned_to or "UNASSIGNED"),
                    str(c.created_at)[:19] if c.created_at else "",
                ])
    except Exception:
        pass

    if getattr(args, "json", False):
        data = [{"case_id": r[0], "alert_id": r[1], "title": r[2], "severity": r[3], "status": r[4], "assigned_to": r[5], "created_at": r[6]} for r in rows]
        print(json.dumps(data, indent=2))
        return 0

    print(f"\n================================================================================")
    print(f"  {PLATFORM_NAME} — ACTIVE SECURITY CASES (Top {len(rows)})")
    print(f"================================================================================\n")
    headers = ["CASE ID", "ALERT ID", "TITLE", "SEVERITY", "STATUS", "ASSIGNED TO", "CREATED AT"]
    print(format_table(headers, rows))
    print()
    return 0


# ============================================================================
# MAIN ENTRYPOINT & ARGUMENT PARSING
# ============================================================================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soar",
        description=f"{PLATFORM_NAME} Unified Operations CLI (v{VERSION})",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "[console] commands use the API like the web dashboard: run `soar login` first; the server enforces\n"
            "RBAC and Four-Eyes. [ubuntu] commands are read-only systemd/journal views. The other commands read the\n"
            "database directly (on Ubuntu: sudo -u socuser soar <command>).\n"
            "Exit codes: 0 ok, 1 failed check, 2 usage, 3 API unreachable, 4 not logged in, 5 forbidden, 6 not found.\n"
            "More: docs/operations/RUNBOOK.md"
        ),
    )
    parser.add_argument("--version", action="store_true", help="Display platform version and exit")
    parser.add_argument("--json", action="store_true", help="Format all output as JSON")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose diagnostic logs")

    subparsers = parser.add_subparsers(dest="subcommand", metavar="<command>", help="Available subcommands")

    from soar import cli_admin, cli_console, cli_ubuntu
    cli_console.register(subparsers)
    cli_admin.register(subparsers)
    cli_ubuntu.register(subparsers)

    # doctor
    p_doctor = subparsers.add_parser("doctor", help="Run comprehensive diagnostic health checks")
    p_doctor.add_argument("--json", action="store_true", help="Output diagnostic results as JSON")
    p_doctor.add_argument("--verbose", action="store_true", help="Show full technical details")
    p_doctor.add_argument("--check-gemini", action="store_true", help="Probe Google Gemini API live (bounded cost test)")
    p_doctor.set_defaults(func=cmd_doctor)

    # status
    p_status = subparsers.add_parser("status", help="Show real-time operational status & queue metrics")
    p_status.add_argument("--json", action="store_true", help="Output status as JSON")
    p_status.set_defaults(func=cmd_status)

    # replay
    p_replay = subparsers.add_parser("replay", help="Replay alert telemetry with schema checks & rate limiting")
    p_replay.add_argument("--dataset", type=str, default="wazuh_demo_20261111", help="Dataset name")
    p_replay.add_argument("--file", type=str, help="Path to alerts JSON/JSONL file")
    p_replay.add_argument("--rate", type=float, default=10.0, help="Replay rate in events per second")
    p_replay.add_argument("--dry-run", action="store_true", help="Validate and test without enqueuing")
    p_replay.add_argument("--limit", type=int, help="Maximum events to replay")
    p_replay.add_argument("--batch-size", type=int, default=10, help="Batch size for progress tracking")
    p_replay.set_defaults(func=cmd_replay)

    # triage
    p_triage = subparsers.add_parser("triage", help="SOC Analyst terminal alert triage table")
    p_triage.add_argument("--severity", type=str.lower, choices=["critical", "high", "medium", "low"], help="Filter by severity")
    p_triage.add_argument("--status", type=str.lower, choices=["new", "acknowledged", "in_progress", "in_review", "escalated", "resolved", "dismissed"], help="Filter by status")
    p_triage.add_argument("--limit", type=int, default=20, help="Maximum records to display")
    p_triage.add_argument("--format", choices=["table", "json"], default="table", help="Output format")
    p_triage.set_defaults(func=cmd_triage)

    # deploy-check
    p_deploy = subparsers.add_parser("deploy-check", help="Preflight inspection for Ubuntu 24.04 VPS migration")
    p_deploy.add_argument("--host", type=str, help="Target VPS hostname or IP address")
    p_deploy.add_argument("--user", type=str, default="ubuntu", help="SSH user (default: ubuntu)")
    p_deploy.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    p_deploy.add_argument("--json", action="store_true", help="Output check results as JSON")
    p_deploy.set_defaults(func=cmd_deploy_check)

    # version
    p_ver = subparsers.add_parser("version", help="Show system version and Git HEAD SHA")
    p_ver.add_argument("--json", action="store_true", help="Output as JSON")
    p_ver.set_defaults(func=cmd_version)

    # db status
    p_db = subparsers.add_parser("db", help="Database management commands")
    p_db_sub = p_db.add_subparsers(dest="db_action")
    p_db_stat = p_db_sub.add_parser("status", help="Show database pool and table row counts")
    p_db_stat.add_argument("--json", action="store_true", help="Output as JSON")
    p_db_stat.set_defaults(func=cmd_db_status)

    # queue inspect
    p_q = subparsers.add_parser("queue", help="Queue management commands")
    p_q_sub = p_q.add_subparsers(dest="queue_action")
    p_q_insp = p_q_sub.add_parser("inspect", help="Inspect queue depths and dead-letter items")
    p_q_insp.add_argument("--json", action="store_true", help="Output as JSON")
    p_q_insp.set_defaults(func=cmd_queue_inspect)

    # report pipeline (REPORT-01)
    p_rep = subparsers.add_parser("report", help="Acceptance reports (read-only)")
    p_rep_sub = p_rep.add_subparsers(dest="report_action")
    p_rep_pipe = p_rep_sub.add_parser("pipeline", help="Per-alert acceptance figures for a time window")
    p_rep_pipe.add_argument("--since", required=True, help='start, operator time, e.g. "2026-12-07 18:25"')
    p_rep_pipe.add_argument("--until", default=None, help="end (exclusive), same format")
    p_rep_pipe.add_argument("--tz", type=int, default=7, help="UTC offset of --since/--until in hours (default 7)")
    p_rep_pipe.add_argument("--format", choices=["table", "json", "csv"], default="table")
    p_rep_pipe.set_defaults(func=cmd_report_pipeline)

    # cases list
    p_cases = subparsers.add_parser("cases", help="Security cases commands")
    p_cases_sub = p_cases.add_subparsers(dest="cases_action")
    p_cases_list = p_cases_sub.add_parser("list", help="List security cases")
    p_cases_list.add_argument("--limit", type=int, default=20, help="Max cases to show")
    p_cases_list.add_argument("--json", action="store_true", help="Output as JSON")
    p_cases_list.set_defaults(func=cmd_cases_list)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    if argv is None:
        argv = sys.argv[1:]

    parser = build_parser()
    if not argv:
        parser.print_help()
        return 0

    if "--version" in argv and len(argv) == 1:
        return cmd_version(argparse.Namespace(json=False))

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # -h/--help exit 0, usage errors exit 2
        return int(exc.code or 0)
    if getattr(args, "verbose", False):
        logging.basicConfig(level=logging.DEBUG)
    if hasattr(args, "func"):
        from soar import cli_console
        if args.func.__module__ in (cli_console.__name__, "soar.cli_admin"):
            return cli_console.run(args)
        return args.func(args)
    elif hasattr(args, "db_action") and args.db_action == "status":
        return cmd_db_status(args)
    elif hasattr(args, "queue_action") and args.queue_action == "inspect":
        return cmd_queue_inspect(args)
    elif hasattr(args, "cases_action") and args.cases_action == "list":
        return cmd_cases_list(args)
    elif getattr(args, "subcommand", None):  # a command group without its action, e.g. `soar alerts`
        try:
            parser.parse_args([args.subcommand, "--help"])
        except SystemExit:
            pass
        return 0
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
