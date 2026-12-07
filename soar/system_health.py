"""
soar/system_health.py
Kiểm tra sức khỏe hệ thống cho người vận hành SOC — CHỈ ĐỌC.

Mỗi thành phần được đánh giá ở 4 mức tách biệt (không suy diễn mức cao từ mức thấp):
  reachable            : kết nối được (TCP/HTTP/file tồn tại)
  authenticated        : xác thực thành công (nếu có xác thực)
  operational          : thực hiện được thao tác đọc cơ bản (vd SELECT count, RETURN 1, /api/health JSON)
  integration_verified : pipeline SOAR đã thực sự dùng thành phần này thành công (không suy ra từ HTTP 200)

Giá trị: YES / NO / NOT_CHECKED / N/A. Không bao giờ ghi DB, không POST webhook, không gọi Gemini (tránh chi phí).
Không trả về giá trị secret — chỉ cho biết biến cấu hình có được đặt hay không.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
YES, NO, NOT_CHECKED, NA = "YES", "NO", "NOT_CHECKED", "N/A"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class HealthCheck:
    component: str
    configured: str = NOT_CHECKED
    reachable: str = NOT_CHECKED
    authenticated: str = NA
    operational: str = NOT_CHECKED
    integration_verified: str = NOT_CHECKED
    checked_at: str = field(default_factory=_now)
    latency_ms: Optional[float] = None
    last_error: Optional[str] = None
    detail: str = ""

    @property
    def overall(self) -> str:
        if self.last_error and self.operational != YES:
            return "FAILED"
        if self.operational == YES:
            return "OPERATIONAL"
        if self.reachable == YES:
            return "REACHABLE_ONLY"
        if self.configured == NO:
            return "NOT_CONFIGURED"
        return "NOT_CHECKED"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["overall"] = self.overall
        return d


def _http_get(url: str, timeout: float = 2.0):
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "soc-health-check"})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (URL cục bộ do cấu hình)
            body = resp.read(65536)
            return resp.status, body, round((time.perf_counter() - start) * 1000, 1), None
    except urllib.error.HTTPError as exc:
        return exc.code, b"", round((time.perf_counter() - start) * 1000, 1), None
    except Exception as exc:  # URLError, timeout, ConnectionRefused
        return None, b"", round((time.perf_counter() - start) * 1000, 1), f"{type(exc).__name__}: {exc}"


def check_streamlit(base_url: Optional[str] = None, http_get: Callable = _http_get) -> HealthCheck:
    url = (base_url or os.getenv("SOC_UI_URL", "http://127.0.0.1:8501")).rstrip("/")
    hc = HealthCheck("Streamlit UI", configured=YES, detail=url)
    code, body, ms, err = http_get(f"{url}/_stcore/health")
    hc.latency_ms, hc.last_error = ms, err
    hc.reachable = YES if code else NO
    hc.operational = YES if code == 200 and body.strip().lower().startswith(b"ok") else NO
    hc.integration_verified = NA
    return hc


def check_starlette(base_url: Optional[str] = None, http_get: Callable = _http_get) -> HealthCheck:
    url = (base_url or os.getenv("SOC_DASHBOARD_URL", "http://127.0.0.1:8765")).rstrip("/")
    hc = HealthCheck("Starlette API (soc_dashboard)", configured=YES, detail=url)
    code, body, ms, err = http_get(f"{url}/api/health")
    hc.latency_ms, hc.last_error = ms, err
    hc.reachable = YES if code else NO
    if code == 200:
        try:
            data = json.loads(body.decode("utf-8"))
            hc.operational = YES if data.get("status") == "ready" else NO
            flags = {k: data.get(k) for k in ("live_enrichment_enabled", "live_gemini_enabled", "live_neo4j_enabled",
                                              "security_actions_enabled", "neo4j_writes_enabled")}
            hc.detail = f"{url} · " + ", ".join(f"{k}={v}" for k, v in flags.items())
        except Exception as exc:
            hc.operational, hc.last_error = NO, f"Health JSON không hợp lệ: {exc}"
    elif code:
        hc.operational, hc.last_error = NO, f"HTTP {code}"
    hc.integration_verified = NA
    return hc


def check_webhook(base_url: Optional[str] = None, http_get: Callable = _http_get) -> HealthCheck:
    """GET vào route POST-only: 405 chứng minh route tồn tại mà KHÔNG gửi alert (không ghi DB)."""
    url = (base_url or os.getenv("SOC_DASHBOARD_URL", "http://127.0.0.1:8765")).rstrip("/")
    hc = HealthCheck("Wazuh webhook (POST /api/webhook/wazuh)", configured=YES, detail=f"{url}/api/webhook/wazuh")
    code, _, ms, err = http_get(f"{url}/api/webhook/wazuh")
    hc.latency_ms, hc.last_error = ms, err
    hc.reachable = YES if code else NO
    hc.operational = YES if code == 405 else (NO if code else NOT_CHECKED)
    if code and code != 405:
        hc.last_error = f"Kỳ vọng 405 (route POST-only), nhận HTTP {code}"
    hc.integration_verified = NOT_CHECKED
    hc.detail += " · route probe bằng GET (405 = tồn tại); không POST alert thật."
    return hc


def check_orchestrator() -> HealthCheck:
    hc = HealthCheck("SOAR Orchestrator (in-process)", configured=YES)
    start = time.perf_counter()
    try:
        from .config_store import config_manager
        from .orchestrator import SOAROrchestrator  # noqa: F401
        cfg = config_manager.get_config()
        hc.reachable = YES
        hc.operational = YES
        hc.detail = (f"live_enrichment={_truthy('SOAR_ENABLE_LIVE_ENRICHMENT')}, "
                     f"neo4j_live_traversal={cfg.neo4j_kb.live_traversal_enabled}, execution=advisory_only")
        hc.integration_verified = NA
    except Exception as exc:
        hc.reachable, hc.operational, hc.last_error = NO, NO, f"{type(exc).__name__}: {exc}"
    hc.latency_ms = round((time.perf_counter() - start) * 1000, 1)
    return hc


def check_sqlite(db_path: Optional[Path] = None) -> HealthCheck:
    from .recommendation.store import DEFAULT_DB_PATH
    env = os.getenv("SOAR_RECOMMENDATION_DB", "").strip()
    path = Path(db_path or env or DEFAULT_DB_PATH)
    hc = HealthCheck("SQLite (recommendations)", detail=str(path.name))
    hc.configured = YES
    if not path.exists():
        hc.reachable, hc.operational, hc.last_error = NO, NO, "File DB không tồn tại"
        return hc
    start = time.perf_counter()
    try:
        con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=2)
        try:
            hc.reachable = YES
            n = con.execute("SELECT count(*) FROM recommendations").fetchone()[0]
            qc = con.execute("PRAGMA quick_check").fetchone()[0]
            hc.operational = YES if qc == "ok" else NO
            hc.detail = f"{path.name} · {n} recommendations · quick_check={qc} · opened read-only"
            hc.integration_verified = YES if n > 0 else NOT_CHECKED
        finally:
            con.close()
    except Exception as exc:
        hc.operational, hc.last_error = NO, f"{type(exc).__name__}: {exc}"
    hc.latency_ms = round((time.perf_counter() - start) * 1000, 1)
    return hc


def check_recommendation_persistence() -> HealthCheck:
    if os.getenv("SOAR_RECOMMENDATION_DB", "").strip():
        return check_sqlite()
    from soar.iam.db import SessionFactory, engine

    if engine.dialect.name != "postgresql":
        return check_sqlite()

    from sqlalchemy import func, select

    from soar.persistence.models import SoarRecommendation, SoarWorkflowExecution

    hc = HealthCheck("PostgreSQL (SOAR persistence)", configured=YES)
    start = time.perf_counter()
    try:
        with SessionFactory() as session:
            recommendation_count = session.scalar(
                select(func.count()).select_from(SoarRecommendation)
            )
            execution_count = session.scalar(
                select(func.count()).select_from(SoarWorkflowExecution)
            )
        hc.reachable = YES
        hc.operational = YES
        hc.integration_verified = YES if recommendation_count else NOT_CHECKED
        hc.detail = (
            f"{recommendation_count} recommendations · {execution_count} workflow executions"
        )
    except Exception as exc:
        hc.reachable = NO
        hc.operational = NO
        hc.last_error = f"{type(exc).__name__}: {str(exc)[:200]}"
    hc.latency_ms = round((time.perf_counter() - start) * 1000, 1)
    return hc


def check_chroma(db_dir: Optional[Path] = None) -> HealthCheck:
    path = Path(db_dir or os.getenv("CHROMA_DB_DIR", str(ROOT / "chroma_db"))) / "chroma.sqlite3"
    hc = HealthCheck("ChromaDB (vector store)", detail=str(path.parent.name))
    hc.configured = YES if path.exists() else NO
    if not path.exists():
        hc.reachable, hc.operational = NO, NO
        return hc
    start = time.perf_counter()
    try:
        con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=2)
        try:
            hc.reachable = YES
            cols = con.execute("SELECT count(*) FROM collections").fetchone()[0]
            emb = con.execute("SELECT count(*) FROM embeddings").fetchone()[0]
            dims = sorted({r[0] for r in con.execute("SELECT dimension FROM collections") if r[0]})
            model_meta = con.execute(
                "SELECT count(*) FROM collection_metadata WHERE key IN ('embedding_model','embedding_function')"
            ).fetchone()[0]
            hc.operational = YES if emb > 0 else NO
            hc.detail = (f"{cols} collection(s) · {emb} chunks · dim={dims or '—'} · opened read-only "
                         "(lexical BM25 offline dùng được)")
            hc.integration_verified = NOT_CHECKED
            if not model_meta:
                hc.detail += (" · ⚠ collection KHÔNG ghi model embedding đã dùng → không xác minh được tương thích "
                              f"với EMBEDDING_MODEL={os.getenv('EMBEDDING_MODEL', 'models/gemini-embedding-001')}")
            hc.detail += " · semantic search cần embedding service (chưa kiểm chứng)"
        finally:
            con.close()
    except Exception as exc:
        hc.operational, hc.last_error = NO, f"{type(exc).__name__}: {exc}"
    hc.latency_ms = round((time.perf_counter() - start) * 1000, 1)
    return hc


def _neo4j_config() -> Dict[str, Optional[str]]:
    return {
        "uri": os.getenv("NEO4J_URI"),
        "user": os.getenv("NEO4J_USER") or os.getenv("NEO4J_USERNAME"),
        "password": os.getenv("NEO4J_PASSWORD"),
        "database": os.getenv("NEO4J_DATABASE") or None,
    }


def check_neo4j(probe: bool = False, driver_factory: Any = None) -> HealthCheck:
    """probe=False: chỉ kiểm tra cấu hình (không kết nối). probe=True: verify_connectivity + RETURN 1 (READ)."""
    cfg = _neo4j_config()
    hc = HealthCheck("Neo4j (graph)", authenticated=NOT_CHECKED)
    hc.configured = YES if all((cfg["uri"], cfg["user"], cfg["password"])) else NO
    scheme = (cfg["uri"] or "").split("://")[0] if cfg["uri"] else "—"
    hc.detail = f"scheme={scheme} · live_traversal={'on' if _truthy('SOAR_ENABLE_LIVE_ENRICHMENT') else 'off'}"
    if hc.configured != YES:
        hc.reachable = hc.authenticated = hc.operational = NOT_CHECKED
        hc.last_error = "Thiếu NEO4J_URI/USER/PASSWORD"
        return hc
    if not probe:
        hc.detail += " · chưa probe (bấm 'Kiểm tra Neo4j')"
        return hc
    start = time.perf_counter()
    try:
        if driver_factory is None:
            from neo4j import GraphDatabase
            driver_factory = GraphDatabase.driver
        driver = driver_factory(cfg["uri"], auth=(cfg["user"], cfg["password"]))
        try:
            driver.verify_connectivity()
            hc.reachable = hc.authenticated = YES
            with driver.session(database=cfg["database"], default_access_mode="READ") as session:
                val = session.execute_read(lambda tx: tx.run("RETURN 1 AS ok").single()["ok"])
            hc.operational = YES if val == 1 else NO
        finally:
            driver.close()
    except Exception as exc:
        name = type(exc).__name__
        hc.last_error = f"{name}: {str(exc)[:200]}"
        if "Auth" in name:
            hc.reachable, hc.authenticated = YES, NO
        elif hc.reachable != YES:
            hc.reachable = NO
        hc.operational = NO
    hc.latency_ms = round((time.perf_counter() - start) * 1000, 1)
    hc.integration_verified = NOT_CHECKED
    hc.detail += " · integration (truy vấn tri thức của pipeline) chưa kiểm chứng"
    return hc


def check_gemini() -> HealthCheck:
    """Không gọi API (tránh chi phí). Chỉ cho biết cấu hình; operational/verified = NOT_CHECKED."""
    has_key = bool(os.getenv("GOOGLE_API_KEY") or os.getenv("GEMINI_API_KEY"))
    hc = HealthCheck("Gemini API (LLM)", configured=YES if has_key else NO, authenticated=NOT_CHECKED)
    from .gemini_models import routing_table
    routes = routing_table()
    hc.detail = (f"API key {'đã đặt' if has_key else 'chưa đặt'} · investigation={routes['investigation']['model']} "
                 f"(fallback {routes['investigation']['fallback']}) · classification={routes['classification']['model']} · "
                 f"live={'on' if _truthy('SOAR_ENABLE_LIVE_ENRICHMENT') else 'off'} · không gọi API trong health check")
    return hc


def check_embedding() -> HealthCheck:
    has_key = bool(os.getenv("GOOGLE_API_KEY"))
    hc = HealthCheck("Embedding service (Gemini embeddings)", configured=YES if has_key else NO, authenticated=NOT_CHECKED)
    hc.detail = (f"model={os.getenv('EMBEDDING_MODEL', 'models/gemini-embedding-001')} · "
                 "Hybrid RAG offline dùng BM25 lexical thay thế · không gọi API trong health check")
    return hc


def run_health_checks(*, probe_neo4j: bool = False, http_get: Callable = _http_get) -> List[Dict[str, Any]]:
    checks = [
        check_streamlit(http_get=http_get),
        check_starlette(http_get=http_get),
        check_webhook(http_get=http_get),
        check_orchestrator(),
        check_recommendation_persistence(),
        check_chroma(),
        check_neo4j(probe=probe_neo4j),
        check_embedding(),
        check_gemini(),
    ]
    return [c.to_dict() for c in checks]


def summarize(checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    ops = sum(1 for c in checks if c["overall"] == "OPERATIONAL")
    failed = [c["component"] for c in checks if c["overall"] == "FAILED"]
    not_checked = sum(1 for c in checks if c["overall"] in ("NOT_CHECKED", "REACHABLE_ONLY"))
    return {"total": len(checks), "operational": ops, "failed": failed, "not_checked": not_checked,
            "checked_at": max((c["checked_at"] for c in checks), default=None)}
