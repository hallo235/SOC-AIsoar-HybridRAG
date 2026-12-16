"""
tests/conftest.py — cô lập bộ test (hermetic by default). Quy tắc: CLAUDE.md §5.

MẶC ĐỊNH (offline) — áp dụng cho mọi test:
  1. Biến môi trường đặt TRƯỚC khi import code dự án:
       SOAR_RECOMMENDATION_DB -> SQLite tạm của phiên test (singleton store không chạm data/recommendations.db)
       CHROMA_DB_DIR          -> thư mục không tồn tại (graph_rag không mở chroma_db/ thật)
       SOAR_ENABLE_LIVE_ENRICHMENT=false
  2. Chặn mạng ra ngoài loopback (DNS + connect). Test nào cố truy cập mạng -> FAIL (không chỉ cảnh báo).
  3. Chặn tạo Neo4j driver thật (neo4j.GraphDatabase.driver) -> FAIL test. Dùng fixture `mock_neo4j_driver`.
  4. Chặn mở data/recommendations.db hoặc chroma_db/ thật ở chế độ ghi (sqlite3 / chromadb.PersistentClient)
     -> FAIL test. Đọc `mode=ro` được phép.
  5. Snapshot (mtime, size, sha256 nội dung đọc ro) của DB thật + chroma_db/ ở đầu và cuối phiên;
     khác nhau -> phiên test thất bại (bằng chứng quan sát, không chỉ dựa vào fixture).

LIVE (chỉ chạy khi tất cả điều kiện đúng — xem `_live_gate`):
  SOAR_LIVE_TESTS=1, SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY, cấu hình riêng cho môi trường test
  (SOAR_TEST_NEO4J_* cho Neo4j; GOOGLE_API_KEY cho Gemini), và test có marker `live_gemini` / `live_neo4j`.
  Test live không bao giờ chạy trong full suite mặc định (bị skip có lý do rõ ràng).
"""

from __future__ import annotations

import hashlib
import os
import sys
import socket
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

# Production (deploy/ubuntu .env) and CI run with SOC_IAM_STRICT=true. Run the suite in the same mode unless the caller
# sets it explicitly; otherwise soc_dashboard.iam_guard falls back to non-strict under pytest and API tests pass
# without a session — which hid 20 failures that CI reported (2026-11-29).
os.environ.setdefault("SOC_IAM_STRICT", "true")
# LIVE-01: the operational default is live-only; hermetic tests work on labelled synthetic fixtures.
os.environ.setdefault("SOAR_CONSOLE_LIVE_ONLY", "false")
# EVID-01: hermetic health tests reason about this process's ingress only; tests/test_evid01_* turns it on explicitly.
os.environ.setdefault("SOAR_HEALTH_PERSISTED_EVIDENCE", "false")

ROOT = Path(__file__).resolve().parent.parent
REAL_DB = (ROOT / "data" / "recommendations.db").resolve()
REAL_CHROMA = (ROOT / "chroma_db").resolve()

# ── live gate ─────────────────────────────────────────────────────────────────
LIVE_CONFIRM_VALUE = "TEST_ENVIRONMENT_ONLY"
LIVE_REQUESTED = os.getenv("SOAR_LIVE_TESTS", "").strip() == "1"
LIVE_CONFIRMED = os.getenv("SOAR_LIVE_TEST_CONFIRM", "").strip() == LIVE_CONFIRM_VALUE
LIVE_MODE = LIVE_REQUESTED and LIVE_CONFIRMED


def _live_gate(kind: str) -> Optional[str]:
    """Trả lý do skip, hoặc None nếu được phép chạy live test loại `kind`."""
    if not LIVE_REQUESTED:
        return "live test: đặt SOAR_LIVE_TESTS=1 để bật (mặc định offline)"
    if not LIVE_CONFIRMED:
        return f"live test: cần SOAR_LIVE_TEST_CONFIRM={LIVE_CONFIRM_VALUE} (xác nhận chỉ ghi vào môi trường test)"
    if kind == "gemini" and not (os.getenv("GOOGLE_API_KEY") or os.getenv("GEMINI_API_KEY")):
        return "live Gemini: thiếu GOOGLE_API_KEY/GEMINI_API_KEY"
    if kind == "neo4j" and not all(os.getenv(k) for k in ("SOAR_TEST_NEO4J_URI", "SOAR_TEST_NEO4J_USERNAME",
                                                            "SOAR_TEST_NEO4J_PASSWORD", "SOAR_TEST_NEO4J_DATABASE")):
        return "live Neo4j: cần SOAR_TEST_NEO4J_URI/USERNAME/PASSWORD/DATABASE của DB TEST riêng (không dùng NEO4J_* production)"
    return None


# ── (1) environment before any project import ─────────────────────────────────
_SESSION_DIR = Path(tempfile.mkdtemp(prefix="soar-tests-"))
if not LIVE_MODE:
    os.environ["SOAR_RECOMMENDATION_DB"] = str(_SESSION_DIR / "session_recommendations.db")
    os.environ["IAM_DATABASE_URL"] = f"sqlite:///{(_SESSION_DIR / 'session_iam.db').as_posix()}"
    os.environ["CHROMA_DB_DIR"] = str(_SESSION_DIR / "no-chroma-dir")  # cố ý không tồn tại
    os.environ["SOAR_ENABLE_LIVE_ENRICHMENT"] = "false"


# ── violation tracking ────────────────────────────────────────────────────────
class LiveServiceBlocked(RuntimeError):
    """Test offline cố dùng dịch vụ live / dữ liệu thật."""


VIOLATIONS: List[str] = []          # toàn phiên
_CURRENT: Dict[str, List[str]] = {"v": []}  # test hiện tại


def _violate(msg: str) -> None:
    VIOLATIONS.append(msg)
    _CURRENT["v"].append(msg)


_LOCAL = ("127.", "::1", "localhost", "0.0.0.0", "testserver")


def _is_local(host: Any) -> bool:
    return host is None or host == "" or str(host).startswith(_LOCAL)


# ── (2) network ───────────────────────────────────────────────────────────────
_orig_getaddrinfo = socket.getaddrinfo
_orig_connect = socket.socket.connect
_orig_connect_ex = socket.socket.connect_ex


def _guard_getaddrinfo(host, *args, **kwargs):
    if not _is_local(host):
        _violate("network: DNS lookup of external host")
        raise LiveServiceBlocked(f"[offline tests] outbound DNS blocked ({host})")
    return _orig_getaddrinfo(host, *args, **kwargs)


def _guard_connect(self, address):
    host = address[0] if isinstance(address, tuple) else address
    if not _is_local(host):
        _violate("network: outbound connect")
        raise LiveServiceBlocked("[offline tests] outbound connect blocked")
    return _orig_connect(self, address)


def _guard_connect_ex(self, address):
    host = address[0] if isinstance(address, tuple) else address
    if not _is_local(host):
        _violate("network: outbound connect_ex")
        raise LiveServiceBlocked("[offline tests] outbound connect blocked")
    return _orig_connect_ex(self, address)


# ── (4) real-data write protection ────────────────────────────────────────────
_orig_sqlite_connect = sqlite3.connect


def _real_target(path_str: str) -> Optional[str]:
    raw = str(path_str)
    if raw.startswith("file:"):
        raw = raw[5:].split("?", 1)[0]
    if raw in ("", ":memory:"):
        return None
    try:
        p = Path(raw).resolve()
    except Exception:
        return None
    if p == REAL_DB:
        return "data/recommendations.db"
    if p == REAL_CHROMA or REAL_CHROMA in p.parents:
        return "chroma_db/"
    return None


def _guard_sqlite_connect(database, *args, **kwargs):
    target = _real_target(database)
    if target:
        read_only = kwargs.get("uri") and "mode=ro" in str(database)
        if not read_only:
            _violate(f"real data: sqlite open (read-write) of {target}")
            raise LiveServiceBlocked(f"[offline tests] read-write access to real {target} blocked")
    return _orig_sqlite_connect(database, *args, **kwargs)


def _install_guards() -> None:
    socket.getaddrinfo = _guard_getaddrinfo
    socket.socket.connect = _guard_connect
    socket.socket.connect_ex = _guard_connect_ex
    sqlite3.connect = _guard_sqlite_connect
    try:  # (3) Neo4j driver
        import neo4j

        def _blocked_driver(*_a, **_k):
            _violate("neo4j: GraphDatabase.driver() called")
            raise LiveServiceBlocked("[offline tests] real Neo4j driver blocked — use the mock_neo4j_driver fixture")
        neo4j.GraphDatabase.driver = staticmethod(_blocked_driver)
    except Exception:
        pass
    try:  # ChromaDB persistent client on the real directory
        import chromadb
        _orig_pc = chromadb.PersistentClient

        def _guard_pc(path: Any = "./chroma", *a, **k):
            if _real_target(str(Path(str(path)) / "chroma.sqlite3")):
                _violate("real data: chromadb.PersistentClient on chroma_db/")
                raise LiveServiceBlocked("[offline tests] chromadb client on real chroma_db/ blocked")
            return _orig_pc(path, *a, **k)
        chromadb.PersistentClient = _guard_pc
    except Exception:
        pass


if not LIVE_MODE:
    _install_guards()


# ── (5) real-data snapshot ────────────────────────────────────────────────────
def _snapshot() -> Dict[str, Any]:
    snap: Dict[str, Any] = {}
    for p in [REAL_DB, REAL_CHROMA / "chroma.sqlite3", *sorted(REAL_CHROMA.glob("*/*.bin"))]:
        if p.exists():
            st = p.stat()
            snap[str(p.relative_to(ROOT))] = (st.st_mtime_ns, st.st_size)
    if REAL_DB.exists():  # nội dung (đọc ro, không chạm khóa ghi của service đang chạy)
        try:
            con = _orig_sqlite_connect(f"file:{REAL_DB.as_posix()}?mode=ro", uri=True, timeout=2)
            rows = con.execute("SELECT recommendation_id, status, updated_at FROM recommendations ORDER BY 1").fetchall()
            con.close()
            snap["recommendations_content_sha256"] = hashlib.sha256(repr(rows).encode()).hexdigest()
        except Exception as exc:
            snap["recommendations_content_sha256"] = f"unreadable: {type(exc).__name__}"
    return snap


_START_SNAPSHOT = _snapshot()


# ── pytest hooks ──────────────────────────────────────────────────────────────
CATEGORY_BY_FILE = {
    "test_waf_playbooks.py": "unit",
    "test_two_dashboard_core.py": "unit",
    "test_knowledge_base_dry_run.py": "mock",
    "test_knowledge_base_mock_import.py": "mock",
    "test_phase2_context_engine.py": "mock",
    "test_phase3_ai_analyst.py": "mock",
    "test_real_wazuh_scenarios.py": "mock",
    "test_phase1_event_pipeline.py": "offline_integration",
    "test_phase1_recommendation_pipeline.py": "offline_integration",
    "test_phase2_knowledge_and_playbooks.py": "offline_integration",
    "test_hybrid_rag_and_grounding.py": "offline_integration",
    "test_knowledge_base_offline_evaluation.py": "offline_integration",
    "test_soar_orchestrator_pipeline.py": "offline_integration",
    "test_two_dashboard_api.py": "offline_integration",
    "test_wazuh_dataset_replay.py": "offline_integration",
    "test_operational_resilience.py": "offline_integration",
    "test_end_to_end_offline.py": "e2e",
    "test_soc_l1_workflow.py": "e2e",
}


import re as _re

SECURITY_FILE_PATTERN = _re.compile(
    r"security|adversarial|zero_trust|shadow|safety|four_eyes|iam|rbac|role|breakglass|guard|audit_integrity|web_security|gemini_only"
)


def pytest_configure(config):
    for name, desc in [
        ("unit", "pure logic, no I/O"),
        ("mock", "external services replaced by mocks/stubs"),
        ("offline_integration", "several modules together, temp DB, no network"),
        ("e2e", "end-to-end offline (pipeline + UI AppTest)"),
        ("live_gemini", "LIVE: real Gemini API (gated, never in default suite)"),
        ("live_neo4j", "LIVE: real Neo4j TEST database (gated, never in default suite)"),
        ("security", "security regression (IAM/RBAC, Four-Eyes, injection, XSS/redirect, AI safety) — KHÔNG được xóa"),
        ("postgres_integration", "cần PostgreSQL cô lập (SOAR_POSTGRES_INTEGRATION_TESTS=1), skip mặc định"),
    ]:
        config.addinivalue_line("markers", f"{name}: {desc}")


def pytest_collection_modifyitems(config, items):
    for item in items:
        fname = Path(str(item.fspath)).name
        cat = CATEGORY_BY_FILE.get(fname)
        if cat:
            item.add_marker(getattr(pytest.mark, cat))
        # Mission 4N.32: nhóm bảo mật chọn được bằng `pytest -m security` (quy tắc trùng scripts/audit_test_suite.py)
        if SECURITY_FILE_PATTERN.search(fname):
            item.add_marker(pytest.mark.security)
        if fname == "test_postgres_persistence_integration.py":
            item.add_marker(pytest.mark.postgres_integration)
        for kind in ("gemini", "neo4j"):
            if item.get_closest_marker(f"live_{kind}"):
                reason = _live_gate(kind)
                if reason:
                    item.add_marker(pytest.mark.skip(reason=reason))


def pytest_report_header(config):
    if LIVE_MODE:
        return "isolation: LIVE MODE (SOAR_LIVE_TESTS=1 + confirmation) — only live_* tests may use real services"
    return (f"isolation: OFFLINE — network blocked, Neo4j driver blocked, real DB/Chroma write-protected; "
            f"session DB {os.environ.get('SOAR_RECOMMENDATION_DB')}")


@pytest.fixture(autouse=True)
def _fail_on_live_access(request):
    """Fail rõ ràng nếu test (offline) cố truy cập mạng / Neo4j / dữ liệu thật — kể cả khi code nuốt exception."""
    _CURRENT["v"] = []
    try:
        from soc_dashboard.webhook_guard import rate_limiter
        with rate_limiter._lock:
            rate_limiter._hits.clear()
    except Exception:
        pass
    # TST-01: the agent chat limiter (20/min per user) is process-wide; without a reset, modules that reuse the same
    # test identities fail with 429 when run back-to-back. Reset only if the module is already loaded (importing it
    # here would pull in the dashboard).
    _agent_routes = sys.modules.get("soc_dashboard.routes.agent_routes")
    _agent_limiter = getattr(_agent_routes, "_limiter", None)
    if _agent_limiter is not None:
        with _agent_limiter._lock:
            _agent_limiter._hits.clear()
    yield
    if not LIVE_MODE and _CURRENT["v"]:
        uniq = sorted(set(_CURRENT["v"]))
        pytest.fail("Offline test attempted live/real-data access: " + "; ".join(uniq), pytrace=False)


def pytest_sessionfinish(session, exitstatus):
    end = _snapshot()
    changed = sorted(k for k in set(_START_SNAPSHOT) | set(end) if _START_SNAPSHOT.get(k) != end.get(k))
    session.config._soar_isolation = {"violations": len(VIOLATIONS), "changed": changed}
    if changed and not LIVE_MODE:
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter):
    info = getattr(terminalreporter.config, "_soar_isolation", {"violations": len(VIOLATIONS), "changed": []})
    terminalreporter.write_line(
        f"[isolation] live/real-data access attempts: {info['violations']} · real data changed during session: "
        f"{info['changed'] or 'none'} · checked: data/recommendations.db, chroma_db/"
    )


# ── reusable isolated fixtures ────────────────────────────────────────────────
@pytest.fixture
def tmp_store(tmp_path):
    """RecommendationStore trên SQLite tạm (tự dọn khi test kết thúc)."""
    from soar.recommendation.store import RecommendationStore
    return RecommendationStore(tmp_path / "recommendations.db")


@pytest.fixture(scope="session")
def test_iam_accounts():
    """Create ephemeral test identities in the isolated session IAM database."""
    if LIVE_MODE:
        pytest.skip("IAM test identities are only seeded in isolated offline test mode.")

    from iam_test_support import TEST_IAM_USERS
    from soar.iam.db import get_iam_db
    from soar.iam.models import User
    from soar.iam.rbac_service import RBACService

    with get_iam_db() as db:
        for account in TEST_IAM_USERS.values():
            if db.query(User).filter(User.username == account["username"]).first():
                continue
            success, error, _ = RBACService.create_user(
                db,
                username=account["username"],
                email=account["email"],
                password=account["password"],
                role_names=account["roles"],
            )
            if not success:
                raise RuntimeError(f"Unable to create isolated test identity: {error}")
    return TEST_IAM_USERS


@pytest.fixture
def tmp_chroma_dir(tmp_path, monkeypatch):
    """Thư mục Chroma tạm cho graph_rag (không bao giờ là chroma_db/ thật)."""
    d = tmp_path / "chroma"
    d.mkdir()
    import graph_rag
    monkeypatch.setattr(graph_rag, "DB_DIR", str(d))
    return d


class FakeLLM:
    """Runnable thay Gemini: ghi lại prompt, trả lời cố định; không gọi mạng."""

    def __init__(self, responses: Optional[List[str]] = None, error: Optional[Exception] = None):
        self.responses = list(responses or ["MATCH (n) RETURN n LIMIT 1"])
        self.error = error
        self.calls: List[str] = []

    def invoke(self, prompt: Any, *_a, **_k):
        from langchain_core.messages import AIMessage
        self.calls.append(str(prompt))
        if self.error:
            raise self.error
        text = self.responses[min(len(self.calls) - 1, len(self.responses) - 1)]
        return AIMessage(content=text)

    def __call__(self, prompt: Any):
        # Callable -> LangChain tự bọc thành RunnableLambda trong chuỗi `prompt | llm | parser`.
        return self.invoke(prompt)


@pytest.fixture
def mock_gemini(monkeypatch):
    """Thay LLM của graph_rag bằng FakeLLM. Trả về đối tượng để test đặt responses/error và đếm số lượt gọi."""
    import graph_rag
    fake = FakeLLM()
    monkeypatch.setattr(graph_rag, "get_llm", lambda: fake)
    return fake


class FakeEmbeddings:
    """Embedding xác định (hash) — đúng interface langchain Embeddings, không gọi mạng."""

    def __init__(self, dim: int = 8):
        self.dim = dim
        self.calls = 0

    def _vec(self, text: str) -> List[float]:
        h = hashlib.sha256(text.encode()).digest()
        return [b / 255.0 for b in h[: self.dim]]

    def embed_documents(self, texts):
        self.calls += len(texts)
        return [self._vec(t) for t in texts]

    def embed_query(self, text):
        self.calls += 1
        return self._vec(text)


@pytest.fixture
def mock_embeddings():
    return FakeEmbeddings()


class FakeNeo4jDriver:
    """Driver Neo4j giả: ghi lại query + access mode; trả records cấu hình sẵn hoặc ném lỗi."""

    def __init__(self, records: Optional[List[Dict[str, Any]]] = None, error: Optional[Exception] = None):
        self.records = records or []
        self.error = error
        self.queries: List[Dict[str, Any]] = []
        self.closed = False

    def verify_connectivity(self):
        if self.error:
            raise self.error

    def session(self, database=None, default_access_mode=None, **_k):
        driver = self

        class _Rec(dict):
            def data(self):
                return dict(self)

            def single(self):
                return self

        class _Tx:
            def run(self, query, **params):
                driver.queries.append({"query": getattr(query, "text", query), "params": params,
                                       "access_mode": default_access_mode, "database": database})
                if driver.error:
                    raise driver.error
                return [_Rec(r) for r in driver.records]

        class _Session:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def execute_read(self, fn, *a, **k):
                return fn(_Tx(), *a, **k)

            def execute_write(self, *_a, **_k):
                raise AssertionError("execute_write must never be used by the SOAR pipeline")

            def run(self, query, **params):
                return _Tx().run(query, **params)

        return _Session()

    def close(self):
        self.closed = True


@pytest.fixture
def mock_neo4j_driver(monkeypatch):
    """Factory: mock_neo4j_driver(records=[...], error=...) -> FakeNeo4jDriver, đã gắn vào neo4j.GraphDatabase."""
    import neo4j
    created: List[FakeNeo4jDriver] = []

    def factory(records=None, error=None):
        drv = FakeNeo4jDriver(records, error)
        created.append(drv)
        monkeypatch.setattr(neo4j.GraphDatabase, "driver", staticmethod(lambda *a, **k: drv))
        return drv
    setattr(factory, "created", created)  # drivers built so far, for assertions
    return factory
