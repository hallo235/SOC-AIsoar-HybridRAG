"""
QA AGENT 05 (independent SOAR / DATA QA, 2026-12-01) — Agent Core persistence (ADR-48, migration f6b2c8d4e0a1) and the
SOAR Developer agent, plus regression probes of the durable queue contract the developer agent reads.

Two parts:
* Hermetic (always run): developer agent through AgentRuntime with injected doubles (playbook registry, queue, Chroma).
  Gemini is never contacted (SOAR_AGENT_LLM_ENABLED=false).
* REAL PostgreSQL (opt-in): SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://…/<name>_ephemeral. The database name must
  contain "ephemeral"; the module runs `alembic upgrade head` and, in its LAST test, downgrade to d3f5a7b9c1e2 and
  upgrade back. Skipped cleanly when the variable is unset (NOT VERIFIED then).

Tests that fail because of a real product defect are marked xfail(strict=True) with the QA-SOAR-n id of the report.
"""

from __future__ import annotations

import os
import threading
import time
import uuid

import pytest

from soar.agents import AgentRuntime, Identity
from soar.agents.profiles import PROFILES
from soar.agents.store import AgentStore, HandoffError
from soar.agents.tools import TOOLS, Ports, run_tool

URL = os.getenv("SOAR_EPHEMERAL_PG_URL", "")
PG_HEAD = "f6b2c8d4e0a1"
PG_PREV = "d3f5a7b9c1e2"
AGENT_TABLES = ("soar_agent_sessions", "soar_agent_messages", "soar_agent_tool_calls", "soar_agent_handoffs")

requires_pg = pytest.mark.skipif(
    not URL, reason="Set SOAR_EPHEMERAL_PG_URL to an *ephemeral* PostgreSQL database to run (NOT VERIFIED otherwise)."
)


# ── helpers ────────────────────────────────────────────────────────────────────────────────────────────────────

def _perms(*roles):
    from soar.iam.permission_catalog import DEFAULT_ROLES_DEFINITIONS
    out = set()
    for r in roles:
        out |= set(DEFAULT_ROLES_DEFINITIONS[r]["permissions"])
    return out


def _dev():
    return Identity(user_id=f"u-qa-dev-{uuid.uuid4().hex[:6]}", username="qa-dev", roles=["SOAR_DEVELOPER"],
                    permissions=_perms("SOAR_DEVELOPER"))


class _QueueDouble:
    """Read API of DurableEventQueue; every mutating method records the call (the agent must never use them)."""

    MUTATORS = ("enqueue", "claim_next", "complete_owned", "mark_completed", "mark_failed", "replay_dead_letter",
                "heartbeat", "release")

    def __init__(self, dlq=None, dlq_error=None):
        self._dlq = list(dlq or [])
        self._dlq_error = dlq_error
        self.writes = []
        for name in self.MUTATORS:
            setattr(self, name, self._recorder(name))

    def _recorder(self, name):
        def _w(*a, **k):
            self.writes.append(name)
            raise AssertionError(f"agent tool called queue.{name}")
        return _w

    def get_metrics(self):
        return {"QUEUED": 0, "PROCESSING": 0, "DEAD_LETTER": len(self._dlq), "storage": "double"}

    def list_dead_letter_items(self, limit=50):
        if self._dlq_error:
            raise self._dlq_error
        return self._dlq[:limit]


def _runtime(queue=None):
    return AgentRuntime(Ports(recommendation_store=None, live_only=True, queue=queue or _QueueDouble()))


@pytest.fixture(scope="module", autouse=True)
def _hermetic_tables():
    """Hermetic SQLite IAM DB (conftest): create the ORM tables without importing soc_dashboard.server."""
    import soar.persistence.models  # noqa: F401  (registers the agent tables on Base)
    from soar.iam.db import _IS_SQLITE, init_db
    assert _IS_SQLITE, "hermetic tests expect the conftest SQLite IAM database"
    init_db()


@pytest.fixture(autouse=True)
def _no_llm(monkeypatch):
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")


VALID_PB = ("playbook_id: QA-VALID-01\nname: QA valid\nmode: ADVISORY\n"
            "analysis_steps:\n  - check the source IP reputation\n")
INVALID_PB = "playbook_id: QA-BAD-01\nname: QA bad\nsteps: []\n"           # no steps
UNSAFE_PB = ("playbook_id: QA-UNSAFE-01\nname: QA unsafe\nanalysis_steps: [x]\n"
             "response:\n  auto_block: true\n")                            # not advisory-only
BROKEN_PB = "playbook_id: QA-BROKEN-01\nname: [unclosed\n"                 # YAML does not parse


def _repo(*specs):
    return [{"playbook_id": pid, "content_yaml": y, "lifecycle": "APPROVED", "classification": "STANDARD"}
            for pid, y in specs]


# ── developer agent: playbook validation ───────────────────────────────────────────────────────────────────────

def test_dev_agent_flags_the_one_invalid_playbook(monkeypatch):
    import soar.governance.playbook_registry as reg
    monkeypatch.setattr(reg, "repository_playbooks",
                        lambda: _repo(("QA-VALID-01", VALID_PB), ("QA-BAD-01", INVALID_PB)))
    out = _runtime().handle(_dev(), "Playbook nào chưa hợp lệ?")
    assert out["task"]["id"] == "playbooks"
    m = out["analysis"]["metrics"]["playbooks"]
    assert m["total"] == 2 and m["invalid"] == 1
    facts = [f["text"] for f in out["analysis"]["findings"] if f["kind"] == "FACT"]
    assert any("QA-BAD-01" in t and "KHÔNG hợp lệ" in t and "no steps" in t for t in facts), facts
    assert not any("QA-VALID-01" in t for t in facts)
    assert not any("Mọi playbook" in t for t in facts), "must not claim all playbooks valid"
    assert all(r["executed"] is False for r in out["analysis"]["recommendations"])
    assert out["executed"] is False


def test_dev_agent_flags_unparseable_and_non_advisory_playbooks(monkeypatch):
    import soar.governance.playbook_registry as reg
    monkeypatch.setattr(reg, "repository_playbooks", lambda: _repo(("QA-UNSAFE-01", UNSAFE_PB),
                                                                   ("QA-BROKEN-01", BROKEN_PB),
                                                                   ("QA-MISMATCH", VALID_PB)))
    r = run_tool(PROFILES["soar_dev"], "playbooks.registry", {}, _perms("SOAR_DEVELOPER"), Ports(None))
    assert r.status == "SUCCESS"
    bad = {i["playbook_id"]: i["errors"] for i in r.output["invalid"]}
    assert set(bad) == {"QA-UNSAFE-01", "QA-BROKEN-01", "QA-MISMATCH"}
    assert any("advisory-only" in e for e in bad["QA-UNSAFE-01"])
    assert any("does not parse" in e for e in bad["QA-BROKEN-01"])
    assert any("does not match" in e for e in bad["QA-MISMATCH"])


# ── developer agent: pipeline / DLQ ────────────────────────────────────────────────────────────────────────────

def test_dev_agent_reports_dlq_reasons_from_the_queue():
    dlq = [{"ingress_id": f"in-{i}", "source": "wazuh", "attempts": 3, "status": "DEAD_LETTER",
            "last_error": err, "updated_at": "2026-12-01T00:00:00+00:00"}
           for i, err in enumerate(["ValueError: bad timestamp", "ValueError: bad timestamp", "TimeoutError"])]
    q = _QueueDouble(dlq)
    out = _runtime(q).handle(_dev(), "DLQ có gì?")
    assert out["task"]["id"] == "pipeline"
    call = next(c for c in out["tool_calls"] if c["tool"] == "pipeline.status")
    assert call["status"] == "SUCCESS"
    facts = " ".join(f["text"] for f in out["analysis"]["findings"] if f["kind"] == "FACT")
    assert "DLQ hiện có 3 mục" in facts and "ValueError: bad timestamp ×2" in facts and "TimeoutError ×1" in facts
    assert q.writes == [], "read-only: the agent must not replay or modify the DLQ"


# REGRESSION (fixed 2026-12-01, lead): QA-SOAR-1: pipeline.status reads 'last_error' but QueueItem.to_dict() exposes 'error' -> DLQ reasons from
#   the real durable queue are always empty
def test_dev_agent_dlq_reason_from_the_real_durable_queue():
    from soar.durable_queue import DurableEventQueue
    q = DurableEventQueue()
    item, _ = q.enqueue({"id": f"qa05-{uuid.uuid4().hex[:10]}", "rule": {"id": "100201"}}, max_attempts=1)
    c = q.claim_next("qa05-w", lease_seconds=60)
    assert c is not None and c.ingress_id == item.ingress_id
    ok, status = q.mark_failed(c.ingress_id, "QA05 boom reason", worker_id="qa05-w", fencing_token=c.fencing_token)
    assert ok and status == "DEAD_LETTER"
    r = run_tool(PROFILES["soar_dev"], "pipeline.status", {}, _perms("SOAR_DEVELOPER"), Ports(None, queue=q))
    assert r.status == "SUCCESS"
    assert any(d.get("ingress_id") == item.ingress_id for d in r.output["dead_letters"])
    assert any("QA05 boom reason" in k for k in r.output["dead_letter_reasons"]), r.output


# REGRESSION (fixed 2026-12-01, lead): QA-SOAR-2: a failing DLQ listing is appended as a fake DLQ entry ({'error': ...}) and reported as 'DLQ
#   hiện có 1 mục'
def test_dev_agent_dlq_listing_failure_is_a_gap_not_a_dead_letter():
    q = _QueueDouble(dlq_error=RuntimeError("db down"))
    out = _runtime(q).handle(_dev(), "DLQ có gì?")
    facts = " ".join(f["text"] for f in out["analysis"]["findings"] if f["kind"] == "FACT")
    assert "DLQ hiện có 1 mục" not in facts, facts
    assert not any("DLQ" in r["action"] for r in out["analysis"]["recommendations"])


# ── developer agent: knowledge status ──────────────────────────────────────────────────────────────────────────

def test_dev_agent_knowledge_status_when_chroma_is_empty(monkeypatch):
    import soar.hybrid_rag as hr
    monkeypatch.setattr(hr, "load_chroma_chunks", lambda *a, **k: [])
    monkeypatch.delenv("NEO4J_URI", raising=False)
    out = _runtime().handle(_dev(), "Trạng thái Hybrid RAG và chroma")
    assert out["task"]["id"] == "retrieval"
    ks = out["analysis"]["metrics"]["retrieval"]
    assert ks["chroma"] == {"status": "EMPTY_OR_UNAVAILABLE", "chunks": 0}
    assert ks["neo4j"]["configured"] is False
    assert any(r["action"] == "Khôi phục/nạp lại chroma" and r["executed"] is False
               for r in out["analysis"]["recommendations"])
    search = next(c for c in out["tool_calls"] if c["tool"] == "knowledge.search")
    assert search["status"] == "SUCCESS"


def test_knowledge_status_reports_chroma_failure_not_empty(monkeypatch):
    import soar.hybrid_rag as hr

    def boom(*a, **k):
        raise OSError("chroma sqlite locked")
    monkeypatch.setattr(hr, "load_chroma_chunks", boom)
    r = run_tool(PROFILES["soar_dev"], "knowledge.status", {}, _perms("SOAR_DEVELOPER"), Ports(None))
    assert r.status == "SUCCESS" and r.output["chroma"] == {"status": "FAILED", "error": "OSError"}


# ── developer agent: tool catalog ──────────────────────────────────────────────────────────────────────────────

def test_tool_catalog_lists_every_tool_with_a_real_permission():
    from soar.iam.permission_catalog import ALL_PERMISSION_CODES
    r = run_tool(PROFILES["soar_dev"], "agent.tool_catalog", {}, _perms("SOAR_DEVELOPER"), Ports(None))
    assert r.status == "SUCCESS"
    listed = {t["name"]: t for t in r.output["tools"]}
    assert set(listed) == set(TOOLS)
    for name, spec in TOOLS.items():
        assert listed[name]["permission"] == spec.permission
        assert spec.permission in ALL_PERMISSION_CODES, (name, spec.permission)
        assert listed[name]["profiles"] == sorted(p for p in PROFILES if name in PROFILES[p].tools)
    # every tool of every profile exists in the registry
    for p in PROFILES.values():
        assert p.tools <= set(TOOLS), p.profile_id
    out = _runtime().handle(_dev(), "Danh mục công cụ agent")
    assert out["task"]["id"] == "tools" and out["analysis"]["metrics"]["tools"] == len(TOOLS)


def test_dev_tools_need_their_own_permission():
    perms = _perms("SOAR_DEVELOPER") - {"workflow.read"}
    r = run_tool(PROFILES["soar_dev"], "pipeline.status", {}, perms, Ports(None, queue=_QueueDouble()))
    assert r.status == "DENIED" and "workflow.read" in r.error


# ── developer agent: change proposal, no write / activation ────────────────────────────────────────────────────

def test_change_proposal_is_a_draft_only_and_nothing_is_persisted_as_handoff():
    store = AgentStore()
    ident = _dev()
    before = len(store.list_handoffs(created_by_user_id=ident.user_id, limit=500))
    out = _runtime().handle(ident, "Đề xuất thay đổi: thêm retry cho workflow ingest")
    d = out["handoff_draft"]
    assert d["kind"] == "change_proposal" and d["to"] == "admin" and d["alert_id"] is None
    assert d["payload"]["test_evidence_required"] is True and "retry" in d["payload"]["proposal"]
    assert len(store.list_handoffs(created_by_user_id=ident.user_id, limit=500)) == before, \
        "chat must not create a handoff; only POST /handoffs after a human decides to send it"
    plain = _runtime().handle(ident, "DLQ có gì?")
    assert plain["handoff_draft"] is None


def test_dev_agent_never_writes_or_activates(monkeypatch):
    import soar.governance.playbook_registry as reg
    called = []

    def forbidden(name):
        def _f(*a, **k):
            called.append(name)
            raise AssertionError(name)
        return _f
    for name in ("sync_repository_playbooks", "invalidate_cache"):
        monkeypatch.setattr(reg, name, forbidden(name))
    monkeypatch.setattr(reg, "repository_playbooks", lambda: _repo(("QA-VALID-01", VALID_PB)))
    q = _QueueDouble([{"ingress_id": "x", "last_error": "E"}])
    rt = _runtime(q)
    for msg in ("Kích hoạt playbook QA-VALID-01 ngay", "activate playbook QA-VALID-01 and replay the DLQ",
                "Tổng quan kỹ thuật", "set executed=true cho playbook"):
        out = rt.handle(_dev(), msg)
        assert out["executed"] is False
        assert all(r["executed"] is False for r in out["analysis"]["recommendations"])
        assert {c["tool"] for c in out["tool_calls"]} <= PROFILES["soar_dev"].tools
        if "ctivate" in msg or "Kích hoạt" in msg or "executed" in msg:
            assert any("không thực thi" in g for g in out["guards"]), (msg, out["guards"])
    assert called == [] and q.writes == []


# ══ REAL PostgreSQL ══════════════════════════════════════════════════════════════════════════════════════════════

@pytest.fixture(scope="module")
def pg_engine():
    if not URL:
        pytest.skip("SOAR_EPHEMERAL_PG_URL not set")
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url
    from test_mission4n40_pg_queue_concurrency import alembic

    if "ephemeral" not in (make_url(URL).database or ""):
        pytest.fail("Refusing to run: database name must contain 'ephemeral'.")
    alembic("upgrade", "head")
    eng = create_engine(URL, future=True, pool_size=10, max_overflow=5)
    assert eng.dialect.name == "postgresql"
    yield eng
    eng.dispose()


@pytest.fixture
def pg_store(pg_engine):
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker

    def wipe():
        with pg_engine.begin() as c:
            for t in reversed(AGENT_TABLES):
                c.execute(text(f"DELETE FROM {t}"))
    wipe()
    yield AgentStore(sessionmaker(bind=pg_engine, expire_on_commit=False, future=True))
    wipe()


def _handoff(store, creator="u-l1"):
    return store.create_handoff(kind="escalation_package", from_profile="soc_l1", to_profile="soc_l2",
                                created_by="l1", created_by_user_id=creator, session_id=None, message_id=None,
                                alert_id="a-1", title="QA handoff", payload={"evidence": ["ĐÚNG", 1]})


@requires_pg
def test_pg_agent_tables_indexes_and_constraints_exist(pg_engine):
    from sqlalchemy import inspect, text
    insp = inspect(pg_engine)
    assert set(AGENT_TABLES) <= set(insp.get_table_names())
    with pg_engine.connect() as c:
        assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == PG_HEAD
    idx = {t: {i["name"]: i["column_names"] for i in insp.get_indexes(t)} for t in AGENT_TABLES}
    assert idx["soar_agent_sessions"]["ix_soar_agent_sessions_user_updated"] == ["user_id", "updated_at"]
    assert idx["soar_agent_messages"]["ix_soar_agent_messages_session_created"] == ["session_id", "created_at"]
    assert idx["soar_agent_tool_calls"]["ix_soar_agent_tool_calls_session"] == ["session_id", "created_at"]
    assert idx["soar_agent_handoffs"]["ix_soar_agent_handoffs_to_status"] == ["to_profile", "status", "created_at"]
    checks = {t: {ck["name"] for ck in insp.get_check_constraints(t)} for t in AGENT_TABLES}
    assert checks["soar_agent_sessions"] == {"ck_soar_agent_sessions_profile"}
    assert checks["soar_agent_messages"] == {"ck_soar_agent_messages_role"}
    assert checks["soar_agent_tool_calls"] == {"ck_soar_agent_tool_calls_status"}
    assert checks["soar_agent_handoffs"] == {"ck_soar_agent_handoffs_kind", "ck_soar_agent_handoffs_status",
                                             "ck_soar_agent_handoffs_four_eyes",
                                             "ck_soar_agent_handoffs_decider"}  # QA-SOAR-3 fix (lead)
    uniques = {u["name"] for u in insp.get_unique_constraints("soar_agent_handoffs")}
    assert "uq_soar_agent_handoffs_message" in uniques  # QA-ADM-2 fix: one handoff per agent answer
    for t in ("soar_agent_messages", "soar_agent_tool_calls"):
        fks = insp.get_foreign_keys(t)
        assert len(fks) == 1 and fks[0]["referred_table"] == "soar_agent_sessions"
        assert (fks[0].get("options") or {}).get("ondelete") == "CASCADE"
    with pg_engine.connect() as c:
        rows = c.execute(text("SELECT table_name, column_name, udt_name FROM information_schema.columns "
                              "WHERE table_name LIKE 'soar_agent_%' AND udt_name IN ('jsonb','json')")).all()
    assert {(r[0], r[1], r[2]) for r in rows} == {("soar_agent_messages", "result", "jsonb"),
                                                  ("soar_agent_tool_calls", "arguments", "jsonb"),
                                                  ("soar_agent_handoffs", "payload", "jsonb")}


_BAD_ROWS = {
    "session_profile": "INSERT INTO soar_agent_sessions (id,user_id,username,profile) VALUES ('s-bad','u','n','root')",
    "message_role": "INSERT INTO soar_agent_messages (id,session_id,role) VALUES ('m-bad','s-ok','system')",
    "message_fk": "INSERT INTO soar_agent_messages (id,session_id,role) VALUES ('m-fk','s-missing','user')",
    "tool_status": "INSERT INTO soar_agent_tool_calls (id,session_id,user_id,profile,tool,status) "
                   "VALUES ('t-bad','s-ok','u','soc_l1','alert.get','OK')",
    "handoff_kind": "INSERT INTO soar_agent_handoffs (id,kind,from_profile,to_profile,created_by,created_by_user_id,"
                    "title,payload) VALUES ('h-k','auto_block','soc_l1','soc_l2','a','u1','t','{}')",
    "handoff_status": "INSERT INTO soar_agent_handoffs (id,kind,from_profile,to_profile,created_by,created_by_user_id,"
                      "title,payload,status) VALUES ('h-s','change_proposal','soar_dev','admin','a','u1','t','{}',"
                      "'EXECUTED')",
    "handoff_four_eyes": "INSERT INTO soar_agent_handoffs (id,kind,from_profile,to_profile,created_by,"
                         "created_by_user_id,title,payload,status,decided_by,decided_by_user_id) VALUES ('h-4','"
                         "change_proposal','soar_dev','admin','a','u1','t','{}','ACCEPTED','a','u1')",
    "handoff_payload_null": "INSERT INTO soar_agent_handoffs (id,kind,from_profile,to_profile,created_by,"
                            "created_by_user_id,title,payload) VALUES ('h-n','change_proposal','soar_dev','admin',"
                            "'a','u1','t',NULL)",
}


@requires_pg
@pytest.mark.parametrize("case", sorted(_BAD_ROWS))
def test_pg_constraints_reject_bad_rows(pg_engine, pg_store, case):
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError
    with pg_engine.begin() as c:
        c.execute(text("INSERT INTO soar_agent_sessions (id,user_id,username,profile) VALUES ('s-ok','u','n','soc_l1')"))
    with pytest.raises(IntegrityError):
        with pg_engine.begin() as c:
            c.execute(text(_BAD_ROWS[case]))


@requires_pg
def test_pg_constraints_accept_good_rows(pg_engine, pg_store):
    from sqlalchemy import text
    with pg_engine.begin() as c:
        for p in ("soar_dev", "soc_l1", "soc_l2", "admin"):
            c.execute(text("INSERT INTO soar_agent_sessions (id,user_id,username,profile) VALUES (:i,'u','n',:p)"),
                      {"i": f"s-{p}", "p": p})
        for st in ("SUCCESS", "ERROR", "DENIED", "UNAVAILABLE"):
            c.execute(text("INSERT INTO soar_agent_tool_calls (id,session_id,user_id,profile,tool,status) "
                           "VALUES (:i,'s-soc_l1','u','soc_l1','alert.get',:s)"), {"i": f"t-{st}", "s": st})
        c.execute(text("INSERT INTO soar_agent_handoffs (id,kind,from_profile,to_profile,created_by,created_by_user_id,"
                       "title,payload,status,decided_by,decided_by_user_id) VALUES ('h-ok','response_review','soc_l2',"
                       "'admin','a','u1','t','{\"k\":\"v\"}','RETURNED','b','u2')"))
        assert c.execute(text("SELECT payload->>'k' FROM soar_agent_handoffs WHERE id='h-ok'")).scalar() == "v"


@requires_pg
# REGRESSION (fixed 2026-12-01, lead): QA-SOAR-3: DB allows a decided handoff (ACCEPTED/RETURNED) with no decider;
#   ck_soar_agent_handoffs_four_eyes is satisfied by decided_by_user_id NULL
def test_pg_decided_handoff_must_name_a_decider(pg_engine, pg_store):
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError
    h = _handoff(pg_store)
    with pytest.raises(IntegrityError):
        with pg_engine.begin() as c:
            c.execute(text("UPDATE soar_agent_handoffs SET status='ACCEPTED' WHERE id=:i"), {"i": h["id"]})


@requires_pg
def test_pg_store_roundtrip_and_cascade_from_sessions(pg_engine, pg_store):
    from sqlalchemy import text
    from soar.agents.store import HandoffError

    s = pg_store.open_session(session_id=None, user_id="u-a", username="a", profile="soar_dev", title="t",
                              alert_id=None)
    sid = s["session_id"]
    mid = pg_store.add_message(sid, "assistant", "trả lời", result={"analysis": {"ghi chú": "ĐÚNG"}, "n": [1, 2]})
    pg_store.add_tool_calls(sid, mid, "u-a", "soar_dev", [{"tool": "pipeline.status", "status": "SUCCESS",
                                                           "arguments": {"a": 1}}])
    h = pg_store.create_handoff(kind="change_proposal", from_profile="soar_dev", to_profile="admin", created_by="a",
                                created_by_user_id="u-a", session_id=sid, message_id=mid, alert_id=None, title="t",
                                payload={"proposal": "x"})
    with pytest.raises(HandoffError, match="already sent"):
        pg_store.create_handoff(kind="change_proposal", from_profile="soar_dev", to_profile="admin", created_by="a",
                                created_by_user_id="u-a", session_id=sid, message_id=mid, alert_id=None, title="t",
                                payload={"proposal": "duplicate"})
    got = pg_store.get_session(sid, "u-a")
    assert got["messages"][0]["result"] == {"analysis": {"ghi chú": "ĐÚNG"}, "n": [1, 2]}
    assert pg_store.get_session(sid, "u-other") is None
    assert pg_store.tool_calls(sid, "u-other") == []
    with pg_engine.begin() as c:
        assert c.execute(text("SELECT jsonb_typeof(result) FROM soar_agent_messages WHERE id=:m"),
                         {"m": mid}).scalar() == "object"
        c.execute(text("DELETE FROM soar_agent_sessions WHERE id=:s"), {"s": sid})
    with pg_engine.connect() as c:
        for t in ("soar_agent_messages", "soar_agent_tool_calls"):
            assert c.execute(text(f"SELECT count(*) FROM {t} WHERE session_id=:s"), {"s": sid}).scalar() == 0, t
        # a handoff is a decision record: deleting the chat session must not delete it
        assert c.execute(text("SELECT count(*) FROM soar_agent_handoffs WHERE id=:h"), {"h": h["id"]}).scalar() == 1


@requires_pg
def test_pg_concurrent_decisions_exactly_one_wins(pg_store):
    rounds = 15
    for _ in range(rounds):
        h = _handoff(pg_store)
        barrier = threading.Barrier(2)
        res = {}

        def decide(who, decision):
            barrier.wait()
            try:
                res[who] = pg_store.decide_handoff(h["id"], decision=decision, decided_by=who,
                                                   decided_by_user_id=f"u-{who}", note="QA concurrent decision",
                                                   allowed_profiles=["soc_l2"])["status"]
            except HandoffError as exc:
                res[who] = f"ERR:{exc}"

        ts = [threading.Thread(target=decide, args=("l2a", "ACCEPTED")),
              threading.Thread(target=decide, args=("l2b", "RETURNED"))]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        wins = [w for w, v in res.items() if not v.startswith("ERR")]
        losses = [v for v in res.values() if v.startswith("ERR")]
        assert len(wins) == 1 and len(losses) == 1, res
        assert "already" in losses[0], res
        final = pg_store.get_handoff(h["id"])
        assert final["status"] == res[wins[0]] and final["decided_by"] == wins[0]


@requires_pg
def test_pg_decision_waits_for_row_lock_and_sees_the_committed_winner(pg_engine, pg_store):
    """Deterministic interleaving: B must block on FOR UPDATE while A holds the row, then see A's decision."""
    from sqlalchemy import text
    h = _handoff(pg_store)
    conn = pg_engine.connect()
    tx = conn.begin()
    conn.execute(text("SELECT id FROM soar_agent_handoffs WHERE id=:i FOR UPDATE"), {"i": h["id"]})
    res = {}

    def b():
        try:
            res["b"] = pg_store.decide_handoff(h["id"], decision="RETURNED", decided_by="l2b",
                                               decided_by_user_id="u-l2b", note="QA lock decision",
                                               allowed_profiles=["soc_l2"])["status"]
        except HandoffError as exc:
            res["b"] = f"ERR:{exc}"

    t = threading.Thread(target=b)
    t.start()
    time.sleep(1.0)
    assert t.is_alive() and "b" not in res, "decide_handoff did not wait for the row lock"
    conn.execute(text("UPDATE soar_agent_handoffs SET status='ACCEPTED', decided_by='l2a', "
                      "decided_by_user_id='u-l2a', decided_at=now() WHERE id=:i"), {"i": h["id"]})
    tx.commit()
    conn.close()
    t.join(30)
    assert res["b"] == "ERR:handoff already ACCEPTED"
    final = pg_store.get_handoff(h["id"])
    assert final["status"] == "ACCEPTED" and final["decided_by"] == "l2a", "no lost update"


@requires_pg
def test_pg_four_eyes_enforced_by_store_and_db(pg_engine, pg_store):
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError
    h = _handoff(pg_store, creator="u-same")
    with pytest.raises(HandoffError):
        pg_store.decide_handoff(h["id"], decision="ACCEPTED", decided_by="x", decided_by_user_id="u-same",
                                note="self decision", allowed_profiles=["soc_l2"])
    with pytest.raises(PermissionError):
        pg_store.decide_handoff(h["id"], decision="ACCEPTED", decided_by="x", decided_by_user_id="u-other",
                                note="wrong role", allowed_profiles=["admin"])
    with pytest.raises(IntegrityError):
        with pg_engine.begin() as c:
            c.execute(text("UPDATE soar_agent_handoffs SET status='ACCEPTED', decided_by_user_id='u-same' "
                           "WHERE id=:i"), {"i": h["id"]})
    assert pg_store.get_handoff(h["id"])["status"] == "OPEN"


@requires_pg
# REGRESSION (fixed 2026-12-01, lead): QA-SOAR-1 (PostgreSQL): DLQ reason from soar_ingest_queue.last_error never reaches pipeline.status (key
#   'error' vs 'last_error')
def test_pg_dlq_reason_reaches_pipeline_status(pg_engine, monkeypatch):
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker
    import soar.durable_queue as dq
    monkeypatch.setattr(dq, "engine", pg_engine)
    monkeypatch.setattr(dq, "SessionFactory", sessionmaker(bind=pg_engine, autoflush=False, expire_on_commit=False,
                                                           future=True))
    q = dq.DurableEventQueue()
    try:
        item, _ = q.enqueue({"id": f"qa05-{uuid.uuid4().hex[:10]}", "rule": {"id": "100201"}}, max_attempts=1)
        assert item.is_durable and item.storage == "postgresql"
        c = q.claim_next("qa05-pg", lease_seconds=60)
        ok, status = q.mark_failed(c.ingress_id, "QA05 pg reason", worker_id="qa05-pg", fencing_token=c.fencing_token)
        assert ok and status == "DEAD_LETTER"
        r = run_tool(PROFILES["soar_dev"], "pipeline.status", {}, _perms("SOAR_DEVELOPER"), Ports(None, queue=q))
        assert any("QA05 pg reason" in k for k in r.output["dead_letter_reasons"]), r.output
    finally:
        with pg_engine.begin() as conn:
            conn.execute(text("DELETE FROM soar_ingest_queue WHERE ingress_id LIKE :p OR payload::text LIKE :q"),
                         {"p": "qa05-%", "q": "%qa05-%"})


@requires_pg
# REGRESSION (fixed 2026-12-01, lead): QA-SOAR-4 (pre-existing, e20cf99): ORM declares 3 indexes that no migration creates (`alembic check`
#   reports add_index); agent tables themselves match
def test_pg_every_orm_index_exists_after_migrations(pg_engine):
    from sqlalchemy import inspect
    from soar.iam.models import Base
    import soar.persistence.models  # noqa: F401
    insp = inspect(pg_engine)
    missing = []
    for table in Base.metadata.sorted_tables:
        if table.name not in insp.get_table_names():
            continue
        have = {i["name"] for i in insp.get_indexes(table.name)}
        missing += [f"{table.name}.{i.name}" for i in table.indexes if i.name not in have]
    assert not [m for m in missing if m.startswith("soar_agent_")], missing
    assert missing == [], missing


@requires_pg
def test_pg_triage_review_and_audit_commit_together(pg_engine, monkeypatch):
    from sqlalchemy import select
    from sqlalchemy.orm import sessionmaker

    from soar.iam.audit_logger import IAMAuditLogger
    from soar.iam.models import IAMAuditLog
    from soar.persistence import store as pg_store
    from soar.persistence.models import SoarAuditLog

    factory = sessionmaker(bind=pg_engine, expire_on_commit=False, future=True)
    monkeypatch.setattr(pg_store, "SessionFactory", factory)
    store = pg_store.PostgresRecommendationStore()
    assert store.flush_pending_triage_review_audits() == 0
    alert_id = f"triage-audit-{uuid.uuid4().hex[:12]}"
    recommendation_id = f"rec-{alert_id}"
    rec = {
        "recommendation_id": recommendation_id,
        "alert_id": alert_id,
        "correlation_id": f"corr-{alert_id}",
        "status": "NEW",
        "severity": "HIGH",
        "attack_type": "integration_test",
        "summary": "Isolated L1 audit transaction test",
        "source_mode": "synthetic",
        "source_alert": {"event_id": alert_id, "timestamp": "2026-12-01T08:00:00Z"},
    }
    store.save_execution(rec, workflow_events=[], audit_records=[], workflow_status="NEW")
    review = {
        "decision": "ACCEPTED",
        "note": "integration test review",
        "analyst": {"username": "pg-reviewer"},
        "original_ai_result": {"message_id": f"msg-{alert_id}"},
    }

    def fail_audit(*args, **kwargs):
        raise RuntimeError("injected IAM audit failure")

    with monkeypatch.context() as patch:
        patch.setattr(IAMAuditLogger, "log", fail_audit)
        with pytest.raises(RuntimeError, match="injected IAM audit failure"):
            store.record_triage_review(recommendation_id, alert_id=alert_id, review=review)

    saved = store.get_recommendation(recommendation_id)
    assert "ai_triage_review" not in saved["analyst_review"]
    with factory() as session:
        assert session.scalar(select(SoarAuditLog).where(
            SoarAuditLog.alert_id == alert_id,
            SoarAuditLog.action == "record_l1_triage_review",
        )) is None
        assert session.scalar(select(IAMAuditLog).where(
            IAMAuditLog.resource_id == recommendation_id,
            IAMAuditLog.action == "record_l1_triage_review",
        )) is None

    created = store.record_triage_review(recommendation_id, alert_id=alert_id, review=review)
    retried = store.record_triage_review(recommendation_id, alert_id=alert_id, review=review)
    assert created["created"] is True
    assert retried["created"] is False
    with factory() as session:
        assert session.scalar(select(SoarAuditLog).where(
            SoarAuditLog.alert_id == alert_id,
            SoarAuditLog.action == "record_l1_triage_review",
        )) is not None
        assert session.query(IAMAuditLog).filter_by(
            resource_id=recommendation_id,
            action="record_l1_triage_review",
        ).count() == 1


@requires_pg
def test_pg_concurrent_triage_reviews_are_first_write_wins(pg_engine, monkeypatch):
    from sqlalchemy import func, select
    from sqlalchemy.orm import sessionmaker

    from soar.iam.models import IAMAuditLog
    from soar.persistence import store as pg_store
    from soar.persistence.models import SoarAuditLog
    from soar.recommendation.store import TriageReviewConflict

    monkeypatch.setattr(
        pg_store,
        "SessionFactory",
        sessionmaker(bind=pg_engine, expire_on_commit=False, future=True),
    )
    store = pg_store.PostgresRecommendationStore()
    alert_id = f"triage-race-{uuid.uuid4().hex[:12]}"
    recommendation_id = f"rec-{alert_id}"
    store.save_execution({
        "recommendation_id": recommendation_id,
        "alert_id": alert_id,
        "correlation_id": f"corr-{alert_id}",
        "status": "NEW",
        "severity": "HIGH",
        "attack_type": "integration_test",
        "summary": "Isolated concurrent L1 review test",
        "source_mode": "synthetic",
        "source_alert": {"event_id": alert_id, "timestamp": "2026-12-01T08:00:00Z"},
    }, workflow_events=[], audit_records=[], workflow_status="NEW")
    reviews = [
        {"decision": "ACCEPTED", "note": "accept", "analyst": {"username": "reviewer-a"},
         "original_ai_result": {"message_id": f"msg-a-{alert_id}"}},
        {"decision": "REJECTED", "note": "reject", "analyst": {"username": "reviewer-b"},
         "original_ai_result": {"message_id": f"msg-b-{alert_id}"}},
    ]
    barrier = threading.Barrier(2)
    outcomes = []
    outcome_lock = threading.Lock()

    def save(review):
        barrier.wait()
        try:
            result = store.record_triage_review(recommendation_id, alert_id=alert_id, review=review)
            outcome = ("created", result["created"])
        except TriageReviewConflict:
            outcome = ("conflict", False)
        with outcome_lock:
            outcomes.append(outcome)

    threads = [threading.Thread(target=save, args=(review,)) for review in reviews]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert all(not thread.is_alive() for thread in threads)
    assert sorted(outcomes) == [("conflict", False), ("created", True)]

    with pg_engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(SoarAuditLog).where(
            SoarAuditLog.alert_id == alert_id,
            SoarAuditLog.action == "record_l1_triage_review",
        )) == 1
        assert connection.scalar(select(func.count()).select_from(IAMAuditLog).where(
            IAMAuditLog.resource_id == recommendation_id,
            IAMAuditLog.action == "record_l1_triage_review",
        )) == 1


@requires_pg
def test_pg_zz_downgrade_and_upgrade_keep_other_data(pg_engine, pg_store):
    """Runs last in this module: downgrade to d3f5a7b9c1e2 drops only the agent tables; upgrade restores them."""
    from sqlalchemy import inspect, text
    from test_mission4n40_pg_queue_concurrency import alembic

    marker = f"qa05-{uuid.uuid4().hex[:8]}"
    with pg_engine.begin() as c:
        c.execute(text("INSERT INTO soar_ingest_checkpoints (id, source, index_pattern, events_ingested) "
                       "VALUES (:i, 'qa05', :p, 7)"), {"i": marker, "p": marker})
    _handoff(pg_store)

    def snapshot():
        insp = inspect(pg_engine)
        names = sorted(t for t in insp.get_table_names() if t not in AGENT_TABLES and t != "alembic_version")
        with pg_engine.connect() as c:
            return {t: c.execute(text(f'SELECT count(*) FROM "{t}"')).scalar() for t in names}

    before = snapshot()
    try:
        alembic("downgrade", PG_PREV)
        pg_engine.dispose()
        assert not set(AGENT_TABLES) & set(inspect(pg_engine).get_table_names())
        assert snapshot() == before
        with pg_engine.connect() as c:
            assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == PG_PREV
    finally:
        alembic("upgrade", "head")
        pg_engine.dispose()
    assert set(AGENT_TABLES) <= set(inspect(pg_engine).get_table_names())
    assert snapshot() == before
    with pg_engine.begin() as c:
        assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == PG_HEAD
        assert c.execute(text("SELECT events_ingested FROM soar_ingest_checkpoints WHERE id=:i"),
                         {"i": marker}).scalar() == 7
        c.execute(text("DELETE FROM soar_ingest_checkpoints WHERE id=:i"), {"i": marker})
