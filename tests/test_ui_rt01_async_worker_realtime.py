"""UI-RT-01 (VM 2026-12-04): with SOAR_ASYNC_INGESTION=true the soar-worker process writes recommendations, but the
WebSocket EventHub lives in the API process, so the SOC1 console only showed new alerts after F5 (the CLI polls).
The API now compares the newest persisted rows while a console is connected and publishes `recommendations-changed`."""
import asyncio
import inspect
from pathlib import Path

import soc_dashboard.server as srv

ROOT = Path(__file__).resolve().parents[1]


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_first_pass_sets_baseline_then_changes_publish_one_event(monkeypatch):
    hub = srv.EventHub()
    marks = {"rec-1": "t1"}
    monkeypatch.setattr(srv, "_persisted_marks", lambda limit=srv.PERSISTED_SYNC_WINDOW: dict(marks))

    base = _run(srv.persisted_sync_pass(None, hub))
    assert base == {"rec-1": "t1"} and hub.events == [], "the first pass only records the baseline"

    base = _run(srv.persisted_sync_pass(base, hub))
    assert hub.events == [], "nothing changed -> no event"

    marks.update({"rec-2": "t2"})          # written by the worker process
    marks["rec-1"] = "t1b"                  # updated by the worker (e.g. EDR result folded in)
    base = _run(srv.persisted_sync_pass(base, hub))
    assert len(hub.events) == 1
    ev = hub.events[0]
    assert ev["type"] == "recommendations-changed" and sorted(ev["recommendation_ids"]) == ["rec-1", "rec-2"]
    assert ev["mode"] == "ASYNC_WORKER" and "alert" not in ev


def test_persisted_marks_read_the_real_store_summary(monkeypatch):
    calls = {}

    class Store:
        def list_recommendations(self, **kw):
            calls.update(kw)
            return [{"recommendation_id": "rec-a", "updated_at": "u", "created_at": "c"},
                    {"recommendation_id": "rec-b", "updated_at": None, "created_at": "c2"}, {"x": 1}]

    monkeypatch.setattr(srv.service.orchestrator, "recommendation_store", Store())
    assert srv._persisted_marks() == {"rec-a": "u", "rec-b": "c2"}
    assert calls == {"limit": srv.PERSISTED_SYNC_WINDOW, "summary": True}


def test_sync_task_runs_in_the_app_lifespan_and_only_with_listeners():
    life = inspect.getsource(srv._app_lifespan)
    assert "_persisted_recommendation_sync()" in life and "_triage_review_audit_outbox_worker()" in life
    loop = inspect.getsource(srv._persisted_recommendation_sync)
    assert "service.events.subscribers" in loop and "baseline = None" in loop


def test_console_reloads_on_the_new_event_and_legacy_page_ignores_it():
    soc1 = (ROOT / "soc_dashboard/web/soc1.js").read_text(encoding="utf-8")
    assert "ev.type === 'recommendations-changed'" in soc1
    branch = soc1[soc1.index("ev.type === 'recommendations-changed'"):][:200]
    assert "scheduleWsReload('new')" in branch
    legacy = (ROOT / "soc_dashboard/web/app.js").read_text(encoding="utf-8")
    assert "recommendations-changed" not in legacy  # app.js only renders typed alert events; unknown types are no-ops
