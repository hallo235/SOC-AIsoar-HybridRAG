"""
QH-01 / QW-02 (2026-12-07, ADR-69): one queue-health definition (incl. the VM case "one item in flight, nothing
finished, alerts waiting" = head_blocked), surfaced by /health and the admin / SOAR Dev agents; optional multi-process
worker supervisor. Hermetic: test queue stores, fake Popen; no network, no real processes.
"""
from __future__ import annotations

import pytest

from soar import worker as worker_mod
from soar.agents.analytics import analyze_admin, analyze_dev
from soar.durable_queue import assess_queue_health, durable_queue


@pytest.mark.parametrize("m,expected", [
    ({"queued_count": 0, "oldest_pending_age_seconds": 0, "in_flight_count": 0, "processed_last_window": 0}, "ok"),
    ({"queued_count": 4, "oldest_pending_age_seconds": 150, "in_flight_count": 1, "processed_last_window": 3}, "backlog"),
    # the VM incident: 6 waiting behind 1 in-flight item, nothing finished for minutes
    ({"queued_count": 6, "oldest_pending_age_seconds": 660, "in_flight_count": 1, "processed_last_window": 0}, "head_blocked"),
    ({"queued_count": 9, "oldest_pending_age_seconds": 900, "in_flight_count": 0, "processed_last_window": 0},
     "stalled_suspected"),
    # a busy but moving queue is a backlog, not blocked
    ({"queued_count": 50, "oldest_pending_age_seconds": 400, "in_flight_count": 1, "processed_last_window": 20}, "backlog"),
    # older metrics without the throughput figure keep the previous classification
    ({"queued_count": 4, "oldest_pending_age_seconds": 300, "in_flight_count": 1}, "backlog"),
])
def test_assess_queue_health(m, expected):
    out = assess_queue_health(m)
    assert out["status"] == expected
    assert bool(out["reasons"]) == (expected != "ok")


def test_metrics_report_recent_throughput():
    durable_queue.clear()
    item, _ = durable_queue.enqueue({"id": "qh01-a"}, source="wazuh", source_mode="live")
    claimed = durable_queue.claim_next(worker_id="qh01", lease_seconds=30)
    durable_queue.mark_completed(claimed.ingress_id, {"status": "PROCESSED"}, worker_id="qh01",
                                 fencing_token=claimed.fencing_token)
    m = durable_queue.get_metrics()
    assert m["processed_last_window"] >= 1
    durable_queue.clear()


def _health_result(qh):
    return {"system.health": {"status": "SUCCESS", "ref": "T1", "output": {
        "queue": {"breakdown": {"QUEUED": qh["pending"]}, "dead_letter_count": 0}, "queue_health": qh,
        "integrations": [], "gemini": {"state": "NOT_CONFIGURED"}}}}


def test_admin_agent_reports_head_blocked_queue_with_action():
    qh = assess_queue_health({"queued_count": 6, "oldest_pending_age_seconds": 660, "in_flight_count": 1,
                              "processed_last_window": 0})
    a = analyze_admin("health", _health_result(qh), "hàng đợi có bị kẹt không")
    facts = " ".join(f["text"] for f in a["findings"] if f["kind"] == "FACT")
    assert "CHẶN ĐẦU" in facts and "6 alert" in facts
    assert any("soar-worker" in r["action"] for r in a["recommendations"])
    assert all(r.get("executed") is not True for r in a["recommendations"])


def test_dev_agent_reports_queue_health_from_pipeline_status():
    qh = assess_queue_health({"queued_count": 9, "oldest_pending_age_seconds": 900, "in_flight_count": 0,
                              "processed_last_window": 0})
    res = {"pipeline.status": {"status": "SUCCESS", "ref": "T1", "output": {
        "queue": {}, "queue_health": qh, "dead_letters": [], "dead_letter_reasons": {}, "dead_letters_status": "OK"}}}
    a = analyze_dev("pipeline", res, "dlq co gi")
    assert any("ĐÌNH TRỆ" in f["text"] for f in a["findings"] if f["kind"] == "FACT")


# ── QW-02 multi-process worker ────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,expected", [("", 1), ("3", 3), ("0", 1), ("99", 8), ("x", 1)])
def test_worker_processes_setting(monkeypatch, raw, expected):
    monkeypatch.setenv("SOAR_WORKER_PROCESSES", raw)
    assert worker_mod.worker_processes() == expected


class _FakeProc:
    def __init__(self, cmd, env):
        self.cmd, self.env, self.code, self.pid = cmd, env, None, 1000 + len(cmd)
        self.terminated = False

    def poll(self):
        return self.code

    def terminate(self):
        self.terminated, self.code = True, 0

    def wait(self, timeout=None):
        return self.code

    def kill(self):
        self.code = -9


def test_supervisor_spawns_restarts_and_stops_children():
    procs = []

    def popen(cmd, env):
        p = _FakeProc(cmd, env)
        procs.append(p)
        return p

    sup = worker_mod.WorkerSupervisor(["--poll-interval", "0.05", "--worker-id", "w", "--require-db"], 3, "w",
                                      popen=popen)
    sup.start()
    assert len(procs) == 3
    ids = [p.cmd[p.cmd.index("--worker-id") + 1] for p in procs]
    assert ids == ["w-1", "w-2", "w-3"] and all(p.cmd.count("--worker-id") == 1 for p in procs)
    assert all(p.env["SOAR_WORKER_PROCESSES"] == "1" and "--require-db" in p.cmd for p in procs)

    procs[1].code = 1  # a child crashes
    assert sup.check_once() == 1 and sup.restarts == 1 and len(procs) == 4
    assert procs[3].cmd[procs[3].cmd.index("--worker-id") + 1] == "w-2"

    sup.stop()
    assert all(sup.children[i].terminated for i in sup.children)
    assert sup.check_once() == 0  # nothing is restarted after stop
