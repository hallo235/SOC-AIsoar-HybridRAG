"""
REPORT-01 (2026-12-07): `soar report pipeline` turns a live run into acceptance figures without hand-written SQL.
The rows below reproduce the S7/S8 run of 2026-12-07 (timings and outcomes from the VM; ids shortened). Hermetic.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

from soar import acceptance_report as ar
from soar.cli import build_parser

T0 = datetime(2026, 12, 7, 11, 31, 14, tzinfo=timezone.utc)


def _queue(ingress, event, offset_s, e2e_s, status="PROCESSED", attempts=1):
    enq = T0 + timedelta(seconds=offset_s)
    return NS(ingress_id=ingress, status=status, attempts=attempts, enqueued_at=enq,
              updated_at=enq + timedelta(seconds=e2e_s),
              result_summary={"event_id": event, "recommendation_id": f"rec-{event}"})


def _rec(rule, attack, sev, risk, stages, hybrid):
    return NS(source_alert_json={"rule_id": rule, "rule_level": "10", "agent": "dc01"}, source_mode="live",
              attack_type=attack, severity=sev, risk_score=risk, confidence=0.7,
              playbook_json={"pipeline_stages": [
                  {"stage": s, "duration_ms": ms, **({"hybrid_status": hybrid} if s == "GRAPH_ENRICHMENT" else {})}
                  for s, ms in stages]})


def _usage(model, status, fallback=False):
    return NS(model=f"models/{model}", status=status, fallback_used=fallback)


def _approval(action):
    return NS(action=action, status="PENDING", executed=False)


ROWS = [
    ar.build_row(_queue("ing-503287fdee064291", "1796643073.1892083", 0, 22.6),
                 _rec("100301", "smb brute force against active directory", "HIGH", 80,
                      [("INGESTION", 10799.7), ("GRAPH_ENRICHMENT", 8248.4), ("RULE_EVALUATION", 18.9),
                       ("AI_REASONING", 3029.9)], "DEGRADED"),
                 [_usage("gemini-3.5-flash-lite", "AI_DEGRADED")], [_approval("BLOCK")]),
    ar.build_row(_queue("ing-9a8aa85291f04878", "1796643182.2154600", 110, 9.3),
                 _rec("100305", "active directory user created", "HIGH", 80,
                      [("INGESTION", 3692.9), ("GRAPH_ENRICHMENT", 10.4), ("AI_REASONING", 5528.4)],
                      "INSUFFICIENT_EVIDENCE"),
                 [_usage("gemini-3.5-flash-lite", "AI_DEGRADED")], [_approval("INVESTIGATE")]),
    ar.build_row(_queue("ing-7b49cadaf63e4bb3", "1796643182.2176663", 111, 15.6),
                 _rec("100304", "privileged group membership change", "CRITICAL", 95,
                      [("INGESTION", 207.0), ("GRAPH_ENRICHMENT", 3.7), ("AI_REASONING", 6680.1)],
                      "INSUFFICIENT_EVIDENCE"),
                 [_usage("gemini-3.1-flash-lite", "SUCCESS", True)], [_approval("INVESTIGATE")]),
]


def test_rows_pair_event_and_ingress_and_carry_the_triage():
    r = ROWS[2]
    assert (r.event_id, r.ingress_id, r.rule_id, r.severity, r.risk) == (
        "1796643182.2176663", "ing-7b49cadaf63e4bb3", "100304", "CRITICAL", 95)
    assert r.ai == "gemini-3.1-flash-lite:SUCCESS:fallback" and r.approval == "INVESTIGATE:PENDING"
    assert r.executed is False and r.e2e_s == 15.6 and r.stages_ms["AI_REASONING"] == 6680.1


def test_summary_matches_the_live_run():
    s = ar.summarize(ROWS, now=T0 + timedelta(hours=1))
    assert s["items"] == 3 and s["by_status"] == {"PROCESSED": 3}
    assert s["first_attempt"] == 3 and s["retried"] == 0 and s["dead_letter"] == 0 and s["stuck_over_2min"] == 0
    assert s["e2e_s"] == {"mean": 15.8, "p50": 15.6, "p95": 22.6, "max": 22.6}
    assert s["ai"] == {"with_model_answer": 1, "degraded": 2, "fallback_used": 1}
    assert s["knowledge"] == {"DEGRADED": 1, "INSUFFICIENT_EVIDENCE": 2}
    assert s["executed_actions"] == 0 and s["source_mode"] == ["live"]
    assert s["stage_mean_ms"]["GRAPH_ENRICHMENT"] == round((8248.4 + 10.4 + 3.7) / 3, 1)


def test_an_item_waiting_too_long_is_reported_as_stuck():
    stuck = ar.build_row(_queue("ing-stuck", "e1", 0, 0, status="PROCESSING"))
    s = ar.summarize([stuck], now=T0 + timedelta(minutes=5))
    assert s["stuck_over_2min"] == 1 and stuck.e2e_s is None


def test_csv_has_one_line_per_item_with_stage_columns():
    lines = ar.to_csv(ROWS).strip().splitlines()
    assert len(lines) == 4 and "graph_enrichment_ms" in lines[0]
    assert "ing-503287fdee064291" in lines[1] and "8248.4" in lines[1]


def test_cli_parses_operator_time_and_formats():
    args = build_parser().parse_args(["report", "pipeline", "--since", "2026-12-07 18:25", "--format", "json"])
    assert args.func.__name__ == "cmd_report_pipeline"
    assert ar.parse_local_time(args.since, args.tz) == datetime(2026, 12, 7, 11, 25, tzinfo=timezone.utc)


def test_cli_runs_against_the_hermetic_database(capsys):
    import soar.persistence.models  # noqa: F401  (registers the SOAR tables on the shared metadata)
    from soar.iam.db import engine
    from soar.iam.models import Base
    Base.metadata.create_all(bind=engine)
    args = build_parser().parse_args(["report", "pipeline", "--since", "2030-01-01 00:00", "--format", "json"])
    assert args.func(args) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["items"] == 0 and out["rows"] == []
