"""
REPORT-01 (2026-12-07): acceptance figures for a live run, read-only.

`soar report pipeline --since "2026-12-07 18:25"` prints, for every queue item of the window, the pairing
event_id -> ingress_id, queue status/attempts, end-to-end time, per-stage durations (INGESTION, GRAPH_ENRICHMENT,
RULE_EVALUATION, AI_REASONING, ...), the triage (rule, attack type, severity, risk), the knowledge status, the Gemini
outcome and the approval state, then a summary (counts, p50/p95/max, stuck/DLQ, degraded AI, executed=false).
Before this, the same evidence took hand-written SQL on the VM. No payload, IP or account is printed.
"""

from __future__ import annotations

import csv
import io
import statistics
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

STAGES = ("INGESTION", "GRAPH_ENRICHMENT", "RULE_EVALUATION", "AI_REASONING", "PLAYBOOK_EXECUTION", "ACTION_DISPATCH")
STUCK_AFTER = timedelta(minutes=2)


@dataclass
class PipelineRow:
    enqueued_at: str
    event_id: str
    ingress_id: str
    queue_status: str
    attempts: int
    e2e_s: Optional[float]
    rule_id: str = ""
    rule_level: str = ""
    agent: str = ""
    source_mode: str = ""
    attack_type: str = ""
    severity: str = ""
    risk: Optional[int] = None
    confidence: Optional[float] = None
    knowledge_status: str = ""
    ai: str = ""
    approval: str = ""
    executed: bool = False
    stages_ms: Dict[str, float] = field(default_factory=dict)


def _pct(values: List[float], q: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return round(ordered[idx], 1)


def _stage_map(playbook: Any) -> Dict[str, float]:
    out: Dict[str, float] = {}
    stages = (playbook or {}).get("pipeline_stages") if isinstance(playbook, dict) else None
    for st in stages or []:
        if isinstance(st, dict) and st.get("stage") and st.get("duration_ms") is not None:
            out[str(st["stage"])] = float(st["duration_ms"])
    return out


def _knowledge_status(playbook: Any) -> str:
    for st in ((playbook or {}).get("pipeline_stages") or []) if isinstance(playbook, dict) else []:
        if isinstance(st, dict) and st.get("stage") == "GRAPH_ENRICHMENT":
            return str(st.get("hybrid_status") or st.get("status") or "")
    return ""


def build_row(queue: Any, rec: Any = None, usage: Iterable[Any] = (), approvals: Iterable[Any] = ()) -> PipelineRow:
    summary = queue.result_summary if isinstance(queue.result_summary, dict) else {}
    enq, upd = queue.enqueued_at, queue.updated_at
    done = str(queue.status) in ("PROCESSED", "DEAD_LETTER")
    row = PipelineRow(
        enqueued_at=enq.isoformat() if enq else "", event_id=str(summary.get("event_id") or ""),
        ingress_id=str(queue.ingress_id), queue_status=str(queue.status), attempts=int(queue.attempts or 0),
        e2e_s=round((upd - enq).total_seconds(), 1) if done and enq and upd else None)
    if rec is not None:
        alert = rec.source_alert_json if isinstance(rec.source_alert_json, dict) else {}
        row.rule_id, row.rule_level = str(alert.get("rule_id") or ""), str(alert.get("rule_level") or "")
        row.agent, row.source_mode = str(alert.get("agent") or ""), str(rec.source_mode or "")
        row.attack_type, row.severity = str(rec.attack_type or ""), str(rec.severity or "")
        row.risk, row.confidence = rec.risk_score, round(float(rec.confidence), 2) if rec.confidence is not None else None
        row.stages_ms, row.knowledge_status = _stage_map(rec.playbook_json), _knowledge_status(rec.playbook_json)
    calls = [f"{str(u.model).replace('models/', '')}:{u.status}{':fallback' if u.fallback_used else ''}" for u in usage]
    row.ai = ",".join(calls)
    apps = list(approvals)
    row.approval = ",".join(f"{a.action}:{a.status}" for a in apps)
    row.executed = any(bool(a.executed) for a in apps)
    return row


def summarize(rows: List[PipelineRow], now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    e2e = [r.e2e_s for r in rows if r.e2e_s is not None]
    by_status: Dict[str, int] = {}
    for r in rows:
        by_status[r.queue_status] = by_status.get(r.queue_status, 0) + 1
    stuck = 0
    for r in rows:
        if r.queue_status in ("QUEUED", "PROCESSING", "RETRY") and r.enqueued_at:
            try:
                enq = datetime.fromisoformat(r.enqueued_at)
            except ValueError:
                continue
            if now - (enq if enq.tzinfo else enq.replace(tzinfo=timezone.utc)) > STUCK_AFTER:
                stuck += 1
    stage_mean = {s: round(statistics.mean(v), 1) for s in STAGES
                  if (v := [r.stages_ms[s] for r in rows if s in r.stages_ms])}
    ai_rows = [r for r in rows if r.ai]
    return {
        "items": len(rows), "by_status": by_status, "first_attempt": sum(1 for r in rows if r.attempts <= 1),
        "retried": sum(1 for r in rows if r.attempts > 1), "dead_letter": by_status.get("DEAD_LETTER", 0),
        "stuck_over_2min": stuck,
        "e2e_s": {"mean": round(statistics.mean(e2e), 1) if e2e else None, "p50": _pct(e2e, 0.5),
                  "p95": _pct(e2e, 0.95), "max": max(e2e) if e2e else None},
        "stage_mean_ms": stage_mean,
        "ai": {"with_model_answer": sum(1 for r in ai_rows if "SUCCESS" in r.ai),
               "degraded": sum(1 for r in ai_rows if "SUCCESS" not in r.ai),
               "fallback_used": sum(1 for r in ai_rows if "fallback" in r.ai)},
        "knowledge": {k: sum(1 for r in rows if r.knowledge_status == k) for k in
                      sorted({r.knowledge_status for r in rows if r.knowledge_status})},
        "executed_actions": sum(1 for r in rows if r.executed),
        "source_mode": sorted({r.source_mode for r in rows if r.source_mode}),
    }


def collect(session: Any, since: datetime, until: Optional[datetime] = None) -> List[PipelineRow]:
    from .persistence.models import SoarAIUsage, SoarApproval, SoarIngestQueue, SoarRecommendation

    q = session.query(SoarIngestQueue).filter(SoarIngestQueue.enqueued_at >= since)
    if until is not None:
        q = q.filter(SoarIngestQueue.enqueued_at < until)
    rows: List[PipelineRow] = []
    for item in q.order_by(SoarIngestQueue.enqueued_at.asc()).all():
        summary = item.result_summary if isinstance(item.result_summary, dict) else {}
        rec = session.get(SoarRecommendation, summary["recommendation_id"]) if summary.get("recommendation_id") else None
        keys = [k for k in {getattr(rec, "alert_id", None), summary.get("event_id")} if k]
        usage = (session.query(SoarAIUsage).filter(SoarAIUsage.alert_id.in_(keys))
                 .order_by(SoarAIUsage.created_at.asc()).all() if keys else [])
        apps = session.query(SoarApproval).filter(SoarApproval.alert_id.in_(keys)).all() if keys else []
        rows.append(build_row(item, rec, usage, apps))
    return rows


TABLE_COLUMNS = ("enqueued", "event_id", "ingress", "status", "att", "e2e_s", "rule", "agent", "attack_type", "sev",
                 "risk", "knowledge", "ai", "approval", "exec")


def table_rows(rows: List[PipelineRow]) -> List[List[str]]:
    out = []
    for r in rows:
        out.append([r.enqueued_at[11:19], r.event_id, r.ingress_id[:20], r.queue_status, str(r.attempts),
                    "" if r.e2e_s is None else f"{r.e2e_s:.1f}", r.rule_id, r.agent, r.attack_type[:34], r.severity,
                    "" if r.risk is None else str(r.risk), r.knowledge_status, r.ai[:48], r.approval[:28],
                    "yes" if r.executed else "no"])
    return out


def to_csv(rows: List[PipelineRow]) -> str:
    buf = io.StringIO()
    fields = [f for f in PipelineRow.__dataclass_fields__ if f != "stages_ms"] + [f"{s.lower()}_ms" for s in STAGES]
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    for r in rows:
        d = {k: v for k, v in asdict(r).items() if k != "stages_ms"}
        d.update({f"{s.lower()}_ms": r.stages_ms.get(s, "") for s in STAGES})
        w.writerow(d)
    return buf.getvalue()


def parse_local_time(value: str, tz_hours: int = 7) -> datetime:
    """'2026-12-07 18:25' in the operator's zone (default +07) -> aware datetime."""
    dt = datetime.fromisoformat(value.strip())
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone(timedelta(hours=tz_hours)))
