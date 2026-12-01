"""
soar/soc_metrics.py — measured SOC response metrics for the overview (KPI-01, 2026-12-01).

Before: the overview returned mtta/mtti = None forever ("NOT_MEASURED"), so the console never showed a value even with
real analyst activity. Now, from persisted data only:

  MTTA  mean time from SOAR receiving the alert (created_at) to the first analyst action that left NEW
        (analyst_review.timeline.acknowledged_at, stamped once by the store under its row lock);
  MTTI  mean time from that first action to the case being closed (timeline.closed_at: RESOLVED / DISMISSED);
  waiting  alerts still NEW now, and how long the oldest one has waited (always measurable).

Records changed before the timeline existed have no first-action stamp: their last review time is used and counted
separately as `approximate`, never mixed silently into the exact figure.
"""
from __future__ import annotations

from datetime import datetime, timezone
from statistics import mean, median
from typing import Any, Dict, Iterable, List, Optional

SLA_ACK_SECONDS = 15 * 60
OPEN_STATES = {"NEW", "RECEIVED", "NORMALIZED", "ENRICHED", "ANALYZING", "ANALYZED", "RECOMMENDED"}
CLOSED_STATES = {"RESOLVED", "DISMISSED"}


def _ts(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        s = str(value).strip().replace("Z", "+00:00")
        d = datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def compute_response_metrics(recs: Iterable[Dict[str, Any]], now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    ack: List[float] = []
    ack_approx = 0
    inv: List[float] = []
    waiting: List[float] = []
    for r in recs:
        created = _ts(r.get("created_at"))
        if not created:
            continue
        status = str(r.get("status") or "NEW").upper()
        review = r.get("analyst_review") if isinstance(r.get("analyst_review"), dict) else {}
        tl = review.get("timeline") if isinstance(review.get("timeline"), dict) else {}
        if status in OPEN_STATES:
            waiting.append(max(0.0, (now - created).total_seconds()))
            continue
        acked = _ts(tl.get("acknowledged_at"))
        if acked is None:  # changed before KPI-01: last review time is an approximation (an upper bound)
            acked = _ts(review.get("reviewed_at"))
            if acked is None:
                continue
            ack_approx += 1
        ack.append(max(0.0, (acked - created).total_seconds()))
        closed = _ts(tl.get("closed_at"))
        if closed and status in CLOSED_STATES:
            inv.append(max(0.0, (closed - acked).total_seconds()))
    within = sum(1 for s in ack if s <= SLA_ACK_SECONDS)
    return {
        "mtta_seconds": round(mean(ack), 1) if ack else None,
        "mtta_median_seconds": round(median(ack), 1) if ack else None,
        "mtta_samples": len(ack),
        "mtta_approximate_samples": ack_approx,
        "mtti_seconds": round(mean(inv), 1) if inv else None,
        "mtti_samples": len(inv),
        "sla_ack_seconds": SLA_ACK_SECONDS,
        "sla_ack_met": within,
        "sla_ack_ratio": round(within / len(ack), 3) if ack else None,
        "waiting_new": len(waiting),
        "oldest_waiting_seconds": round(max(waiting), 1) if waiting else None,
        "median_waiting_seconds": round(median(waiting), 1) if waiting else None,
        "status": "MEASURED" if ack else ("WAITING_ONLY" if waiting else "NO_DATA"),
    }


def human_duration(seconds: Optional[float]) -> Optional[str]:
    if seconds is None:
        return None
    s = int(round(seconds))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"
