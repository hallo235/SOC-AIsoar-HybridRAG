"""
soar/cli_console.py — the SOC console in the terminal, command for command with the web dashboard.

    dashboard screen            CLI
    Login / user menu           soar login | soar logout | soar whoami
    L1 overview                 soar overview
    Alert queue                 soar alerts list [--severity --status --limit]        soar watch (live tail)
    Investigation               soar alerts show ID
      Acknowledge / status      soar alerts ack ID | soar alerts set-status ID STATUS [--note]
      Add note / task           soar alerts note ID TEXT | soar alerts task ID TASK_ID [--undo]
      Escalate / Request appr.  soar alerts escalate ID --reason TEXT
    Response approvals          soar approvals list | soar approvals approve|reject ID --reason TEXT
    System health               soar health

Every command calls the same API endpoint with the same body as the console, authenticated by the session token,
so the backend decides what is allowed (RBAC, Four-Eyes requested_by != approver, audit). Recommendations are
advisory only: nothing here executes an action (executed: false).
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import time
import urllib.parse
from typing import Any, Dict, List, Optional

from soar.cli_api import (
    ApiClient,
    ApiError,
    DEFAULT_URL,
    clear_session,
    client_from_args,
    emit_json,
    friendly_error,
    load_session,
    paint,
    save_session,
    sev,
    status_text,
    table,
    truncate,
)

ADVISORY = "ADVISORY ONLY — executed: false (no action is executed by SOAR)"
# The statuses the recommendation store accepts for an analyst transition (store.update_status).
ANALYST_STATUSES = ["NEW", "ACKNOWLEDGED", "IN_PROGRESS", "IN_REVIEW", "ESCALATED", "RESOLVED", "DISMISSED"]
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
MIN_REASON = 5  # same rule as the console's decision dialog


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def _upper(value: str) -> str:
    return str(value).upper()


def _short_time(value: Any) -> str:
    s = str(value or "")
    return s[:19].replace("T", " ") if s else "-"


def _rec_rows(recs: List[Dict[str, Any]]) -> List[List[Any]]:
    rows = []
    for r in recs:
        appr = r.get("approval") or {}
        flags = []
        if str(r.get("source_mode") or "").lower() not in ("", "live"):
            flags.append(str(r.get("source_mode")).upper())
        mode = str(r.get("ai_mode") or "")
        if mode in ("RULE_BASED_FALLBACK", "AI_DEGRADED", "AI_ANALYSIS_FAILED"):
            flags.append("AI_DEGRADED")
        if str(appr.get("status") or "").upper() == "PENDING":
            flags.append("APPROVAL")
        rows.append([
            r.get("recommendation_id") or r.get("alert_id"),
            _short_time(r.get("created_at")),
            sev(r.get("severity")),
            r.get("risk_score", "-"),
            status_text(r.get("status")),
            truncate(r.get("source_ip") or "-", 15),
            truncate(r.get("host") or "-", 16),
            truncate(r.get("attack_type") or r.get("description") or "-", 34),
            ",".join(flags),
        ])
    return rows


_REC_HEADERS = ["ID", "CREATED (UTC)", "SEVERITY", "RISK", "STATUS", "SOURCE IP", "HOST", "ATTACK", "FLAGS"]


def _list_recs(client: ApiClient, limit: int, severity: Optional[str] = None, status: Optional[str] = None,
               ) -> Dict[str, Any]:
    return client.get("/api/v1/recommendations", view="summary", limit=limit, severity=severity, status=status)


# ----------------------------------------------------------------------------------------------------------------
# login / logout / whoami
# ----------------------------------------------------------------------------------------------------------------

def cmd_login(args: argparse.Namespace) -> int:
    url = args.url or os.getenv("SOAR_API_URL") or load_session().get("url") or DEFAULT_URL
    username = args.username or input("Username: ").strip()
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Password: ")
    if not username or not password:
        print("error: username and password are required", file=sys.stderr)
        return 2
    client = ApiClient(url, ca_file=args.ca_file or os.getenv("SOAR_CA_FILE"))
    try:
        body = client.request("POST", "/api/v1/auth/login", body={"username": username, "password": password},
                              auth=False)
    except ApiError as exc:
        if exc.status != 401:
            raise
        # CLI-LOGIN-01: a 401 here is a rejected sign-in, not an expired session (the generic hint said "Run: soar login").
        print("error: sign-in rejected (HTTP 401): wrong username or password. Type the password at the prompt; "
              "do not paste further commands with it.", file=sys.stderr)
        return 4
    token = (body or {}).get("token")
    if not token:
        print("error: the server did not return a session token", file=sys.stderr)
        return 1
    roles = list(body.get("roles") or [])
    path = save_session(url, token, (body.get("user") or {}).get("username") or username, roles)
    if args.json:
        emit_json({"status": "logged_in", "url": url, "username": username, "roles": roles,
                   "permissions": sorted(body.get("permissions") or []), "session_file": str(path)})
    else:
        print(f"Logged in to {url} as {paint(username, '1')} ({', '.join(roles) or 'no roles'}).")
        print(f"Session saved to {path} (mode 600). It expires on the server like a browser session.")
    return 0


def cmd_logout(args: argparse.Namespace) -> int:
    sess = load_session()
    revoked = False
    if sess.get("token") or os.getenv("SOAR_TOKEN"):
        try:
            client_from_args(args).request("POST", "/api/v1/auth/logout", body={})
            revoked = True
        except ApiError:
            pass  # expired or unreachable: still forget it locally
    removed = clear_session()
    print(f"Logged out (server session {'revoked' if revoked else 'not reachable/already expired'}; "
          f"local session {'removed' if removed else 'not present'}).")
    return 0


def cmd_whoami(args: argparse.Namespace) -> int:
    client = client_from_args(args)
    body = client.get("/api/v1/auth/me")
    user = (body or {}).get("user") or {}
    if args.json:
        emit_json({"url": client.base_url, **(body or {})})
        return 0
    print(f"{paint(user.get('username', '?'), '1')} @ {client.base_url}")
    print(f"  roles      : {', '.join(user.get('roles') or body.get('roles') or []) or '-'}")
    perms = body.get("permissions") or user.get("permissions") or []
    if perms:
        print(f"  permissions: {', '.join(sorted(perms))}")
    print(f"  last login : {_short_time(user.get('last_login_at'))} UTC")
    return 0


# ----------------------------------------------------------------------------------------------------------------
# overview / alerts / watch
# ----------------------------------------------------------------------------------------------------------------

def cmd_overview(args: argparse.Namespace) -> int:
    client = client_from_args(args)
    m = client.get("/api/v1/overview/metrics") or {}
    if args.json:
        emit_json(m)
        return 0
    sc = m.get("severity_counts") or {}
    st = m.get("status_counts") or {}
    q = m.get("queue_metrics") or {}
    print(paint("SOC overview", "1") + f"  ({client.base_url}, {_short_time(m.get('timestamp'))} UTC)")
    print(f"  alerts      : {m.get('total_alerts', 0)} total, {m.get('active_alerts', 0)} active")
    print("  severity    : " + "  ".join(f"{sev(k)} {sc.get(k, 0)}" for k in SEVERITIES))
    print("  status      : " + "  ".join(f"{status_text(k)} {v}" for k, v in st.items()))
    print(f"  approvals   : {paint(str(m.get('pending_approvals', 0)), '1;33')} pending (Four-Eyes)")
    print(f"  queue       : {q.get('queued_count', 0)} queued, {q.get('dead_letter_count', 0)} dead-letter")
    mtta = m.get("mtta")
    print(f"  MTTA / MTTI : {mtta if mtta is not None else 'not measured'} / "
          f"{m.get('mtti') if m.get('mtti') is not None else 'not measured'}")
    return 0


def cmd_alerts_list(args: argparse.Namespace) -> int:
    client = client_from_args(args)
    body = _list_recs(client, args.limit, args.severity, args.status) or {}
    recs = body.get("recommendations") or []
    if args.json:
        emit_json(body)
        return 0
    if not recs:
        print("No alerts match these filters.")
        return 0
    print(table(_REC_HEADERS, _rec_rows(recs)))
    total = body.get("total_available", body.get("total", len(recs)))
    print(f"\n{len(recs)} shown of {total}. Details: soar alerts show <ID>")
    return 0


def cmd_alerts_show(args: argparse.Namespace) -> int:
    client = client_from_args(args)
    r = client.get(f"/api/v1/recommendations/{_q(args.id)}") or {}
    if args.json:
        emit_json(r)
        return 0
    review = r.get("analyst_review") or {}
    appr = review.get("approval") or {}
    case = review.get("case_file") or {}
    src = r.get("source_alert") or {}
    print(paint(f"{r.get('recommendation_id')}  ", "1") + f"{sev(r.get('severity'))}  risk {r.get('risk_score', '-')}  "
          f"status {status_text(r.get('status'))}")
    print(f"  attack     : {r.get('attack_type') or '-'}")
    print(f"  source     : {r.get('source', '-')} / mode {str(r.get('source_mode') or '-').upper()}  "
          f"(alert {r.get('alert_id', '-')}, trace {r.get('correlation_id', '-')})")
    if isinstance(src, dict) and src:  # the normalized alert (src_ip/host/rule_id/…), as the console reads it
        print(f"  rule       : {src.get('rule_id') or '-'} level {src.get('rule_level') or '-'} — "
              f"{src.get('description') or '-'}")
        print(f"  attacker   : {src.get('src_ip') or src.get('ip') or '-'} → host "
              f"{src.get('host') or src.get('agent') or '-'}")
    print(f"  created    : {_short_time(r.get('created_at'))} UTC   updated {_short_time(r.get('updated_at'))} UTC")
    print(f"  AI         : mode {r.get('ai_mode') or '-'}, RAG {r.get('rag_mode') or '-'}, "
          f"confidence {r.get('confidence', '-')}")
    print(f"\n{paint('Summary', '1')}\n  {r.get('summary') or '-'}")
    actions = r.get("proposed_actions") or []
    if actions:
        print(f"\n{paint('Proposed actions', '1')}  ({ADVISORY})")
        for a in actions:
            print(f"  - {a.get('action')} → {a.get('target')}  [{a.get('status', '-')}, executed: "
                  f"{str(bool(a.get('executed'))).lower()}]")
    if appr:
        print(f"\n{paint('Approval', '1')}  {appr.get('approval_id', '-')}  {status_text(appr.get('status'))}")
        print(f"  requested by {appr.get('requested_by') or '-'}   decided by {appr.get('approver') or '— (pending)'}"
              f"   expires {_short_time(appr.get('expires_at'))} UTC")
    tasks = case.get("tasks") or []
    if tasks:
        done = sum(1 for t in tasks if str(t.get("status")).upper() == "COMPLETED")
        print(f"\n{paint('Tasks', '1')}  {done}/{len(tasks)} done   (soar alerts task {r.get('recommendation_id')} <TASK_ID>)")
        for t in tasks:
            mark = "x" if str(t.get("status")).upper() == "COMPLETED" else " "
            print(f"  [{mark}] {t.get('task_id')}: {t.get('title') or t.get('name') or t.get('description') or ''}")
    notes = case.get("notes") or []
    if notes:
        print(f"\n{paint('Notes', '1')}")
        for n in notes[-10:]:
            print(f"  {_short_time(n.get('timestamp'))}  {n.get('author', '-')}: {n.get('text', '')}")
    if review.get("reviewed_by"):
        print(f"\n  last review: {review.get('reviewed_by')} at {_short_time(review.get('reviewed_at'))} UTC"
              f" — {review.get('decision_note') or ''}")
    return 0


def _print_rec_result(args: argparse.Namespace, updated: Dict[str, Any], message: str) -> int:
    if args.json:
        emit_json(updated)
    else:
        print(f"{message}: {updated.get('recommendation_id')} is now {status_text(updated.get('status'))}.")
    return 0


def cmd_alerts_set_status(args: argparse.Namespace) -> int:
    client = client_from_args(args)
    st = args.status.upper()
    note = args.note or f"Status updated to {st} via soar CLI"
    updated = client.patch(f"/api/v1/recommendations/{_q(args.id)}/status", {"status": st, "decision_note": note})
    return _print_rec_result(args, updated or {}, "Updated")


def cmd_alerts_ack(args: argparse.Namespace) -> int:
    args.status, args.note = "ACKNOWLEDGED", args.note or "Acknowledged via soar CLI"
    return cmd_alerts_set_status(args)


def cmd_alerts_escalate(args: argparse.Namespace) -> int:
    reason = (args.reason or "").strip()
    if len(reason) < MIN_REASON:
        print(f"error: --reason must be at least {MIN_REASON} characters (it is recorded in the audit trail)",
              file=sys.stderr)
        return 2
    client = client_from_args(args)
    updated = client.patch(f"/api/v1/recommendations/{_q(args.id)}/status",
                           {"status": "ESCALATED", "decision_note": reason}) or {}
    if args.json:
        emit_json(updated)
        return 0
    appr = (updated.get("analyst_review") or {}).get("approval") or {}
    print(f"Escalated {updated.get('recommendation_id')} to L2.")
    if str(appr.get("status") or "").upper() == "PENDING":
        print(f"  Approval {appr.get('approval_id')} is pending; requested by {appr.get('requested_by')}. "
              "Four-Eyes: you cannot approve your own request.")
    print(f"  {ADVISORY}")
    return 0


def cmd_alerts_note(args: argparse.Namespace) -> int:
    text = " ".join(args.text).strip()
    if not text:
        print("error: note text is empty", file=sys.stderr)
        return 2
    client = client_from_args(args)
    updated = client.post(f"/api/v1/recommendations/{_q(args.id)}/case-note", {"note": text}) or {}
    if args.json:
        emit_json(updated)
    else:
        print(f"Note added to {updated.get('recommendation_id', args.id)}.")
    return 0


def cmd_alerts_task(args: argparse.Namespace) -> int:
    client = client_from_args(args)
    state = "IN_PROGRESS" if args.undo else "COMPLETED"
    updated = client.post(f"/api/v1/recommendations/{_q(args.id)}/case-task",
                          {"task_id": args.task_id, "status": state}) or {}
    tasks = ((updated.get("analyst_review") or {}).get("case_file") or {}).get("tasks") or []
    if not any(t.get("task_id") == args.task_id for t in tasks):
        print(f"error: task {args.task_id!r} does not exist on {args.id} (see: soar alerts show {args.id})",
              file=sys.stderr)
        return 1
    if args.json:
        emit_json(updated)
    else:
        print(f"Task {args.task_id} on {updated.get('recommendation_id')} marked {state}.")
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    """Live tail of new alerts, polling the same endpoint the console uses for incremental refresh."""
    client = client_from_args(args)
    floor = _SEV_RANK.get((args.min_severity or "LOW").upper(), 1)
    seen: Dict[str, str] = {}
    first = True
    iterations = 0
    if not args.json:
        print(f"Watching {client.base_url} every {args.interval}s (min severity {args.min_severity or 'LOW'}). "
              "Ctrl+C to stop.")
    try:
        while True:
            try:
                recs = (_list_recs(client, 50) or {}).get("recommendations") or []
            except ApiError as exc:
                if exc.status in (401, 403):
                    raise
                print(paint(f"[{time.strftime('%H:%M:%S')}] {friendly_error(exc)} — retrying", "33"),
                      file=sys.stderr)
                recs = None
            fresh = []
            for r in reversed(recs or []):
                rid = str(r.get("recommendation_id") or r.get("alert_id"))
                st = str(r.get("status") or "")
                prev = seen.get(rid)
                seen[rid] = st
                if first and not args.include_existing:
                    continue
                if prev is None and _SEV_RANK.get(str(r.get("severity") or "").upper(), 0) >= floor:
                    fresh.append(("NEW", r))
                elif prev is not None and prev != st and args.show_updates:
                    fresh.append((f"{prev}→{st}", r))
            for kind, r in fresh:
                if args.json:
                    emit_json({"event": kind, "recommendation": r})
                else:
                    row = _rec_rows([r])[0]
                    print(f"[{time.strftime('%H:%M:%S')}] {paint(kind, '1')}  " + "  ".join(str(c) for c in row[:8]))
            sys.stdout.flush()
            first = False
            iterations += 1
            if args.max_iterations and iterations >= args.max_iterations:
                return 0
            time.sleep(max(1.0, float(args.interval)))
    except KeyboardInterrupt:
        return 0


def cmd_incidents(args: argparse.Namespace) -> int:
    """Incidents & attack chains (same correlation as the console view)."""
    client = client_from_args(args)
    body = client.get("/api/v1/incidents", hours=args.hours, window_minutes=args.window) or {}
    incs = body.get("incidents") or []
    if args.multi:
        incs = [i for i in incs if i.get("alert_count", 0) > 1]
    if args.json:
        emit_json({**body, "incidents": incs})
        return 0
    if not incs:
        print("No incidents in this window.")
        return 0
    rows = []
    for i in incs[: args.limit]:
        chain = [st.get("tactic") for st in ((i.get("attack_chain") or {}).get("stages") or [])]
        ents = ", ".join(f"{k}={','.join(map(str, v))[:30]}" for k, v in list((i.get("entities") or {}).items())[:2])
        rows.append([i.get("incident_id"), i.get("alert_count"), (i.get("risk") or {}).get("score", "-"),
                     _short_time(i.get("first_seen")), _short_time(i.get("last_seen")),
                     truncate(" → ".join(map(str, chain)) or "-", 30), truncate(ents or "-", 40)])
    print(table(["INCIDENT", "ALERTS", "RISK", "FIRST (UTC)", "LAST (UTC)", "ATTACK CHAIN", "SHARED ENTITIES"], rows))
    sm = body.get("summary") or {}
    print(f"\n{len(incs)} incident(s) from {sm.get('alerts_considered', '?')} alert(s), last {args.hours} h. Advisory only.")
    return 0


def cmd_graph(args: argparse.Namespace) -> int:
    """Operational Security Graph: alerts linked by the entities they share."""
    client = client_from_args(args)
    path = f"/api/v1/graph/osg/{_q(args.alert_id)}" if args.alert_id else "/api/v1/graph/osg"
    body = client.get(path, limit=args.limit) if not args.alert_id else client.get(path)
    body = body or {}
    if args.json:
        emit_json(body)
        return 0
    if args.alert_id and body.get("status") == "NOT_FOUND":
        print(f"No alert {args.alert_id}.")
        return 6
    nodes = {n["id"]: n for n in body.get("nodes") or []}
    shared = sorted((n for n in nodes.values() if n.get("type") != "Alert" and (n.get("properties") or {}).get("alert_count", 0) > 1),
                    key=lambda n: -n["properties"]["alert_count"])
    print(f"{body.get('alerts_in_graph', 0)} alert(s), {body.get('total_nodes', 0)} nodes, {body.get('total_edges', 0)} edges, "
          f"{body.get('shared_entities', 0)} shared entities (source: persisted extracted entities)")
    if shared:
        print(table(["ENTITY", "TYPE", "ALERTS"], [[n["label"], n["type"], n["properties"]["alert_count"]] for n in shared[:20]]))
    elif args.alert_id:
        print(table(["RELATION", "ENTITY", "TYPE"], [[e["type"], nodes.get(e["target"], {}).get("label"), nodes.get(e["target"], {}).get("type")]
                                                    for e in body.get("edges") or []]))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    """Audit & activity view (L2 and administrator)."""
    client = client_from_args(args)
    body = client.get("/api/v1/iam/audit-logs", limit=args.limit) or {}
    logs = body.get("audit_logs") or []
    if args.json:
        emit_json(body)
        return 0
    rows = [[_short_time(l.get("timestamp")), l.get("actor_username") or "system", l.get("action"),
             truncate(f"{l.get('resource_type') or ''}:{l.get('resource_id') or l.get('target_user_id') or ''}", 34),
             status_text(l.get("result"))] for l in logs]
    print(table(["TIME (UTC)", "ACTOR", "ACTION", "RESOURCE", "RESULT"], rows))
    print(f"\n{len(logs)} shown of {body.get('total_records', len(logs))} audit records.")
    return 0


# ----------------------------------------------------------------------------------------------------------------
# approvals
# ----------------------------------------------------------------------------------------------------------------

def cmd_approvals_list(args: argparse.Namespace) -> int:
    client = client_from_args(args)
    status = None if args.status == "ALL" else args.status
    body = client.get("/api/v1/approvals", status=status, limit=args.limit) or {}
    items = body.get("approvals") or []
    if status:  # filter client-side too, so the result is correct whatever the server supports
        items = [a for a in items if str(a.get("status") or "").upper() == status]
    if args.json:
        emit_json({**body, "approvals": items})
        return 0
    if not items:
        print(f"No {status.lower() if status else ''} approvals.".replace("  ", " "))
        return 0
    me = load_session().get("username")
    rows = []
    for a in items:
        own = me and a.get("requested_by") == me and str(a.get("status")).upper() == "PENDING"
        rows.append([
            a.get("approval_id"),
            status_text(a.get("status")),
            a.get("action"),
            truncate(a.get("target"), 18),
            a.get("risk_score", "-"),
            (a.get("requested_by") or "-") + (" (you)" if own else ""),
            a.get("approver") or "-",
            _short_time(a.get("expires_at")),
            truncate(a.get("reason"), 40),
        ])
    print(table(["APPROVAL", "STATUS", "ACTION", "TARGET", "RISK", "REQUESTED BY", "DECIDED BY", "EXPIRES (UTC)",
                 "REASON"], rows))
    print(f"\n{ADVISORY}")
    return 0


def _decide(args: argparse.Namespace, decision: str) -> int:
    reason = (args.reason or "").strip()
    if len(reason) < MIN_REASON:
        print(f"error: --reason must be at least {MIN_REASON} characters (it is recorded in the audit trail)",
              file=sys.stderr)
        return 2
    client = client_from_args(args)
    if not args.yes:
        if not sys.stdin.isatty():
            print("error: refusing to decide without confirmation; pass --yes in scripts", file=sys.stderr)
            return 2
        answer = input(f"{decision} {args.id}? {ADVISORY}. Type 'yes' to confirm: ").strip().lower()
        if answer != "yes":
            print("Cancelled; nothing was recorded.")
            return 1
    body = client.post(f"/api/v1/approvals/{_q(args.id)}/decision", {"decision": decision, "note": reason}) or {}
    appr = body.get("approval") or body
    if args.json:
        emit_json(body)
        return 0
    print(f"{status_text(appr.get('status', decision))} {appr.get('approval_id', args.id)} "
          f"(requested by {appr.get('requested_by') or '-'}, decided by {appr.get('approver') or '-'}).")
    print(f"  executed: {str(bool(appr.get('executed'))).lower()} — SOAR records the decision; "
          "the action itself is carried out by a human outside SOAR.")
    return 0


def cmd_approvals_approve(args: argparse.Namespace) -> int:
    return _decide(args, "APPROVED")


def cmd_approvals_reject(args: argparse.Namespace) -> int:
    return _decide(args, "REJECTED")


# ----------------------------------------------------------------------------------------------------------------
# health (no login needed for readiness; health needs a session in strict mode)
# ----------------------------------------------------------------------------------------------------------------

def cmd_health(args: argparse.Namespace) -> int:
    client = client_from_args(args, require_token=False)
    result: Dict[str, Any] = {"url": client.base_url}
    ok = True
    try:
        result["readiness"] = client.get("/api/v1/system/readiness")
    except ApiError as exc:
        ok = False
        result["readiness"] = {"status": "not_ready" if exc.status == 503 else "unreachable", "detail": exc.detail}
    try:
        result["health"] = client.get("/api/v1/system/health")
    except ApiError as exc:
        result["health"] = {"status": "unavailable", "detail": friendly_error(exc)}
    queue_status = ((result.get("health") or {}).get("queue") or {}).get("status")
    if queue_status == "stalled_suspected":
        ok = False
    if args.json:
        emit_json({**result, "ok": ok})
        return 0 if ok else 1
    rd = result["readiness"]
    print(f"API {client.base_url}: readiness {paint(str(rd.get('status')).upper(), '32' if rd.get('status') == 'ready' else '1;31')}"
          + (f"  {rd.get('checks')}" if rd.get("checks") else f"  {rd.get('detail', '')}"))
    h: Dict[str, Any] = result.get("health") or {}
    if "database" in h:
        db, ai, q = h.get("database") or {}, h.get("ai_engine") or {}, h.get("queue") or {}
        print(f"  database : {db.get('status')}  {db.get('checks', '')}")
        print(f"  AI       : {ai.get('provider')} {ai.get('status')} (probed: {str(ai.get('probed')).lower()})")
        print(f"  queue    : {q.get('status')}  pending {q.get('pending')}  in flight {q.get('in_flight')}  "
              f"oldest {q.get('oldest_pending_age_seconds')}s  dead-letter {q.get('dead_letter')}  ({q.get('backend')})")
    else:
        print(f"  health   : {h.get('detail', h)}")
    return 0 if ok else 1


# ----------------------------------------------------------------------------------------------------------------
# parser registration
# ----------------------------------------------------------------------------------------------------------------

API_COMMANDS = {"login", "logout", "whoami", "overview", "alerts", "watch", "approvals", "health", "incidents", "graph", "audit"}


def _api_parent() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--url", default=argparse.SUPPRESS, help=f"API base URL (env SOAR_API_URL; default {DEFAULT_URL})")
    p.add_argument("--ca-file", default=argparse.SUPPRESS, help="CA bundle for https (env SOAR_CA_FILE)")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="machine-readable JSON output")
    return p


def register(subparsers: Any) -> None:
    parent = _api_parent()

    p = subparsers.add_parser("login", parents=[parent], help="[console] sign in to the API (session saved, mode 600)")
    p.add_argument("-u", "--username")
    p.add_argument("--password-stdin", action="store_true", help="read the password from stdin (for scripts)")
    p.set_defaults(func=cmd_login)
    subparsers.add_parser("logout", parents=[parent], help="[console] revoke and forget the session").set_defaults(
        func=cmd_logout)
    subparsers.add_parser("whoami", parents=[parent], help="[console] show the signed-in user, roles, permissions"
                          ).set_defaults(func=cmd_whoami)
    subparsers.add_parser("overview", parents=[parent], help="[console] L1 overview: severity, status, approvals, queue"
                          ).set_defaults(func=cmd_overview)

    pa = subparsers.add_parser("alerts", help="[console] alert queue and investigation actions")
    asub = pa.add_subparsers(dest="alerts_action", metavar="{list,show,ack,set-status,note,task,escalate}")
    p = asub.add_parser("list", parents=[parent], help="alert queue (newest first)")
    p.add_argument("--severity", type=_upper, choices=SEVERITIES)
    p.add_argument("--status", type=_upper, choices=ANALYST_STATUSES)
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_alerts_list)
    p = asub.add_parser("show", parents=[parent], help="investigation view of one alert")
    p.add_argument("id", help="recommendation id (rec-…) or alert id")
    p.set_defaults(func=cmd_alerts_show)
    p = asub.add_parser("ack", parents=[parent], help="acknowledge an alert")
    p.add_argument("id")
    p.add_argument("--note")
    p.set_defaults(func=cmd_alerts_ack)
    p = asub.add_parser("set-status", parents=[parent], help="change the triage status")
    p.add_argument("id")
    p.add_argument("status", type=_upper, choices=[s for s in ANALYST_STATUSES if s != "ESCALATED"])
    p.add_argument("--note")
    p.set_defaults(func=cmd_alerts_set_status)
    p = asub.add_parser("note", parents=[parent], help="add a case note")
    p.add_argument("id")
    p.add_argument("text", nargs="+")
    p.set_defaults(func=cmd_alerts_note)
    p = asub.add_parser("task", parents=[parent], help="mark a case task done (or --undo)")
    p.add_argument("id")
    p.add_argument("task_id")
    p.add_argument("--undo", action="store_true")
    p.set_defaults(func=cmd_alerts_task)
    p = asub.add_parser("escalate", parents=[parent], help="escalate to L2 / request approval (you become requester)")
    p.add_argument("id")
    p.add_argument("--reason", required=True, help=f"why (≥{MIN_REASON} characters, audited)")
    p.set_defaults(func=cmd_alerts_escalate)

    p = subparsers.add_parser("watch", parents=[parent], help="[console] live tail of new alerts")
    p.add_argument("--interval", type=float, default=5.0, help="seconds between polls (min 1)")
    p.add_argument("--min-severity", type=_upper, choices=SEVERITIES)
    p.add_argument("--show-updates", action="store_true", help="also print status changes")
    p.add_argument("--include-existing", action="store_true", help="print the current newest alerts first")
    p.add_argument("--max-iterations", type=int, default=0, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_watch)

    pp = subparsers.add_parser("approvals", help="[console] response approvals (Four-Eyes)")
    psub = pp.add_subparsers(dest="approvals_action", metavar="{list,approve,reject}")
    p = psub.add_parser("list", parents=[parent], help="list approvals (default: pending)")
    p.add_argument("--status", type=_upper, default="PENDING", choices=["PENDING", "APPROVED", "REJECTED", "EXPIRED", "ALL"])
    p.add_argument("--limit", type=int, default=100)
    p.set_defaults(func=cmd_approvals_list)
    for name, func in (("approve", cmd_approvals_approve), ("reject", cmd_approvals_reject)):
        p = psub.add_parser(name, parents=[parent], help=f"{name} a pending request (not your own)")
        p.add_argument("id", help="approval id (appr-…)")
        p.add_argument("--reason", required=True, help=f"decision reason (≥{MIN_REASON} characters, audited)")
        p.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")
        p.set_defaults(func=func)

    subparsers.add_parser("health", parents=[parent], help="[console] API readiness + health (exit 1 if not ready)"
                          ).set_defaults(func=cmd_health)

    p = subparsers.add_parser("incidents", parents=[parent], help="[console] incidents & attack chains")
    p.add_argument("--hours", type=int, default=24)
    p.add_argument("--window", type=int, default=30, help="correlation window in minutes")
    p.add_argument("--multi", action="store_true", help="only incidents with more than one alert")
    p.add_argument("--limit", type=int, default=30)
    p.set_defaults(func=cmd_incidents)
    p = subparsers.add_parser("graph", parents=[parent], help="[console] operational security graph (shared entities)")
    p.add_argument("alert_id", nargs="?")
    p.add_argument("--limit", type=int, default=50, help="alerts in the overview")
    p.set_defaults(func=cmd_graph)
    p = subparsers.add_parser("audit", parents=[parent], help="[console] audit & activity (L2, administrator)")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_audit)


def run(args: argparse.Namespace) -> int:
    """Run a console command, turning API errors into one readable line and a stable exit code."""
    for attr, default in (("url", None), ("ca_file", None), ("json", False)):
        if not hasattr(args, attr):
            setattr(args, attr, default)
    try:
        return args.func(args)
    except ApiError as exc:
        if getattr(args, "json", False):
            emit_json({"error": {"status": exc.status, "detail": exc.detail}})
        else:
            print(friendly_error(exc), file=sys.stderr)
        return {0: 3, 401: 4, 403: 5, 404: 6}.get(exc.status, 1)
    except SystemExit as exc:  # input errors raised by a command ("error: …") → usage exit code
        if isinstance(exc.code, str):
            print(exc.code, file=sys.stderr)
            return 2
        return int(exc.code or 0)
