"""
soc_dashboard/routes/agent_routes.py — HTTP API of the role agents (ADR-48).

Every endpoint authenticates (never the non-strict local bypass) and declares `agent.chat`; the agent is resolved
from the caller's roles in the database, never from the request. Tools re-check their own permission per call.
Handoffs are rebuilt server-side from the persisted assistant message (the client cannot inject a payload), are
created only by a role holding the matching business permission, and are decided only by another person of the
target role (Four-Eyes in the API and as a database constraint).
"""

from __future__ import annotations

import json
import logging
import hashlib
import uuid
import math
import threading
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soc_dashboard.iam_guard import require_permission
from soar.agents.profiles import PROFILES, entitled_profiles
from soar.agents.runtime import AgentAccessError, AgentRuntime, Identity
from soar.agents.store import AgentStore, HandoffError
from soar.agents.tools import Ports, RECENT_WINDOW
from soar.incident_correlation import CorrelationConfig, correlate_alerts, extract_alert
from soar.recommendation.store import InvestigationAuditPending, InvestigationReportConflict, TriageReviewConflict

HANDOFF_PERMISSION = {"escalation_package": "alert.update", "response_review": "response.approve",
                      "change_proposal": "workflow.update"}
TRIAGE_CLASSIFICATIONS = {"TRUE_POSITIVE_LIKELY", "FALSE_POSITIVE_LIKELY", "NEEDS_INVESTIGATION",
                          "LOW_PRIORITY", "INSUFFICIENT_DATA"}
TRIAGE_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}
L2_CONCLUSIONS = {"CONFIRMED_INCIDENT", "FALSE_POSITIVE", "BENIGN_TRUE_POSITIVE", "INCONCLUSIVE"}
RATE_LIMIT_PER_MINUTE = 20
logger = logging.getLogger("soc_dashboard.agent_routes")
_NO_STORE = {"Cache-Control": "no-store", "Vary": "Authorization"}


class _RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.per_minute:
                return False
            q.append(now)
            return True


_limiter = _RateLimiter(RATE_LIMIT_PER_MINUTE)


def _identity(request: Request) -> Identity:
    ctx = require_permission(request, "agent.chat")
    if not ctx:  # non-strict local bypass returns None: the agent always needs a real identity
        raise HTTPException(status_code=401, detail="Authentication required for the AI agent")
    user = ctx[0]
    from soar.iam.db import get_iam_db
    from soar.iam.rbac_service import RBACService
    with get_iam_db() as db:
        roles = [r.name for r in RBACService.get_user_roles(db, user.id)]
        perms = set(RBACService.get_user_permissions(db, user.id))
    return Identity(user_id=str(user.id), username=str(user.username), roles=roles, permissions=perms)


async def _json(request: Request) -> Dict[str, Any]:
    body = await request.body()
    if len(body) > 64 * 1024:
        raise HTTPException(status_code=413, detail="Request too large")
    try:
        data = json.loads(body or b"{}")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Request body must be valid JSON") from None
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    return data


def _recommendation_for_alert(service: Any, alert_id: str) -> Any:
    rec_store = service.orchestrator.recommendation_store
    rec = rec_store.get_by_alert_id(alert_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Recommendation not found for this alert")
    if rec.get("alert_id") != alert_id or not rec.get("recommendation_id"):
        raise HTTPException(status_code=409, detail="Recommendation/alert relationship is inconsistent")
    canonical = rec_store.get_recommendation(rec["recommendation_id"])
    if canonical is None or canonical.get("alert_id") != alert_id:
        raise HTTPException(status_code=409, detail="Recommendation/alert relationship is inconsistent")
    from soc_dashboard.server import console_live_only
    if console_live_only() and str(canonical.get("source_mode") or "").lower() != "live":
        raise HTTPException(status_code=404, detail="Recommendation not found for this alert")
    return canonical


def _assistant_alert_context(store: AgentStore, session_id: str, message_id: str, user_id: str) -> tuple:
    session = store.get_session(session_id, user_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    if session.get("profile") != "soc_l1":
        raise HTTPException(status_code=403, detail="Only the SOC L1 agent can submit triage review or escalation")
    message = next((item for item in session["messages"]
                    if item["message_id"] == message_id and item["role"] == "assistant"), None)
    if message is None:
        raise HTTPException(status_code=404, detail="Assistant result not found")
    result = message.get("result") or {}
    analysis = result.get("analysis") or {}
    task = result.get("task") or {}
    alert_id = session.get("alert_id")
    if (not alert_id or analysis.get("alert_id") != alert_id or task.get("alert_id") != alert_id):
        raise HTTPException(status_code=409, detail="AI result does not match the session alert")
    return session, message, result, analysis, alert_id


def _review_matches_message(review: Any, message_id: str) -> bool:
    original = review.get("original_ai_result") if isinstance(review, dict) else None
    return isinstance(original, dict) and original.get("message_id") == message_id


def _handoff_payload(recommendation: Dict[str, Any], recommendation_store: Any, result: Dict[str, Any],
                     analysis: Dict[str, Any], review: Dict[str, Any], draft: Dict[str, Any],
                     sender_note: str) -> Dict[str, Any]:
    alert_id = str(recommendation["alert_id"])
    source_alert = recommendation.get("source_alert") or {}
    source_entities = extract_alert({"source_alert": source_alert})
    tool_calls = {str(call.get("ref")): call for call in result.get("tool_calls") or []
                  if isinstance(call, dict) and call.get("ref")}
    findings: Dict[str, List[Dict[str, Any]]] = {"FACT": [], "HYPOTHESIS": [], "GAP": []}
    for finding in analysis.get("findings") or []:
        if not isinstance(finding, dict) or finding.get("kind") not in findings:
            raise HTTPException(status_code=409, detail="AI result contains an invalid finding")
        kind = finding["kind"]
        refs = [str(ref) for ref in finding.get("evidence") or [] if ref]
        if kind == "FACT" and (not refs or any(
                ref not in tool_calls or tool_calls[ref].get("status") != "SUCCESS" for ref in refs)):
            raise HTTPException(status_code=409, detail="A factual finding has no successful evidence reference")
        findings[kind].append({"text": str(finding.get("text") or "")[:1200], "source_refs": refs})

    evidence = []
    for item in recommendation.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        reference_id = item.get("evidence_id") or item.get("id")
        if not reference_id:
            continue
        evidence.append({
            "reference_id": reference_id,
            "title": str(item.get("title") or "")[:300],
            "origin": item.get("origin") or metadata.get("origin"),
            "evidence_category": item.get("evidence_category") or metadata.get("evidence_category"),
            "provenance": item.get("provenance") or metadata.get("provenance"),
        })

    indicators = [{"type": kind, "value": value, "source": "persisted_alert"}
                  for kind, value in source_entities.entities.items()]
    source_only = extract_alert({"source_alert": source_alert})
    mitre = {
        "techniques": source_only.techniques,
        "tactics": source_only.tactics,
        "source": "persisted_alert_rule_metadata",
    } if source_only.techniques or source_only.tactics else None

    draft_payload = draft.get("payload") if isinstance(draft.get("payload"), dict) else {}
    alert_refs = [alert_id]
    requested_refs = draft_payload.get("alert_refs")
    correlation_alert = extract_alert(recommendation)
    related_ids = []
    if isinstance(requested_refs, list) and correlation_alert.ts is not None:
        candidates = {
            str(item.get("alert_id")): item
            for item in recommendation_store.list_recommendations(
                limit=RECENT_WINDOW, summary=True, source_mode=correlation_alert.source_mode,
            )
            if isinstance(item, dict) and item.get("alert_id")
        }
        candidates[alert_id] = recommendation
        for value in requested_refs[:20]:
            if not isinstance(value, str) or value == alert_id:
                continue
            related = recommendation_store.get_by_alert_id(value)
            if related and related.get("alert_id") == value:
                candidates[value] = related

        window_seconds = 24 * 60 * 60
        correlated_candidates = []
        for candidate in candidates.values():
            candidate_alert = extract_alert(candidate)
            if candidate_alert.source_mode != correlation_alert.source_mode or candidate_alert.ts is None:
                continue
            if abs(candidate_alert.ts - correlation_alert.ts) > window_seconds:
                continue
            correlated_candidates.append(candidate)

        incidents = correlate_alerts(
            correlated_candidates,
            CorrelationConfig(window_seconds=window_seconds),
        )["incidents"]
        incident = next((item for item in incidents if alert_id in item["alert_ids"]), None)
        if incident:
            correlated_ids = set(incident["alert_ids"])
            candidates_by_id = {}
            for candidate in correlated_candidates:
                candidate_alert = extract_alert(candidate)
                candidates_by_id[candidate_alert.alert_id] = candidate_alert
            related_ids = [
                value for value in requested_refs[:20]
                if isinstance(value, str) and value != alert_id and value in correlated_ids
                and len({
                    entity_type for entity_type, entity_value in correlation_alert.entities.items()
                    if candidates_by_id[value].entities.get(entity_type) == entity_value
                }) >= 2
            ]
    alert_refs.extend(dict.fromkeys(related_ids))
    questions = [str(q)[:500] for q in draft_payload.get("questions_for_l2") or [] if isinstance(q, str)][:20]
    recommendations = [
        str(item.get("action"))[:500] for item in analysis.get("recommendations") or []
        if isinstance(item, dict) and item.get("executed") is False and item.get("action")
    ][:20]
    confidence = analysis.get("confidence") or {}
    classification = str(analysis.get("classification") or "INSUFFICIENT_DATA")
    severity = str(analysis.get("severity") or recommendation.get("severity") or "UNKNOWN")
    false_positive = None
    if classification == "FALSE_POSITIVE_LIKELY":
        false_positive = {
            "classification": classification,
            "supporting_findings": [item for item in findings["FACT"]
                                    if "bỏ qua" in item["text"].lower() or "dismiss" in item["text"].lower()],
        }
    return {
        "schema_version": 1,
        "alert_id": alert_id,
        "alert_refs": alert_refs,
        "recommendation_id": recommendation["recommendation_id"],
        "case_id": (recommendation.get("analyst_review") or {}).get("case_file", {}).get("case_id"),
        "alert_summary": str(recommendation.get("summary") or "")[:600],
        "alert_context": {
            "source_mode": recommendation.get("source_mode"),
            "timestamp": source_alert.get("timestamp"),
            "rule_id": source_entities.rule_id,
            "rule_description": source_entities.description,
            "severity": recommendation.get("severity") or source_entities.severity,
            "entities": source_entities.entities,
            "source_alert_reference": {"recommendation_id": recommendation["recommendation_id"],
                                       "field": "source_alert"},
        },
        "classification": classification,
        "severity": severity,
        "confidence": confidence.get("score"),
        "facts": [item["text"] for item in findings["FACT"]],
        "observed_facts": findings["FACT"],
        "hypotheses": findings["HYPOTHESIS"],
        "unknowns": [item["text"] for item in findings["GAP"]],
        "gaps": [item["text"] for item in findings["GAP"]],
        "evidence_references": evidence,
        "indicators": indicators,
        "mitre_mapping": mitre,
        "false_positive_assessment": false_positive,
        "ai_findings": {
            "classification": classification,
            "severity": severity,
            "confidence": confidence.get("score"),
            "headline": str(analysis.get("headline") or "")[:600],
        },
        "analyst_review": review,
        "analyst_assessment": {
            "decision": review.get("decision"),
            "classification": (review.get("revised") or {}).get("classification", classification),
            "severity": (review.get("revised") or {}).get("severity", severity),
            "confidence": (review.get("revised") or {}).get("confidence", confidence.get("score")),
        },
        "escalation_reason": [str(reason)[:500] for reason in
                             (analysis.get("escalation") or {}).get("reasons") or []][:20],
        "questions_for_l2": questions,
        "recommended_investigation_steps": recommendations,
        "sender_note": sender_note or None,
        "executed": False,
    }


def get_agent_routes(service: Any) -> List[Route]:
    store = AgentStore()

    def runtime() -> AgentRuntime:
        from soc_dashboard.server import console_live_only
        orch = service.orchestrator
        ports = Ports(recommendation_store=orch.recommendation_store, live_only=console_live_only(),
                      allow_live_graph=bool(getattr(orch, "live_enrichment_enabled", False)))
        return AgentRuntime(ports, store=store)

    async def profile(request: Request) -> JSONResponse:
        ident = _identity(request)
        try:
            return JSONResponse(AgentRuntime.describe(ident, request.query_params.get("agent") or None), headers=_NO_STORE)
        except AgentAccessError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None

    async def chat(request: Request) -> JSONResponse:
        ident = _identity(request)
        if not _limiter.allow(ident.user_id):
            raise HTTPException(status_code=429, detail=f"At most {RATE_LIMIT_PER_MINUTE} agent requests per minute")
        data = await _json(request)
        message = data.get("message")
        if not isinstance(message, str):
            raise HTTPException(status_code=400, detail="message must be a string")
        context = data.get("context") if isinstance(data.get("context"), dict) else {}
        handoff_id = context.get("handoff_id")
        context = {k: context.get(k) for k in ("alert_id", "view") if context.get(k) is not None}
        if handoff_id is not None:  # G-3: continue an accepted L1 handoff; the server, not the browser, supplies it
            context.update(_continuation_context(ident, str(handoff_id), context.get("alert_id")))
            data["agent"] = context.pop("agent")
        import anyio
        try:
            out = await anyio.to_thread.run_sync(lambda: runtime().handle(
                ident, message, session_id=data.get("session_id") or None, context=context,
                requested_profile=data.get("agent") or None))
        except AgentAccessError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        return JSONResponse(out, headers=_NO_STORE)

    async def sessions(request: Request) -> JSONResponse:
        ident = _identity(request)
        return JSONResponse({"sessions": store.list_sessions(ident.user_id)}, headers=_NO_STORE)

    async def session_detail(request: Request) -> JSONResponse:
        ident = _identity(request)
        sid = request.path_params["session_id"]
        s = store.get_session(sid, ident.user_id)
        if s is None:  # another user's session looks exactly like a missing one (no IDOR oracle)
            raise HTTPException(status_code=404, detail="Session not found")
        for message in s["messages"]:
            result = message.get("result") or {}
            analysis = result.get("analysis") or {}
            if s.get("profile") != "soc_l1" or not analysis.get("alert_id"):
                continue
            rec = service.orchestrator.recommendation_store.get_by_alert_id(analysis["alert_id"])
            if rec and rec.get("alert_id") == analysis["alert_id"]:
                review = (rec.get("analyst_review") or {}).get("ai_triage_review")
                if _review_matches_message(review, message["message_id"]):
                    message["triage_review"] = review
        from soar.agents.runtime import public_analysis  # CITE-01: stored provenance never goes back to the browser
        for message in s["messages"]:
            result = message.get("result")
            if isinstance(result, dict) and isinstance(result.get("analysis"), dict):
                message["result"] = {**result, "analysis": public_analysis(result["analysis"],
                                                                           (result.get("task") or {}).get("id") or "")}
        s["tool_calls"] = store.tool_calls(sid, ident.user_id)
        return JSONResponse(s, headers=_NO_STORE)

    async def triage_review(request: Request) -> JSONResponse:
        ident = _identity(request)
        if "alert.update" not in ident.permissions or "soc_l1" not in entitled_profiles(ident.roles, ident.permissions):
            raise HTTPException(status_code=403, detail="SOC L1 alert.update permission is required")
        data = await _json(request)
        allowed = {"session_id", "message_id", "decision", "note", "revised"}
        if set(data) - allowed:
            raise HTTPException(status_code=400, detail="Unsupported triage review fields")
        session_id, message_id = str(data.get("session_id") or ""), str(data.get("message_id") or "")
        session, message, result, analysis, alert_id = _assistant_alert_context(
            store, session_id, message_id, ident.user_id)
        decision = str(data.get("decision") or "").upper()
        if decision not in {"ACCEPTED", "MODIFIED", "REJECTED"}:
            raise HTTPException(status_code=400, detail="decision must be ACCEPTED, MODIFIED or REJECTED")
        note = data.get("note")
        if not isinstance(note, str) or not note.strip() or len(note.strip()) > 2000:
            raise HTTPException(status_code=400, detail="note must contain 1..2000 characters")
        reviewed = {"decision": decision, "note": note.strip(),
                    "analyst": {"user_id": ident.user_id, "username": ident.username},
                    "original_ai_result": {
                        "session_id": session_id,
                        "message_id": message_id,
                        "sha256": hashlib.sha256(json.dumps(
                            analysis, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
                        ).encode("utf-8")).hexdigest(),
                        "ai_mode": (result.get("ai") or {}).get("mode"),
                        "ai_status": (result.get("ai") or {}).get("status"),
                    }}
        if decision == "MODIFIED":
            revised = data.get("revised")
            if not isinstance(revised, dict) or set(revised) != {"classification", "severity", "confidence"}:
                raise HTTPException(status_code=400, detail="MODIFIED requires classification, severity and confidence")
            classification = str(revised["classification"]).upper()
            severity = str(revised["severity"]).upper()
            confidence = revised["confidence"]
            if classification not in TRIAGE_CLASSIFICATIONS or severity not in TRIAGE_SEVERITIES:
                raise HTTPException(status_code=400, detail="Invalid revised classification or severity")
            if (
                isinstance(confidence, bool)
                or not isinstance(confidence, (int, float))
                or not 0 <= confidence <= 1
                or not math.isfinite(confidence)
            ):
                raise HTTPException(status_code=400, detail="revised confidence must be a number in [0, 1]")
            reviewed["revised"] = {"classification": classification, "severity": severity,
                                   "confidence": float(confidence)}
        elif "revised" in data:
            raise HTTPException(status_code=400, detail="revised values are only valid for MODIFIED")

        recommendation = _recommendation_for_alert(service, alert_id)
        if recommendation["alert_id"] != session.get("alert_id"):
            raise HTTPException(status_code=409, detail="Recommendation does not match the agent session alert")
        try:
            saved = service.orchestrator.recommendation_store.record_triage_review(
                recommendation["recommendation_id"], alert_id=alert_id, review=reviewed)
        except TriageReviewConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        if saved is None:
            raise HTTPException(status_code=404, detail="Recommendation not found")
        return JSONResponse({"review": saved["review"], "recommendation_id": recommendation["recommendation_id"],
                             "case_id": (recommendation.get("analyst_review") or {}).get("case_file", {}).get("case_id")
                             or f"CASE-{alert_id}", "idempotent": not saved["created"]},
                            status_code=200 if not saved["created"] else 201, headers=_NO_STORE)

    def _continuation_context(ident: Identity, handoff_id: str, alert_id: Any) -> Dict[str, Any]:
        h = store.get_handoff(handoff_id[:64])
        if h is None:
            raise HTTPException(status_code=404, detail="Handoff not found")
        if h.get("to_profile") not in entitled_profiles(ident.roles, ident.permissions) or h.get("to_profile") != "soc_l2":
            raise HTTPException(status_code=403, detail="This handoff is addressed to another role")
        if h.get("status") != "ACCEPTED":
            raise HTTPException(status_code=409, detail="Only an ACCEPTED handoff can be continued")
        _sync_case(h)  # HF-05 reconciliation (idempotent)
        if not h.get("alert_id") or (alert_id is not None and str(alert_id) != h["alert_id"]):
            raise HTTPException(status_code=409, detail="Handoff does not match the selected alert")
        payload = h.get("payload") or {}
        keep = ("recommendation_id", "case_id", "alert_refs", "classification", "severity", "confidence", "facts",
                "hypotheses", "gaps", "questions_for_l2", "indicators", "mitre_mapping", "evidence_references",
                "analyst_review", "sender_note")
        return {"alert_id": h["alert_id"], "agent": "soc_l2",
                "handoff": {"handoff_id": h["id"], "from_profile": h.get("from_profile"),
                            "created_by": h.get("created_by"), "decided_by": h.get("decided_by"),
                            **{k: payload.get(k) for k in keep if payload.get(k) is not None}}}

    async def _publish_handoff(h: Dict[str, Any]) -> None:
        """L2-INBOX: tell open consoles that the L2 inbox changed (ids and state only, no payload)."""
        try:
            await service.events.publish("handoff-updated", {"handoff_id": h.get("id"), "alert_id": h.get("alert_id"),
                                                             "to_profile": h.get("to_profile"), "status": h.get("status")})
        except Exception as exc:  # a missing realtime event never fails the handoff
            logger.debug("handoff event not published: %s", type(exc).__name__)

    def _sync_case(h: Dict[str, Any]) -> str:
        """HF-05: mirror the handoff state into CASE-<alert> (idempotent). The handoff decision is already committed
        and audited; a failed sync is retried by every later read of that handoff (continuation, case view)."""
        if h.get("kind") != "escalation_package" or not h.get("alert_id"):
            return "NOT_APPLICABLE"
        rec_store = service.orchestrator.recommendation_store
        try:
            rec = rec_store.get_by_alert_id(h["alert_id"])
            if not rec:
                return "PENDING"
            seq = [("OPEN", h.get("created_at"))]
            if h.get("status") in ("ACCEPTED", "RETURNED"):
                seq.append((h["status"], h.get("decided_at")))
            payload = h.get("payload") or {}
            review = payload.get("analyst_review") or {}
            reason = {"reasons": [str(r)[:300] for r in (payload.get("escalation_reason") or [])][:10],
                      "l1_note": str(payload.get("sender_note") or "")[:1000] or None,
                      "l1_decision": review.get("decision"), "l1_review_note": str(review.get("note") or "")[:1000] or None}
            for status, at in seq:
                rec_store.record_handoff_event(rec["recommendation_id"], alert_id=h["alert_id"], event={
                    "handoff_id": h["id"], "alert_id": h["alert_id"], "status": status, "at": at,
                    "created_by": h.get("created_by"), "decided_by": h.get("decided_by"),
                    "to_profile": h.get("to_profile"), "note": h.get("decision_note") if status != "OPEN" else None,
                    **(reason if status == "OPEN" else {})})
            return "SYNCED"
        except Exception as exc:  # the committed handoff stays valid; the case is reconciled on the next read
            logger.warning("case sync for handoff %s pending: %s", h.get("id"), type(exc).__name__)
            return "PENDING"

    async def create_handoff(request: Request) -> JSONResponse:
        ident = _identity(request)
        data = await _json(request)
        sid, mid = str(data.get("session_id") or ""), str(data.get("message_id") or "")
        s = store.get_session(sid, ident.user_id) if sid else None
        if s is None:
            raise HTTPException(status_code=404, detail="Session not found")
        msg = next((m for m in s["messages"] if m["message_id"] == mid and m["role"] == "assistant"), None)
        draft = ((msg or {}).get("result") or {}).get("handoff_draft")
        if not draft:
            raise HTTPException(status_code=400, detail="This agent answer has no handoff to send")
        kind = draft.get("kind")
        if s["profile"] not in entitled_profiles(ident.roles, ident.permissions):
            raise HTTPException(status_code=403, detail="You no longer hold the role of this agent")
        need = HANDOFF_PERMISSION.get(kind)
        if not need or need not in ident.permissions:
            raise HTTPException(status_code=403, detail=f"Sending this handoff requires '{need}'")
        prof = PROFILES[s["profile"]]
        if prof.handoff_kind != kind or prof.handoff_target != draft.get("to"):
            raise HTTPException(status_code=400, detail="Handoff kind does not match the agent")
        note = str(data.get("note") or "").strip()[:1000]
        payload = dict(draft.get("payload") or {})
        if kind == "escalation_package":
            if s["profile"] != "soc_l1" or draft.get("alert_id") != s.get("alert_id"):
                raise HTTPException(status_code=409, detail="Handoff alert does not match the L1 session")
            session, message, result, analysis, alert_id = _assistant_alert_context(store, sid, mid, ident.user_id)
            recommendation = _recommendation_for_alert(service, alert_id)
            review = (recommendation.get("analyst_review") or {}).get("ai_triage_review")
            if not _review_matches_message(review, mid):
                raise HTTPException(status_code=409, detail="Persist the L1 triage review before sending this handoff")
            case_file = (recommendation.get("analyst_review") or {}).get("case_file") or {}
            if case_file.get("case_id") != f"CASE-{alert_id}" or case_file.get("alert_id") != alert_id:
                raise HTTPException(status_code=409, detail="Recommendation/case/alert relationship is inconsistent")
            payload = _handoff_payload(recommendation, service.orchestrator.recommendation_store,
                                       result, analysis, review, draft, note)
            if payload.get("recommendation_id") != recommendation["recommendation_id"] or payload.get("alert_id") != alert_id:
                raise HTTPException(status_code=409, detail="Handoff relationship is inconsistent")
        elif note:
            payload["sender_note"] = note
        if store.handoff_for_message(mid):
            raise HTTPException(status_code=409, detail="Câu trả lời này đã được gửi bàn giao")
        try:
            h = store.create_handoff(kind=kind, from_profile=s["profile"], to_profile=draft["to"],
                                     created_by=ident.username, created_by_user_id=ident.user_id, session_id=sid,
                                     message_id=mid, alert_id=draft.get("alert_id"),
                                     title=str(draft.get("title") or kind), payload=payload)
        except HandoffError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        sync = _sync_case(h)
        await _publish_handoff(h)
        return JSONResponse({**h, "case_sync": sync}, status_code=201, headers=_NO_STORE)

    async def list_handoffs(request: Request) -> JSONResponse:
        ident = _identity(request)
        mine = entitled_profiles(ident.roles, ident.permissions)
        status = request.query_params.get("status") or None
        if status and status not in ("OPEN", "ACCEPTED", "RETURNED"):
            raise HTTPException(status_code=400, detail="status must be OPEN, ACCEPTED or RETURNED")
        inbox: List[Dict[str, Any]] = []
        for p in mine:
            inbox.extend(store.list_handoffs(to_profile=p, status=status, limit=50))
        sent = store.list_handoffs(created_by_user_id=ident.user_id, status=status, limit=50)
        return JSONResponse({"inbox": inbox, "sent": sent}, headers=_NO_STORE)

    async def decide_handoff(request: Request) -> JSONResponse:
        ident = _identity(request)
        data = await _json(request)
        decision = str(data.get("decision") or "").upper()
        note = str(data.get("note") or "").strip()
        if len(note) < 10:
            raise HTTPException(status_code=400, detail="note must be at least 10 characters")
        hid = request.path_params["handoff_id"]
        try:
            h = store.decide_handoff(hid, decision=decision, decided_by=ident.username, decided_by_user_id=ident.user_id,
                                     note=note, allowed_profiles=entitled_profiles(ident.roles, ident.permissions))
        except LookupError:
            raise HTTPException(status_code=404, detail="Handoff not found") from None
        except PermissionError as exc:
            _audit(ident, "AGENT_HANDOFF_DECIDE", hid, "DENIED", {"reason": str(exc)})
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except HandoffError as exc:
            _audit(ident, "AGENT_HANDOFF_DECIDE", hid, "DENIED", {"reason": str(exc)})
            raise HTTPException(status_code=409, detail=str(exc)) from None
        sync = _sync_case(h)
        await _publish_handoff(h)
        return JSONResponse({**h, "case_sync": sync}, headers=_NO_STORE)

    def _l2_permission(ident: Identity) -> None:
        if "case.update" not in ident.permissions or "soc_l2" not in entitled_profiles(ident.roles, ident.permissions):
            raise HTTPException(status_code=403, detail="SOC L2 case.update permission is required")

    async def create_investigation_report(request: Request) -> JSONResponse:
        """G-3: persist an L2 investigation report built by the server from the persisted L2 agent result. The
        browser chooses the result and states a conclusion; findings, evidence, author and links are server-owned."""
        ident = _identity(request)
        _l2_permission(ident)
        data = await _json(request)
        if set(data) - {"session_id", "message_id", "handoff_id", "conclusion", "note"}:
            raise HTTPException(status_code=400, detail="Unsupported investigation report fields")
        conclusion = str(data.get("conclusion") or "").upper()
        if conclusion not in L2_CONCLUSIONS:
            raise HTTPException(status_code=400, detail=f"conclusion must be one of {sorted(L2_CONCLUSIONS)}")
        note = data.get("note")
        if not isinstance(note, str) or not 10 <= len(note.strip()) <= 4000:
            raise HTTPException(status_code=400, detail="note must contain 10..4000 characters")
        sid, mid = str(data.get("session_id") or ""), str(data.get("message_id") or "")
        session = store.get_session(sid, ident.user_id) if sid else None
        if session is None:
            raise HTTPException(status_code=404, detail="Session not found")
        if session.get("profile") != "soc_l2":
            raise HTTPException(status_code=403, detail="Only an SOC L2 agent result can become an investigation report")
        message = next((m for m in session["messages"] if m["message_id"] == mid and m["role"] == "assistant"), None)
        if message is None:
            raise HTTPException(status_code=404, detail="Assistant result not found")
        result = message.get("result") or {}
        analysis = result.get("analysis") or {}
        alert_id = session.get("alert_id")
        if not alert_id or analysis.get("alert_id") != alert_id or (result.get("task") or {}).get("alert_id") != alert_id:
            raise HTTPException(status_code=409, detail="AI result does not match the session alert")
        handoff_id = data.get("handoff_id")
        if handoff_id is not None:
            h = store.get_handoff(str(handoff_id)[:64])
            if (h is None or h.get("alert_id") != alert_id or h.get("status") != "ACCEPTED"
                    or h.get("to_profile") != "soc_l2"):
                raise HTTPException(status_code=409, detail="Handoff is not an accepted SOC L2 handoff of this alert")
        recommendation = _recommendation_for_alert(service, alert_id)
        findings = analysis.get("findings") or []
        ai = result.get("ai") or {}
        report = {
            "report_id": f"l2r-{uuid.uuid5(uuid.NAMESPACE_URL, mid).hex}",
            "alert_id": alert_id, "handoff_id": str(handoff_id) if handoff_id is not None else None,
            "conclusion": conclusion, "note": note.strip(),
            "author": {"user_id": ident.user_id, "username": ident.username},
            "facts": [f for f in findings if f.get("kind") == "FACT"],
            "hypotheses": [f for f in findings if f.get("kind") == "HYPOTHESIS"],
            "gaps": [f for f in findings if f.get("kind") == "GAP"],
            "timeline": (analysis.get("timeline") or [])[:25], "risk": analysis.get("risk") or {},
            "entities": analysis.get("entities") or {}, "not_observed": analysis.get("not_observed") or [],
            "evidence": [{"ref": c.get("ref"), "tool": c.get("tool"), "status": c.get("status")}
                         for c in result.get("tool_calls") or []],
            "recommendations": [{**r, "executed": False} for r in analysis.get("recommendations") or []],
            "l1_handoff": analysis.get("l1_handoff"),
            "source": {"session_id": sid, "message_id": mid,
                       "sha256": hashlib.sha256(json.dumps(analysis, ensure_ascii=False, sort_keys=True,
                                                           default=str).encode("utf-8")).hexdigest(),
                       "ai_mode": ai.get("mode"), "ai_status": ai.get("status"),
                       "grounding": (ai.get("grounding") or {}).get("guard_status")},
            "executed": False,
        }
        try:
            saved = service.orchestrator.recommendation_store.record_l2_investigation(
                recommendation["recommendation_id"], alert_id=alert_id, report=report)
        except InvestigationReportConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        except InvestigationAuditPending as exc:
            raise HTTPException(status_code=503, detail=f"{exc}; repeat the same request") from None
        if saved is None:
            raise HTTPException(status_code=404, detail="Recommendation not found")
        return JSONResponse({"report": saved["report"], "case_id": f"CASE-{alert_id}",
                             "recommendation_id": recommendation["recommendation_id"],
                             "idempotent": not saved["created"]},
                            status_code=201 if saved["created"] else 200, headers=_NO_STORE)

    async def list_investigation_reports(request: Request) -> JSONResponse:
        ident = _identity(request)
        if not ({"case.view", "case.read", "case.update"} & ident.permissions):
            raise HTTPException(status_code=403, detail="case.view permission is required")
        alert_id = str(request.query_params.get("alert_id") or "")
        if not alert_id or len(alert_id) > 200:
            raise HTTPException(status_code=400, detail="alert_id is required")
        recommendation = _recommendation_for_alert(service, alert_id)
        for h in store.handoffs_for_alert(alert_id):
            _sync_case(h)  # HF-05 reconciliation
        recommendation = _recommendation_for_alert(service, alert_id)
        review = recommendation.get("analyst_review") or {}
        case_file = review.get("case_file") or {}
        return JSONResponse({"alert_id": alert_id, "case_id": case_file.get("case_id") or f"CASE-{alert_id}",
                             "case_status": case_file.get("status"), "case_owner": case_file.get("owner"),
                             "escalation": case_file.get("escalation"),
                             "handoff_events": case_file.get("handoff_events") or [],
                             "reports": case_file.get("investigations") or [],
                             "l1_triage_review": review.get("ai_triage_review")}, headers=_NO_STORE)

    return [
        Route("/api/v1/agent/profile", profile, methods=["GET"]),
        Route("/api/v1/agent/chat", chat, methods=["POST"]),
        Route("/api/v1/agent/sessions", sessions, methods=["GET"]),
        Route("/api/v1/agent/sessions/{session_id:str}", session_detail, methods=["GET"]),
        Route("/api/v1/agent/triage-review", triage_review, methods=["POST"]),
        Route("/api/v1/agent/handoffs", list_handoffs, methods=["GET"]),
        Route("/api/v1/agent/handoffs", create_handoff, methods=["POST"]),
        Route("/api/v1/agent/handoffs/{handoff_id:str}/decision", decide_handoff, methods=["POST"]),
        Route("/api/v1/agent/investigation-reports", create_investigation_report, methods=["POST"]),
        Route("/api/v1/agent/investigation-reports", list_investigation_reports, methods=["GET"]),
    ]


def _audit(ident: Identity, action: str, resource_id: str, result: str, meta: Dict[str, Any]) -> None:
    from soar.iam.audit_logger import IAMAuditLogger
    from soar.iam.db import SessionFactory
    with SessionFactory() as db:
        IAMAuditLogger.log(session=db, action=action, resource_type="agent_handoff", result=result,
                           actor_user_id=ident.user_id, actor_username=ident.username,
                           resource_id=resource_id[:64], metadata=meta)
        db.commit()
