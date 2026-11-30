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
from soar.agents.tools import Ports

HANDOFF_PERMISSION = {"escalation_package": "alert.update", "response_review": "response.approve",
                      "change_proposal": "workflow.update"}
RATE_LIMIT_PER_MINUTE = 20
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
        context = {k: context.get(k) for k in ("alert_id", "view") if context.get(k) is not None}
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
        s["tool_calls"] = store.tool_calls(sid, ident.user_id)
        return JSONResponse(s, headers=_NO_STORE)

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
        if note:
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
        _audit(ident, "AGENT_HANDOFF_CREATE", h["id"], "SUCCESS", {"kind": kind, "to": draft["to"]})
        return JSONResponse(h, status_code=201, headers=_NO_STORE)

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
        _audit(ident, "AGENT_HANDOFF_DECIDE", hid, "SUCCESS", {"decision": decision})
        return JSONResponse(h, headers=_NO_STORE)

    return [
        Route("/api/v1/agent/profile", profile, methods=["GET"]),
        Route("/api/v1/agent/chat", chat, methods=["POST"]),
        Route("/api/v1/agent/sessions", sessions, methods=["GET"]),
        Route("/api/v1/agent/sessions/{session_id:str}", session_detail, methods=["GET"]),
        Route("/api/v1/agent/handoffs", list_handoffs, methods=["GET"]),
        Route("/api/v1/agent/handoffs", create_handoff, methods=["POST"]),
        Route("/api/v1/agent/handoffs/{handoff_id:str}/decision", decide_handoff, methods=["POST"]),
    ]


def _audit(ident: Identity, action: str, resource_id: str, result: str, meta: Dict[str, Any]) -> None:
    try:
        from soar.iam.audit_logger import IAMAuditLogger
        from soar.iam.db import SessionFactory
        with SessionFactory() as db:
            IAMAuditLogger.log(session=db, action=action, resource_type="agent_handoff", result=result,
                               actor_user_id=ident.user_id, actor_username=ident.username,
                               resource_id=resource_id[:64], metadata=meta)
            db.commit()
    except Exception:
        pass
