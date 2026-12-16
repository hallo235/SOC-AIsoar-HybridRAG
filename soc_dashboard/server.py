from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import random
import socket  # noqa: F401  (re-exported)
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from .core import MockPipeline, safe_preview
from soc_knowledge.catalog import source_catalog
from soc_knowledge.dry_run import run_knowledge_dry_run
from soar.orchestrator import SOAROrchestrator
from soar.approval_store import (effective_approval_status, is_self_approval,
                                 open_for_human_request)
from soar.iam.bootstrap import bootstrap_iam
from soc_dashboard.iam_guard import require_permission, require_auth, require_ui_auth, get_current_user
from soc_dashboard.iam_routes import iam_routes
from soc_dashboard.routes.governance import governance_routes
from soc_dashboard.routes.ai_routes import get_ai_routes
from soc_dashboard.routes.incidents import get_incident_routes
from soc_dashboard.routes.agent_routes import get_agent_routes

logger = logging.getLogger("soc_dashboard")
WS_PROTOCOL = "soc.v1"                  # WS-TOKEN-01: selected subprotocol of /ws/events
WS_TOKEN_PROTOCOL_PREFIX = "soc.token."  # the session token travels in the handshake header, not the URL

MAX_LIST_LIMIT = 500
SUMMARY_EXCLUDED_FIELDS = (
    "recommended_playbook", "analysis", "audit_trail", "hybrid_rag", "evidence", "knowledge_references",
    "playbook_recommendation", "pipeline_stages", "source_alert", "investigation", "workflow",
)
# OPT-03 (2026-11-29): case/triage detail that only the investigation view reads (it lazy-loads the detail endpoint).
# Measured: these made a "summary" record ~14.5 KB (6.2 MB for 500, 880 ms); the list keeps compact case_meta/task_progress.
SUMMARY_DETAIL_ONLY_FIELDS = (
    "analyst_review", "case_file", "tasks", "observables", "notes", "extracted_entities", "operational_graph",
)


class SelectiveGZipMiddleware:
    """Gzip for the console page and API reads (soc1.html ~290 KB -> ~65 KB; the 500-alert summary list on every
    realtime reload). Never compresses authentication or webhook responses: compressing a secret next to
    attacker-influenced input enables BREACH-style length oracles. WebSocket traffic is passed through untouched."""
    SKIP_PREFIXES = ("/api/v1/auth", "/api/webhook", "/ws/", "/login", "/logout")

    def __init__(self, app: Any, minimum_size: int = 1024, compresslevel: int = 6) -> None:
        from starlette.middleware.gzip import GZipMiddleware
        self.app = app
        self.gzip = GZipMiddleware(app, minimum_size=minimum_size, compresslevel=compresslevel)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and not str(scope.get("path", "")).startswith(self.SKIP_PREFIXES):
            await self.gzip(scope, receive, send)
        else:
            await self.app(scope, receive, send)


class ObservabilityMiddleware:
    """Enterprise Distributed Observability Middleware: X-Correlation-ID & X-Response-Time-Ms."""
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        import uuid
        headers = dict(scope.get("headers", []))
        correlation_id = (
            headers.get(b"x-correlation-id", b"").decode("latin1").strip()
            or str(uuid.uuid4())
        )
        req_headers = list(scope.get("headers", []))
        if b"x-correlation-id" not in headers:
            req_headers.append((b"x-correlation-id", correlation_id.encode("latin1")))
            scope["headers"] = req_headers
        t0 = time.perf_counter()

        async def send_wrapper(message: Any) -> None:
            if message["type"] == "http.response.start":
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                res_headers = list(message.get("headers", []))
                res_headers.append((b"x-correlation-id", correlation_id.encode("latin1")))
                res_headers.append((b"x-response-time-ms", str(elapsed_ms).encode("latin1")))
                res_headers.append((b"x-frame-options", b"DENY"))
                res_headers.append((b"x-content-type-options", b"nosniff"))
                res_headers.append((b"referrer-policy", b"strict-origin-when-cross-origin"))
                res_headers.append((
                    b"content-security-policy",
                    b"default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; frame-ancestors 'none';"
                ))
                message["headers"] = res_headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


WEB_ROOT = Path(__file__).resolve().parent / "web"
MAX_REQUEST_BYTES = 6 * 1024 * 1024


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class EventHub:
    def __init__(self, max_events: int = 500) -> None:
        self.events: List[Dict[str, Any]] = []
        self.subscribers: set[asyncio.Queue[Dict[str, Any]]] = set()
        self.max_events = max_events
        self.latest_event_id = 0

    def history(self, after: int = 0) -> List[Dict[str, Any]]:
        return [dict(event) for event in self.events if event["event_id"] > after]

    async def publish(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.latest_event_id += 1
        event = {"event_id": self.latest_event_id, "type": event_type, "timestamp": utc_now_iso(), **payload}
        self.events.append(event)
        if len(self.events) > self.max_events:
            del self.events[:len(self.events) - self.max_events]
        for queue in tuple(self.subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait({"event_id": event["event_id"], "type": "history-sync-required"})
        return event


def _public_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    public = dict(alert)
    public["raw_event"] = safe_preview(alert.get("raw_event", {}))
    public["original_source"] = safe_preview(alert.get("original_source", {}))
    return public


def _client_is_local(request: Request) -> bool:
    if os.getenv("SOC_ALLOW_REMOTE", "false").lower() in ("true", "1", "yes"):
        return True
    host = request.client.host if request.client else ""
    if host in ("localhost", "127.0.0.1", "::1", "testclient"):
        return True
    try:
        return __import__("ipaddress").ip_address(host).is_loopback
    except ValueError:
        return False


def _actor(ctx: Any, data: Dict[str, Any], body_keys: tuple = (), default: str = "soc1_analyst") -> tuple:
    """
    Định danh người thao tác cho audit: (username, user_id).
    Khi request đã xác thực, danh tính LUÔN lấy từ phiên đăng nhập; trường trong body bị bỏ qua để chống giả mạo.
    Chỉ ở chế độ dev không strict (không có token) mới dùng giá trị trong body.
    """
    if ctx:
        user = ctx[0]
        return str(getattr(user, "username", "") or default), (str(getattr(user, "id", "")) or None)
    for key in body_keys:
        value = data.get(key)
        if value:
            return str(value), None
    return default, None


def _newest_live_record_epoch() -> Optional[float]:
    """EVID-01: epoch of the newest persisted live recommendation (an authenticated live alert that was processed)."""
    store = getattr(getattr(service, "orchestrator", None), "recommendation_store", None)
    if store is None:
        return None
    try:
        rows = store.list_recommendations(limit=1, source_mode="live", summary=True)
    except TypeError:
        rows = store.list_recommendations(limit=1, source_mode="live")
    if not rows:
        return None
    ts = rows[0].get("created_at") or rows[0].get("timestamp")
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return None


def console_live_only() -> bool:
    """LIVE-01 (ADR-46): the operational console shows live data only (no lab/simulation/replay records) and refuses
    the lab simulator. Default ON; the hermetic tests and the Windows demo set SOAR_CONSOLE_LIVE_ONLY=false."""
    return os.getenv("SOAR_CONSOLE_LIVE_ONLY", "true").strip().lower() not in ("0", "false", "no", "off")


def console_source_mode() -> Optional[str]:
    return "live" if console_live_only() else None


# WF-01 (ADR-44): statuses only the ingestion/AI pipeline sets — an analyst request may not forge them.
PIPELINE_ONLY_STATUSES = frozenset({"RECEIVED", "NORMALIZED", "ENRICHED", "ANALYZING", "ANALYZED", "RECOMMENDED", "FAILED"})
CASE_TASK_STATUSES = frozenset({"PENDING", "OPEN", "IN_PROGRESS", "COMPLETED", "SKIPPED"})


def _guard_analyst_transition(current_rec: Optional[Dict[str, Any]], new_status: str) -> None:
    """
    WF-01: server-side workflow rules for analyst status changes (the console only mirrors them).
      1. pipeline-only statuses are refused (400);
      2. a case whose approval was escalated by a human and is still PENDING cannot be closed or de-escalated by a
         status change (409) — the approval must be decided first through the Four-Eyes endpoint, otherwise an L1
         could close an escalated case without the L2 decision.
    """
    status = new_status.upper().strip()
    if status in PIPELINE_ONLY_STATUSES:
        raise HTTPException(status_code=400, detail=f"Status '{status}' is set by the pipeline only")
    if not current_rec or status == "ESCALATED":
        return
    approval = (current_rec.get("analyst_review") or {}).get("approval") or {}
    from soar.approval_store import SYSTEM_REQUESTER
    # APR-02: an approval past expires_at cannot be decided any more, so it must not lock the case either
    pending = effective_approval_status(approval) == "PENDING" and approval.get("approval_id")
    human_requested = approval.get("requested_by") not in (None, "", SYSTEM_REQUESTER)
    if pending and human_requested and str(current_rec.get("status") or "").upper() == "ESCALATED":
        raise HTTPException(
            status_code=409,
            detail="Escalated case has a PENDING approval: decide it through /api/v1/approvals/{id}/decision "
                   "(Four-Eyes) before changing the case status",
        )


def _require_local(request: Request) -> None:
    if not _client_is_local(request):
        raise HTTPException(status_code=403, detail="This development service is localhost-only")


async def _read_json(request: Request) -> Dict[str, Any]:
    if int(request.headers.get("content-length", "0") or 0) > MAX_REQUEST_BYTES:
        raise HTTPException(status_code=413, detail="Request exceeds the 6 MiB limit")
    try:
        body = await request.body()
        if len(body) > MAX_REQUEST_BYTES:
            raise HTTPException(status_code=413, detail="Request exceeds the 6 MiB limit")
        data = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Request body must be valid JSON") from None
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    return data


class DashboardService:
    def __init__(self) -> None:
        self.pipeline = MockPipeline()
        self.events = EventHub()
        self.orchestrator = SOAROrchestrator()
        self._approvals_cache: Dict[str, Any] = {}
        self._approvals_cache_ts: float = 0.0
        self._approvals_cache_time: float = 0.0

    async def login_page(self, request: Request) -> Response:
        _require_local(request)
        ctx = get_current_user(request)
        # TAB-01: ?fresh=1 always shows the form, so a new browser tab can sign in as another account (per-tab session)
        if ctx and request.query_params.get("fresh") != "1":
            from soc_dashboard.iam_routes import safe_next_path
            # SEC-04: chống open redirect (/login?next=//evil.example) — chỉ đường dẫn tương đối cùng origin
            next_url = safe_next_path(request.query_params.get("next") or "/")
            return RedirectResponse(url=next_url, status_code=303)
        return FileResponse(WEB_ROOT / "login.html")

    async def logout_page(self, request: Request) -> Response:
        from soar.iam.auth_service import AuthService
        from soar.iam.db import get_iam_db
        from soc_dashboard.iam_guard import extract_bearer_token
        token = extract_bearer_token(request)
        if token:
            with get_iam_db() as db:
                AuthService.logout(db, token)
        resp = RedirectResponse(url="/login", status_code=303)
        resp.delete_cookie(key="soc_session_token", path="/")
        return resp

    async def index(self, request: Request) -> Response:
        _require_local(request)
        auth = require_ui_auth(request)
        if isinstance(auth, Response):
            return auth
        return FileResponse(WEB_ROOT / "index.html")

    async def soc1_page(self, request: Request) -> Response:
        _require_local(request)
        auth = require_ui_auth(request)
        if isinstance(auth, Response):
            return auth
        return FileResponse(WEB_ROOT / "soc1.html")

    async def config_page(self, request: Request) -> Response:
        _require_local(request)
        auth = require_ui_auth(request)
        if isinstance(auth, Response):
            return auth
        return FileResponse(WEB_ROOT / "soc_config.html")

    async def get_soar_config(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "playbook.view")
        from soar.config_store import config_manager
        return JSONResponse(config_manager.get_config().to_dict())

    async def update_soar_config(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "playbook.manage")
        from soar.config_store import config_manager
        data = await _read_json(request)
        updated = config_manager.update_config(data)
        return JSONResponse(updated.to_dict())

    async def list_playbooks(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "playbook.view")
        from soar.playbook_engine import playbook_engine
        return JSONResponse({"playbooks": playbook_engine.list_playbooks_metadata()})

    async def assets(self, request: Request) -> Response:
        _require_local(request)
        asset = request.path_params["asset"]
        if asset == "favicon.ico":  # browsers ask for it on every page; answer without a 404 in the console
            return Response(status_code=204, headers={"Cache-Control": "max-age=86400"})
        if asset not in {"app.js", "styles.css", "soc1.css", "soc1.js", "soc1-i18n.js", "soc1-agent.js"}:  # I18N-01, ADR-48
            raise HTTPException(status_code=404)
        # MAINT-01: the console logic/styles are separate files; revalidate on every load (ETag) so a patch is
        # picked up without a hard refresh.
        return FileResponse(WEB_ROOT / asset, headers={"Cache-Control": "no-cache"})

    async def health(self, request: Request) -> JSONResponse:
        _require_local(request)
        from soar.config_store import config_manager
        live_gemini_enabled = (
            self.orchestrator.live_enrichment_enabled
            and bool(getattr(self.orchestrator.ai_analyst, "client", None))
        )
        live_neo4j_enabled = (
            self.orchestrator.live_enrichment_enabled
            and config_manager.get_config().neo4j_kb.live_traversal_enabled
        )
        return JSONResponse({
            "status": "ready",
            "repository": "mock",
            "analysis_provider": "gemini" if live_gemini_enabled else "mock",
            "soar_orchestrator": "active",
            "case_management": "native_soc1",
            "neo4j_writes_enabled": False,
            "live_enrichment_enabled": self.orchestrator.live_enrichment_enabled,
            "live_gemini_enabled": live_gemini_enabled,
            "live_neo4j_enabled": live_neo4j_enabled,
            "security_actions_enabled": False,
            "webhook_auth": __import__("soc_dashboard.webhook_guard", fromlist=["auth_mode"]).auth_mode(),
            "webhook_max_bytes": __import__("soc_dashboard.webhook_guard", fromlist=["max_bytes"]).max_bytes(),
            "websocket": "/ws/events",
        })

    async def catalog(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "telemetry.view")
        from .core import dataset_catalog
        return JSONResponse(dataset_catalog())

    async def dry_run(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "telemetry.view")
        content_type = request.headers.get("content-type", "")
        try:
            if "multipart/form-data" in content_type:
                form = await request.form()
                upload = form.get("file")
                if isinstance(upload, UploadFile) and upload.filename:
                    raw = await upload.read(MAX_REQUEST_BYTES + 1)
                    if len(raw) > MAX_REQUEST_BYTES:
                        raise HTTPException(status_code=413, detail="Upload exceeds the 6 MiB request limit")
                    file_name = Path(upload.filename).name
                    mapping_text = form.get("mapping")
                    mapping = json.loads(mapping_text) if isinstance(mapping_text, str) and mapping_text else None
                    result = self.pipeline.dry_run(file_name=file_name, content=raw.decode("utf-8-sig"), mapping=mapping)
                else:
                    source_path = str(form.get("source_path") or "")
                    mapping_text = form.get("mapping")
                    mapping = json.loads(mapping_text) if isinstance(mapping_text, str) and mapping_text else None
                    result = self.pipeline.dry_run(source_path=source_path, mapping=mapping)
            else:
                data = await _read_json(request)
                result = self.pipeline.dry_run(
                    source_path=data.get("source_path"),
                    file_name=data.get("file_name"),
                    content=data.get("content"),
                    mapping=data.get("mapping"),
                )
        except HTTPException:
            raise
        except (ValueError, OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        return JSONResponse(result)

    async def ingest(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "telemetry.ingest")
        data = await _read_json(request)
        try:
            result = self.pipeline.ingest_mock(
                request.path_params["run_id"],
                confirmed=data.get("confirm_mock_ingestion") is True,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from None
        except (ValueError, PermissionError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        for alert_id in result.get("alert_ids", []):
            item = self.pipeline.alerts[alert_id]
            alert = item["alert"]
            public_alert = _public_alert(alert)
            item["status"] = "ANALYZING"
            await self.events.publish("new-alert", {"alert_id": alert_id, "alert": public_alert, "mode": "MOCK_ONLY"})
            try:
                evidence = self.pipeline.graph.retrieve(alert)
                context = {"status": "SUCCESS" if evidence else "NOT_FOUND", "evidence": evidence, "mode": "mock_graph_repository"}
                from .core import analyze_mock
                analysis = analyze_mock(alert, evidence)
                self.pipeline.analyses[alert_id] = analysis
                item["status"] = "ANALYZED"
                await self.events.publish("analysis-completed", {
                    "alert_id": alert_id,
                    "alert": public_alert,
                    "context": context,
                    "analysis": analysis,
                    "mode": "MOCK_ONLY",
                })
            except Exception as exc:
                item["status"] = "ANALYSIS_FAILED"
                await self.events.publish("analysis-failed", {"alert_id": alert_id, "error": type(exc).__name__, "mode": "MOCK_ONLY"})
        return JSONResponse(result)

    async def receive_alert(self, request: Request) -> JSONResponse:
        """
        4N.39: thin wrapper that records the webhook outcome for integration health (soar/integration_health.py).
        Only status, rejection category, source name and peer IP are recorded — never headers, tokens or payloads.
        Rejected requests are attributed by path (no untrusted body is read for that); accepted ones by `source`.
        """
        from soar.integration_health import ingress_registry

        peer = request.client.host if request.client else None
        default_source = "wazuh" if request.url.path.rstrip("/").endswith("/webhook/wazuh") else "webhook"
        try:
            response = await self._receive_alert_impl(request)
        except HTTPException as exc:
            ingress_registry.record(source=default_source, status=exc.status_code, detail=str(exc.detail), peer_ip=peer)
            raise
        source, detail, duplicate = default_source, "", False
        try:
            body = json.loads(bytes(response.body or b"{}"))
            detail = str(body.get("detail") or "")
            duplicate = "DUPLICATE" in str(body.get("status") or "").upper() or bool(body.get("duplicate"))
            if 200 <= response.status_code < 300:
                cached = getattr(request, "_body", None)
                data = json.loads(cached) if cached else {}
                inner = data.get("alert", data) if isinstance(data, dict) else {}
                source = str((data.get("source") if isinstance(data, dict) else None)
                             or (inner.get("source_type") if isinstance(inner, dict) else None) or default_source)
        except (ValueError, TypeError, AttributeError):
            pass
        ingress_registry.record(source=source, status=response.status_code, detail=detail, peer_ip=peer,
                                duplicate=duplicate)
        return response

    async def integrations_health(self, request: Request) -> JSONResponse:
        """4N.39: evidence-based integration health (ingress, optional TCP probes, local Tailscale status)."""
        _require_local(request)
        require_permission(request, "platform.health.read")
        import anyio
        from soar.integration_health import integration_health

        report = await anyio.to_thread.run_sync(integration_health)
        live_gemini = (self.orchestrator.live_enrichment_enabled
                       and bool(getattr(self.orchestrator.ai_analyst, "client", None)))
        report["ai"] = {"live_gemini_enabled": live_gemini,
                        "mode": "LIVE" if live_gemini else "AI_DEGRADED_OR_DISABLED (deterministic rules)"}
        return JSONResponse(report)

    async def _receive_alert_impl(self, request: Request) -> JSONResponse:
        """Tiếp nhận alert Wazuh -> phân tích (advisory only). Kiểm soát đầu vào: soc_dashboard/webhook_guard.py."""
        from . import webhook_guard as wg

        started = time.perf_counter()
        client = request.client.host if request.client else "unknown"
        _require_local(request)

        if hasattr(wg, "is_ingress_enabled") and not wg.is_ingress_enabled():
            return JSONResponse({"status": "REJECTED", "detail": "Ingress administratively disabled"}, status_code=503)

        # 4N.40: credential bắt buộc cho mọi request qua proxy / remote; thiếu cấu hình -> fail-closed 503.
        auth_reason = wg.credential_requirement(client, request.headers)
        if auth_reason and not wg.credential_configured():
            wg.log_event(client=client, status=503, reason="auth_not_configured", policy=auth_reason)
            return JSONResponse({
                "status": "REJECTED",
                "detail": "webhook credential required but not configured (set SOAR_WEBHOOK_TOKEN or SOAR_WEBHOOK_SECRET)",
            }, status_code=503)

        token_error = wg.check_token(request.headers)
        if token_error:
            wg.log_event(client=client, status=401, reason="auth")
            return JSONResponse({"status": "REJECTED", "detail": token_error}, status_code=401)

        ts_error = wg.check_timestamp_replay(request.headers)
        if ts_error:
            wg.log_event(client=client, status=401, reason="replay")
            return JSONResponse({"status": "REJECTED", "detail": ts_error}, status_code=401)

        allowed, retry_after = wg.rate_limiter.allow(client)
        if not allowed:
            wg.log_event(client=client, status=429, reason="rate_limit")
            return JSONResponse({"status": "REJECTED", "detail": "rate limit exceeded"}, status_code=429,
                                headers={"Retry-After": str(int(retry_after) + 1)})

        declared, cl_error = wg.parse_content_length(request.headers.get("content-length"))
        if cl_error:
            return JSONResponse({"status": "REJECTED", "detail": cl_error}, status_code=400)
        limit = wg.max_bytes()
        if declared is not None and declared > limit:
            wg.log_event(client=client, status=413, bytes=declared)
            return JSONResponse({"status": "REJECTED", "detail": f"payload exceeds {limit} bytes"}, status_code=413)
        # Đọc theo luồng và dừng ngay khi vượt giới hạn (kể cả Transfer-Encoding: chunked không có Content-Length)
        chunks: List[bytes] = []
        received = 0
        async for chunk in request.stream():
            received += len(chunk)
            if received > limit:
                wg.log_event(client=client, status=413, bytes=received)
                return JSONResponse({"status": "REJECTED", "detail": f"payload exceeds {limit} bytes"}, status_code=413)
            chunks.append(chunk)
        body = b"".join(chunks)
        request._body = body  # receive_alert() đọc lại body đã cache để ghi nhận nguồn

        hmac_error = wg.check_hmac_signature(request.headers, body)
        if hmac_error:
            wg.log_event(client=client, status=401, reason="hmac")
            return JSONResponse({"status": "REJECTED", "detail": hmac_error}, status_code=401)
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            wg.log_event(client=client, status=400, reason="invalid_json", bytes=len(body))
            return JSONResponse({"status": "REJECTED", "detail": "Request body must be valid JSON"}, status_code=400)
        if not isinstance(data, dict):
            wg.log_event(client=client, status=400, reason="not_object", bytes=len(body))
            return JSONResponse({"status": "REJECTED", "detail": "Request body must be a JSON object"}, status_code=400)
        # ADR-29: chấp nhận alert Wazuh gốc (trần) hoặc envelope của sender {"source", "source_mode", "alert"}.
        # `data` là bằng chứng gốc và KHÔNG bị sửa; correlation id từ header đi vào metadata của envelope.
        alert_key = "alert" if "alert" in data else None
        payload = data["alert"] if alert_key else data
        corr_id = wg.correlation_id_from(request.headers)
        problems = wg.validate_alert_payload(payload)
        if problems:
            event_hint = payload.get("id") if isinstance(payload, dict) else None
            wg.log_event(client=client, status=400, reason="schema", event_id=event_hint, bytes=len(body))
            return JSONResponse({"status": "REJECTED", "detail": "; ".join(problems)}, status_code=400)

        # Invalidate cached approvals when new telemetry arrives
        if hasattr(self, "_approvals_cache") and hasattr(self._approvals_cache, "clear"):
            self._approvals_cache.clear()
        self._approvals_cache_ts = 0.0
        self._approvals_cache_time = 0.0

        delivery_mode = request.headers.get("x-soc-delivery", "").lower()
        async_env = os.getenv("SOAR_ASYNC_INGESTION", "false").lower() in ("true", "1", "yes")

        from soar.durable_queue import durable_queue
        from soar.ingest_envelope import build_wazuh_raw_envelope, effective_source_mode, event_id_of
        from soar.ingestion import normalize_wazuh_alert
        # 4N.40: provenance — sender Wazuh đặt source_mode ở envelope, alert trần đặt ở trong; chỉ "live" khi
        # khai báo rõ ràng + request đã xác thực (soc_dashboard/webhook_guard.py:resolve_source_mode).
        source_mode, provenance = wg.resolve_source_mode(data, payload, authenticated=wg.credential_configured())
        is_mock_flag = source_mode != "live"
        src_name = str(data.get("source") or payload.get("source_type") or "wazuh")
        event_id = event_id_of(payload)

        # ADR-29: dạng chuẩn hóa tạo bằng adapter ingestion có sẵn (không lặp logic). Không chuẩn hóa được vẫn
        # lưu bền vững như trước (worker/process_sync báo lỗi -> retry/DLQ), lý do ghi trong envelope.
        normalized, normalization_error = None, None
        try:
            normalized = normalize_wazuh_alert(
                payload, source=src_name, is_mock=is_mock_flag,
                trace_id=payload.get("trace_id") or corr_id or None,
                correlation_id=payload.get("correlation_id") or corr_id or None,
                source_mode=effective_source_mode(payload, source_mode, is_mock=is_mock_flag),
            ).to_dict()
        except ValueError as norm_exc:
            normalization_error = str(norm_exc)[:300]
        envelope = build_wazuh_raw_envelope(
            data,
            alert_key=alert_key,
            body_sha256=hashlib.sha256(body).hexdigest(),
            normalized=normalized,
            normalization_error=normalization_error,
            provenance=provenance,
            source=src_name,
            source_mode=source_mode,
            correlation_id=corr_id,
        )

        # 4N.40: enqueue là điểm cam kết bền vững. Lỗi lưu -> 503 và KHÔNG xử lý tiếp (không có 202 giả).
        try:
            queue_item, is_duplicate = durable_queue.enqueue(
                envelope,
                source=src_name,
                source_mode=source_mode,
            )
        except Exception as q_exc:
            wg.logger.error("durable queue enqueue failed (client=%s): %s", client, type(q_exc).__name__)
            wg.log_event(client=client, status=503, reason="persistence", event_id=event_id, bytes=len(body))
            return JSONResponse({
                "status": "ERROR",
                "detail": f"queue persistence failure ({type(q_exc).__name__}); alert NOT accepted, retry delivery",
                "durable": False,
            }, status_code=503)
        durable = bool(getattr(queue_item, "is_durable", False))
        queue_backend = getattr(queue_item, "storage", "unknown")

        if delivery_mode == "async" or async_env:
            event_id_val = getattr(queue_item, "event_id", None) or event_id_of(getattr(queue_item, "payload", None))
            if not durable and not is_duplicate:
                wg.log_event(client=client, status=503, reason="not_durable", event_id=event_id_val,
                             ingress_id=queue_item.ingress_id)
                # Bản ghi chỉ nằm trong RAM của tiến trình API: worker riêng không thấy -> không được báo "queued".
                return JSONResponse({
                    "status": "ERROR",
                    "detail": "queue persistence unavailable (in-memory only); alert NOT accepted for async delivery",
                    "ingress_id": queue_item.ingress_id,
                    "durable": False,
                }, status_code=503)
            wg.log_event(client=client, status=200 if is_duplicate else 202,
                         reason="duplicate" if is_duplicate else "queued", event_id=event_id_val,
                         ingress_id=queue_item.ingress_id, source_mode=source_mode, bytes=len(body))
            return JSONResponse({
                "status": "DUPLICATE" if is_duplicate else "ACCEPTED",
                "mode": "ASYNC_WORKER",
                "delivery": "queued",
                "ingress_id": queue_item.ingress_id,
                "event_id": event_id_val,
                "durable": durable,
                "queue_backend": queue_backend,
            }, status_code=200 if is_duplicate else 202)

        # Synchronous path: durable queue idempotency and tracking
        if is_duplicate:
            event_id_val = getattr(queue_item, "event_id", None) or event_id_of(getattr(queue_item, "payload", None))
            wg.log_event(client=client, status=200, reason="duplicate", event_id=event_id_val,
                         ingress_id=queue_item.ingress_id, bytes=len(body))
            rec = None
            if event_id_val and hasattr(self, "orchestrator") and self.orchestrator.recommendation_store:
                rec = self.orchestrator.recommendation_store.get_by_alert_id(event_id_val)
                if not rec:
                    rec = self.orchestrator.recommendation_store.get_recommendation(f"rec-{event_id_val}")
            return JSONResponse({
                "status": "DUPLICATE",
                "ingress_id": queue_item.ingress_id,
                "event_id": event_id_val,
                "recommendation": rec,
                "message": "Duplicate alert detected and ignored (Idempotent)",
                "durable": durable,
                "queue_status": getattr(queue_item, "status", None),  # W-09: FAILED/RETRY_PENDING/DEAD_LETTER visible
            }, status_code=200)

        # Run solely through SOAR Orchestrator as the unified processing pipeline (non-blocking thread).
        # process_sync dùng cùng hợp đồng lease/fencing với worker nền (soar/durable_queue.py).
        import anyio
        queue_finalized = True
        try:
            _ok, orch_res, _err = await anyio.to_thread.run_sync(
                durable_queue.process_sync,
                queue_item.ingress_id,
                lambda p: self.orchestrator.process_raw_alert(p, src_name, is_mock_flag),
            )
            if not _ok and orch_res is None:
                if _err and (_err.startswith("LEASE_HELD") or _err.startswith("NOT_CLAIMABLE")):
                    # Đã lưu bền vững và đang/đã được worker nền xử lý: không chạy lại handler.
                    return JSONResponse({
                        "status": "ACCEPTED",
                        "mode": "QUEUED_FOR_WORKER",
                        "ingress_id": queue_item.ingress_id,
                        "durable": durable,
                        "queue_backend": queue_backend,
                    }, status_code=202 if durable else 200)
                raise RuntimeError(_err or "processing failed")
            if not _ok:
                queue_finalized = False
        except Exception as exc:  # không lộ stack trace ra client; ghi log metadata
            wg.logger.exception("webhook processing failed (client=%s)", client)
            if durable:
                # W-09 / ADR-32: alert đã commit bền vững; xử lý thất bại được queue lên lịch retry (worker/DLQ).
                # Trả 202 thay vì 500: sender không cần gửi lại (lần gửi lại chỉ nhận 200 DUPLICATE, không xử lý lại).
                wg.log_event(client=client, status=202, reason="processing_failed_queued", event_id=event_id,
                             ingress_id=queue_item.ingress_id, error=type(exc).__name__)
                return JSONResponse({
                    "status": "ACCEPTED",
                    "mode": "QUEUED_FOR_WORKER",
                    "processing": "RETRY_SCHEDULED",
                    "detail": f"processing failed ({type(exc).__name__}); alert stored durably and will be retried",
                    "ingress_id": queue_item.ingress_id,
                    "event_id": event_id,
                    "durable": True,
                    "queue_backend": queue_backend,
                }, status_code=202)
            return JSONResponse({"status": "ERROR", "detail": f"internal processing error ({type(exc).__name__})"},
                                status_code=500)

        wg.log_event(client=client, status=orch_res.status, event_id=orch_res.event_id,
                     ingress_id=queue_item.ingress_id, bytes=len(body),
                     ms=round((time.perf_counter() - started) * 1000, 1))
        if orch_res.status == "ERROR":
            err_msg = "; ".join(orch_res.errors) if orch_res.errors else "Invalid alert schema or payload"
            raise HTTPException(status_code=400, detail=err_msg)

        ingress_id = queue_item.ingress_id if queue_item else (orch_res.trace_id or orch_res.event_id)

        if orch_res.status == "RESPONSE_TELEMETRY":  # EDR-AR-02: outcome of a response, not a new alert
            return JSONResponse({
                "status": "ACCEPTED",
                "durable": True,
                "ingress_id": ingress_id,
                "event_id": orch_res.event_id,
                "kind": "response_telemetry",
                "active_response": orch_res.alert.get("active_response"),
            }, status_code=202)

        if orch_res.status == "DUPLICATE":
            return JSONResponse({
                "status": "DUPLICATE",
                "ingress_id": ingress_id,
                "message": "Duplicate alert detected and ignored (Idempotent)",
                "event_id": orch_res.event_id,
                "trace_id": orch_res.trace_id,
                "recommendation": orch_res.recommendation,
                "orchestration": orch_res.to_dict(),
            }, status_code=200)

        alert = orch_res.alert
        alert_id = orch_res.event_id
        recommendation = orch_res.recommendation

        # Keep websocket notification for real-time dashboards
        await self.events.publish("new-alert", {"alert_id": alert_id, "alert": alert, "mode": "SOAR_PIPELINE"})
        await self.events.publish("analysis-completed", {
            "alert_id": alert_id,
            "alert": alert,
            "context": orch_res.ai_analysis or {},
            "analysis": orch_res.ai_analysis or {},
            "orchestration": orch_res.to_dict(),
            "recommendation": recommendation,
            "mode": "SOAR_PIPELINE",
        })

        return JSONResponse({
            "status": "ACCEPTED",
            "ingress_id": ingress_id,
            "alert_id": alert_id,
            "trace_id": orch_res.trace_id,
            "alert": alert,
            "context": orch_res.ai_analysis or {},
            "analysis": orch_res.ai_analysis or {},
            "orchestration": orch_res.to_dict(),
            "recommendation": recommendation,
            "mode": "SOAR_PIPELINE",
            "durable": durable,
            "queue_backend": queue_backend,
            "queue_finalized": queue_finalized,
        }, status_code=202 if durable else 200)  # 202 chỉ khi đã commit bền vững

    async def alerts(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "alert.view")
        try:
            limit = max(1, min(1000, int(request.query_params.get("limit", "100"))))
        except ValueError:
            limit = 100
        try:
            offset = max(0, int(request.query_params.get("offset", "0")))
        except ValueError:
            offset = 0

        items = []
        for alert_id, row in reversed(list(self.pipeline.alerts.items())):
            items.append({"alert_id": alert_id, "alert": _public_alert(row["alert"]), "status": row["status"], "run_id": row["run_id"], "analysis": self.pipeline.analyses.get(alert_id)})
        if not items and hasattr(self, "orchestrator") and self.orchestrator.recommendation_store:
            for r in self.orchestrator.recommendation_store.list_recommendations():
                src_alert = r.get("source_alert") or {}
                items.append({
                    "alert_id": r.get("alert_id"),
                    "alert": _public_alert(src_alert if src_alert else {"description": r.get("summary")}),
                    "status": r.get("status", "ANALYZED"),
                    "run_id": r.get("dataset_id") or "datatest",
                    "analysis": {"alert_summary": r.get("summary"), "verdict": r.get("proposed_actions", [{}])[0].get("action", "MONITOR")},
                })
        total = len(items)
        paginated = items[offset : offset + limit]
        return JSONResponse({
            "alerts": paginated,
            "total": total,
            "limit": limit,
            "offset": offset,
            "mode": "DATASET_STORE" if items else "MOCK_ONLY"
        }, headers={"Cache-Control": "private, max-age=5", "Vary": "Authorization"})

    async def history(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "alert.view")
        try:
            after = max(0, int(request.query_params.get("after", "0")))
        except ValueError:
            raise HTTPException(status_code=400, detail="after must be an integer event cursor") from None
        return JSONResponse({"events": self.events.history(after), "latest_event_id": self.events.latest_event_id})

    async def graph_status(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "graph.view")
        return JSONResponse({
            "mode": "MOCK_ONLY",
            "connected": False,
            "counts": self.pipeline.graph.counts(),
            "labels": ["Host", "Process", "IPAddress", "Port", "NetworkConnection", "PortBind"],
            "relationships": ["RUNS", "TRIGGERED", "FROM_IP", "TO_IP", "TO_PORT", "ON_IP", "ON_PORT"],
            "live_writes_enabled": False,
        })

    async def check_live_neo4j(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "graph.query")
        load_dotenv()
        uri, user, password = (os.getenv(name) for name in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"))
        if not (uri and user and password):
            return JSONResponse({"status": "NOT_CONFIGURED", "connected": False, "detail": "Neo4j connection settings are incomplete; values are not displayed."})
        driver = None
        try:
            from neo4j import GraphDatabase
            driver = GraphDatabase.driver(uri, auth=(user, password))
            driver.verify_connectivity()
            database = os.getenv("NEO4J_DATABASE")
            with driver.session(database=database) as session:
                def first(record: Any, key: str) -> Any:
                    return record[key] if record is not None else None
                nodes = first(session.run("MATCH (n) RETURN count(n) AS count").single(), "count")
                relationships = first(session.run("MATCH ()-[r]->() RETURN count(r) AS count").single(), "count")
                labels = first(session.run("CALL db.labels() YIELD label RETURN collect(label) AS labels").single(), "labels")
                rel_types = first(session.run("CALL db.relationshipTypes() YIELD relationshipType "
                                              "RETURN collect(relationshipType) AS types").single(), "types")
            return JSONResponse({"status": "READ_ONLY_CHECKED", "connected": True, "database": database or "server default", "counts": {"nodes": nodes, "relationships": relationships}, "labels": labels, "relationships": rel_types, "writes_performed": False})
        except Exception as exc:
            return JSONResponse({"status": "CHECK_FAILED", "connected": False, "detail": type(exc).__name__, "writes_performed": False}, status_code=502)
        finally:
            if driver is not None:
                driver.close()

    async def knowledge_config(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "rag.view")
        if request.method == "GET":
            return JSONResponse({**self.pipeline.knowledge_config, "mode": "MOCK_ONLY", "index_status": f"{len(self.pipeline.documents)} in-memory chunks; Chroma unchanged"})
        # 4N.38 AUTHZ-01: changing the server-wide indexing configuration is a write; read access is not enough.
        require_permission(request, "knowledge.index")
        data = await _read_json(request)
        try:
            config = self.pipeline.set_knowledge_config(data)
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        return JSONResponse({**config, "mode": "MOCK_ONLY"})

    async def knowledge_sources(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "rag.view")
        return JSONResponse(source_catalog())

    async def knowledge_base_dry_run(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "rag.view")
        data = await _read_json(request)
        source_id = data.get("source_id")
        source_path = data.get("source_path")
        if not isinstance(source_id, str) or not isinstance(source_path, str):
            raise HTTPException(status_code=400, detail="source_id and source_path are required")
        try:
            result = run_knowledge_dry_run(source_id, source_path)
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        return JSONResponse(result)

    async def retrieval_test(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "rag.query")
        data = await _read_json(request)
        question = data.get("question")
        if not isinstance(question, str) or not question.strip() or len(question) > 1000:
            raise HTTPException(status_code=400, detail="question must be a non-empty string of at most 1000 characters")
        return JSONResponse(self.pipeline.test_retrieval(question.strip()))

    async def document_index(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "rag.ingest")
        data = await _read_json(request)
        try:
            result = self.pipeline.index_mock(request.path_params["run_id"], confirmed=data.get("confirm_mock_indexing") is True)
        except (ValueError, PermissionError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        self.pipeline.index_runs[request.path_params["run_id"]] = result
        return JSONResponse(result)

    async def websocket_events(self, websocket: WebSocket) -> None:
        client = websocket.client.host if websocket.client else ""
        try:
            is_local = client == "testclient" or __import__("ipaddress").ip_address(client).is_loopback
        except ValueError:
            is_local = False
        # UI-05: behind Nginx with --proxy-headers the client is the browser's real IP, so a loopback-only rule closed
        # every console WebSocket (1008 -> "RECONNECTING") while HTTP worked. Same rule as HTTP (_client_is_local):
        # remote peers only with SOC_ALLOW_REMOTE=true, and then a valid session token is always required.
        remote_allowed = os.getenv("SOC_ALLOW_REMOTE", "false").lower() in ("true", "1", "yes")
        if not is_local and not remote_allowed:
            await websocket.close(code=1008)
            return

        # Xác thực WebSocket Token nếu có cấu hình IAM Strict hoặc có token
        from soc_dashboard.iam_guard import is_iam_strict
        # WS-TOKEN-01 (2026-12-07): the console sends its per-tab session token as a WebSocket subprotocol
        # ("soc.token.<token>"), never in the URL — uvicorn and nginx write request URLs (with the query) to their
        # access logs, which leaked bearer tokens into journald. The query parameter stays accepted for older clients.
        offered = [p.strip() for p in websocket.headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
        proto_token = next((p[len(WS_TOKEN_PROTOCOL_PREFIX):] for p in offered
                            if p.startswith(WS_TOKEN_PROTOCOL_PREFIX)), None)
        raw_token = (
            proto_token
            or websocket.query_params.get("token")
            or websocket.cookies.get("soc_session_token")
        )
        if not raw_token:
            auth_header = websocket.headers.get("authorization", "")
            if auth_header.lower().startswith("bearer "):
                raw_token = auth_header[7:].strip()

        if raw_token or is_iam_strict() or not is_local:
            if not raw_token:
                await websocket.close(code=1008)
                return
            from soar.iam.auth_service import AuthService
            from soar.iam.db import get_iam_db
            with get_iam_db() as db:
                user_res = AuthService.authenticate_token(db, raw_token)
                if not user_res:
                    await websocket.close(code=1008)
                    return

        try:
            cursor = max(0, int(websocket.query_params.get("since", "0")))
        except ValueError:
            await websocket.close(code=1008)
            return
        # a browser that offered subprotocols closes the socket unless the server selects one of them
        await websocket.accept(subprotocol=WS_PROTOCOL if WS_PROTOCOL in offered else None)
        queue: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=100)
        self.events.subscribers.add(queue)
        try:
            for event in self.events.history(cursor):
                await websocket.send_json(event)
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=20)
                except asyncio.TimeoutError:
                    await websocket.send_json({"type": "heartbeat", "event_id": self.events.latest_event_id})
                    continue
                await websocket.send_json(event)
        except (WebSocketDisconnect, ConnectionResetError, Exception):
            pass
        finally:
            self.events.subscribers.discard(queue)

    async def soc1_recommendations(self, request: Request) -> JSONResponse:
        """SOC1 analyst endpoint - trả về danh sách kiến nghị từ RecommendationStore và pipeline."""
        _require_local(request)
        require_permission(request, "alert.view")
        # Mission 4N.32: limit có giới hạn trên (chống truy vấn không giới hạn) và sai định dạng -> 400 thay vì 500.
        try:
            limit = max(1, min(MAX_LIST_LIMIT, int(request.query_params.get("limit", 100))))
        except ValueError:
            raise HTTPException(status_code=400, detail="limit phải là số nguyên") from None
        summary_view = request.query_params.get("view") == "summary"
        status = request.query_params.get("status")
        severity = request.query_params.get("severity")
        attack_type = request.query_params.get("attack_type")

        store = self.orchestrator.recommendation_store
        filters = {"limit": limit, "status": status, "severity": severity, "attack_type": attack_type}
        if console_live_only():
            filters["source_mode"] = "live"  # LIVE-01
        if summary_view:
            # PERF-01: the store returns list-view columns only (no 100 KB playbook document per row).
            try:
                recs = await run_in_threadpool(lambda: store.list_recommendations(**filters, summary=True))
            except TypeError:  # a store without the summary mode (test doubles, older stores)
                recs = await run_in_threadpool(lambda: store.list_recommendations(**filters))
        else:
            recs = await run_in_threadpool(lambda: store.list_recommendations(**filters))

        # Tra cứu approval trong bộ nhớ theo khóa (O(1)) thay vì quét toàn bộ cho mỗi recommendation (O(n*m)).
        mem_approvals: Dict[str, Any] = {}
        if hasattr(self.orchestrator, "approval_store"):
            for a_rec in list(self.orchestrator.approval_store.approvals.values()):
                mem_approvals.setdefault(a_rec.event_id, a_rec)
                mem_approvals.setdefault(a_rec.trace_id, a_rec)

        items = []
        for r in recs:
            proposed_act = r.get("proposed_actions", [{}])[0] if r.get("proposed_actions") else {}
            src_alert = r.get("source_alert") or {}
            analyst_rev = r.get("analyst_review") or {}
            appr = analyst_rev.get("approval")
            if not appr:
                a_rec = mem_approvals.get(r.get("alert_id") or "") or mem_approvals.get(r.get("correlation_id") or "")
                if a_rec is not None:
                    appr = a_rec.to_dict()

            case_file = analyst_rev.get("case_file") or {}

            item = {
                **r,
                # Flattened fields for SOC1 card and detail views:
                "source_ip": src_alert.get("src_ip") or src_alert.get("ip") or proposed_act.get("target") or "unknown",
                "host": src_alert.get("host") or src_alert.get("agent") or "unknown",  # 4N.32: không bịa host
                "rule_id": str(src_alert.get("rule_id") or "–"),
                "rule_level": int(src_alert.get("rule_level") or 0) if str(src_alert.get("rule_level") or "").isdigit() else 0,
                "timestamp": r.get("created_at") or src_alert.get("timestamp") or utc_now_iso(),
                "description": src_alert.get("description") or r.get("summary") or "Security Alert",
                "processing_status": r.get("status", "NEW"),
                "recommended_action": proposed_act.get("action", "MONITOR"),
                "reason": proposed_act.get("reason") or r.get("summary", ""),
                "target": proposed_act.get("target", "unknown"),
                "requires_approval": proposed_act.get("requires_approval", False),
                "approval": appr,
                "case_file": case_file,
                "observables": case_file.get("observables", []),
                "tasks": case_file.get("tasks", []),
                "notes": case_file.get("notes", []),
                "verdict": case_file.get("verdict"),
                "enrichment_status": r.get("enrichment_status") or ("ENRICHED" if r.get("evidence") else "NO_CONTEXT"),
                "ai_status": r.get("ai_status") or "DISABLED",
                "ai_summary": r.get("summary", ""),
                "mitre_techniques": (r.get("recommended_playbook") or {}).get("mitre_techniques", []) if isinstance(r.get("recommended_playbook"), dict) else [],
                "mode": "RECOMMENDATION_ONLY",
            }
            if summary_view:
                # Danh sách chỉ cần trường hiển thị; chi tiết nặng (playbook đầy đủ, phân tích, audit trail...)
                # được tải lười qua GET /api/v1/recommendations/{id}. Giảm ~78 KB/bản ghi (đo ở 4N.32).
                tasks_list = [t for t in (case_file.get("tasks") or []) if isinstance(t, dict)]
                item["case_meta"] = {k: case_file.get(k) for k in ("case_id", "tlp", "pap", "priority", "status")
                                     if case_file.get(k) is not None}
                item["task_progress"] = {"done": sum(1 for t in tasks_list if t.get("status") == "COMPLETED"),
                                         "total": len(tasks_list)}
                for heavy in SUMMARY_EXCLUDED_FIELDS + SUMMARY_DETAIL_ONLY_FIELDS:
                    item.pop(heavy, None)
                item["detail_loaded"] = False
            items.append(item)

        # Fallback to in-memory pipeline alerts if SQLite store has no items
        if not items and self.pipeline.alerts and not console_live_only():  # LIVE-01: in-memory demo rows are never live
            for alert_id, row in reversed(list(self.pipeline.alerts.items())):
                alert = row.get("alert", {})
                orch = row.get("orchestration") or {}
                analysis = self.pipeline.analyses.get(alert_id) or orch.get("ai_analysis") or {}
                rule_dec = orch.get("rule_decision") or {}
                recommended_action = rule_dec.get("verdict") or "MONITOR"
                items.append({
                    "recommendation_id": f"rec-{alert_id}",
                    "alert_id": alert_id,
                    "trace_id": alert.get("trace_id"),
                    "severity": (rule_dec.get("severity") or alert.get("severity") or "LOW").upper(),
                    "risk_score": rule_dec.get("risk_score", 50),
                    "processing_status": row.get("status", "UNKNOWN"),
                    "recommended_action": recommended_action,
                    "reason": rule_dec.get("reason") or alert.get("description", "Security Alert"),
                    "target": rule_dec.get("target") or alert.get("ip") or alert.get("host"),
                    "requires_approval": rule_dec.get("requires_approval", False),
                    "ai_summary": analysis.get("alert_summary") or analysis.get("summary"),
                    "proposed_actions": [{"action": recommended_action, "executed": False, "status": "RECOMMENDED_ONLY"}],
                    "status": "NEW",
                    "mode": "MOCK_ONLY",
                })

        total_available = None
        store = self.orchestrator.recommendation_store
        if store and hasattr(store, "aggregate_metrics"):
            try:
                total_available = int(store.aggregate_metrics(source_mode=console_source_mode()).get("total") or 0)
            except Exception as exc:  # số tổng là phụ trợ; không làm hỏng danh sách
                logger.warning("aggregate_metrics failed: %s", exc)
        return JSONResponse({
            "recommendations": items,
            "total": len(items),
            "total_available": total_available,
            "limit": limit,
            "view": "summary" if summary_view else "full",
            "mode": "RECOMMENDATION_ONLY",
            "execution_mode": "advisory_only",
            "pipeline_note": "Tất cả các kiến nghị đang ở chế độ Advisory (executed: false). Chưa thực thi can thiệp tự động.",
        })

    async def get_recommendation_detail(self, request: Request) -> JSONResponse:
        _require_local(request)
        auth = require_permission(request, "alert.view")
        rec_id = request.path_params["recommendation_id"]
        rec = self.orchestrator.recommendation_store.get_recommendation(rec_id)
        if not rec:
            rec = self.orchestrator.recommendation_store.get_by_alert_id(rec_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Recommendation '{rec_id}' not found")
        try:  # L2-ACT: the console tells the L2 decider whether approving also sends the Wazuh active response
            from soar.edr.live_bridge import live_enabled
            edr_live = bool(live_enabled())
        except Exception:
            edr_live = False
        out = {**rec, "edr_live_response": edr_live}
        # EDR-L2-01: what approving THIS case would do (same rules as the execution; read-only, no Wazuh call). Only for
        # a role that decides responses; the analyst view (L1) keeps the plain advisory note.
        perms = set(auth[2]) if auth else set()
        if perms & {"approval.approve", "response.approve"}:
            try:
                from soar.edr.live_bridge import preflight
                pf = await run_in_threadpool(lambda: preflight(rec, self.orchestrator.recommendation_store))
                if pf is not None:
                    out["edr_preflight"] = pf
            except Exception as exc:  # advisory information only; never breaks the detail view
                logger.warning("edr preflight failed: %s", type(exc).__name__)
        return JSONResponse(out)

    async def edr_status(self, request: Request) -> JSONResponse:
        """EDR-L2-01: GET /api/v1/edr/status[?probe=1] — EDR switches, scope, recent governed executions and (probe) a
        read-only Wazuh Manager API check. For the roles that decide responses (response.approve)."""
        _require_local(request)
        require_permission(request, "response.approve")  # the decider's permission (same as the approval decision)
        from soar.edr.live_bridge import status_summary
        probe = request.query_params.get("probe") in ("1", "true", "yes")
        body = await run_in_threadpool(lambda: status_summary(self.orchestrator.recommendation_store, probe=probe))
        return JSONResponse(body, headers={"Cache-Control": "no-store"})

    async def update_recommendation_status(self, request: Request) -> JSONResponse:
        _require_local(request)
        ctx = require_permission(request, "alert.update")
        rec_id = request.path_params["recommendation_id"]
        data = await _read_json(request)
        new_status = data.get("status")
        reviewed_by, actor_user_id = _actor(ctx, data, ("reviewed_by", "analyst"))
        decision_note = data.get("decision_note") or data.get("note", "")
        tasks = data.get("tasks")
        verdict = data.get("verdict")
        case_note = data.get("case_note")

        current_rec = self.orchestrator.recommendation_store.get_recommendation(rec_id) or self.orchestrator.recommendation_store.get_by_alert_id(rec_id)
        if not new_status:
            new_status = current_rec.get("status", "NEW") if current_rec else "NEW"
        # L2-ACT (ADR-57): L1 sends the request, L2 decides. Once a case is escalated only an L2 decider
        # (approval.approve) may move it on; escalating requires a reason that L2 will read.
        target_status = str(new_status).upper().strip()
        cur_status = str((current_rec or {}).get("status") or "").upper()
        perms = set(ctx[2]) if ctx else None
        if perms is not None and cur_status == "ESCALATED" and target_status != "ESCALATED" \
                and "approval.approve" not in perms:
            raise HTTPException(status_code=403, detail="Case đã chuyển L2: chỉ SOC L2 (approval.approve) được đổi "
                                                        "trạng thái. Thêm ghi chú nếu cần bổ sung thông tin.")
        if target_status == "ESCALATED" and cur_status != "ESCALATED" and len(str(decision_note or "").strip()) < 10:
            raise HTTPException(status_code=400, detail="Chuyển L2 cần lý do (ít nhất 10 ký tự) để L2 biết vì sao.")
        # ADR-59: an escalated case whose proposal expired before L2 decided — the L1 sends the request again.
        cur_approval = ((current_rec or {}).get("analyst_review") or {}).get("approval") or {}
        re_request = (target_status == "ESCALATED" and cur_status == "ESCALATED" and cur_approval.get("approval_id")
                      and effective_approval_status(cur_approval) == "EXPIRED")
        if re_request and len(str(decision_note or "").strip()) < 10:
            raise HTTPException(status_code=400, detail="Đề xuất đã hết hạn: gửi lại yêu cầu cho L2 cần lý do "
                                                        "(ít nhất 10 ký tự).")
        _guard_analyst_transition(current_rec, str(new_status))

        try:
            updated = self.orchestrator.recommendation_store.update_status(
                recommendation_id=rec_id,
                status=new_status,
                reviewed_by=reviewed_by,
                decision_note=decision_note,
                tasks=tasks,
                verdict=verdict,
                case_note=case_note,
                actor_user_id=actor_user_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

        if not updated:
            raise HTTPException(status_code=404, detail=f"Recommendation '{rec_id}' not found")

        # Four-Eyes: người escalate một hồ sơ có approval đang chờ trở thành "người yêu cầu" của approval đó
        # và vì vậy không được tự phê duyệt nó.
        if str(new_status).upper().strip() == "ESCALATED":
            updated = self._stamp_approval_requester(updated, reviewed_by, actor_user_id,
                                                     re_request_note=decision_note if re_request else None) or updated

        await self.events.publish("recommendation-updated", {
            "recommendation_id": rec_id,
            "status": new_status,
            "reviewed_by": reviewed_by,
            "verdict": verdict,
        })
        return JSONResponse(updated)

    async def add_case_note(self, request: Request) -> JSONResponse:
        _require_local(request)
        ctx = require_permission(request, "case.update")
        rec_id = request.path_params["recommendation_id"]
        data = await _read_json(request)
        note = data.get("note") or data.get("text", "")
        author, actor_user_id = _actor(ctx, data, ("author",))
        if not note:
            raise HTTPException(status_code=400, detail="Field 'note' is required")
        current_rec = self.orchestrator.recommendation_store.get_recommendation(rec_id) or self.orchestrator.recommendation_store.get_by_alert_id(rec_id)
        if not current_rec:
            raise HTTPException(status_code=404, detail=f"Recommendation '{rec_id}' not found")
        status = current_rec.get("status", "NEW")
        updated = self.orchestrator.recommendation_store.update_status(
            recommendation_id=rec_id,
            status=status,
            reviewed_by=author,
            case_note=note,
            actor_user_id=actor_user_id,
        )
        await self.events.publish("recommendation-updated", {"recommendation_id": rec_id, "status": status, "note_added": True})
        return JSONResponse(updated)

    async def update_case_task(self, request: Request) -> JSONResponse:
        _require_local(request)
        ctx = require_permission(request, "case.update")
        rec_id = request.path_params["recommendation_id"]
        data = await _read_json(request)
        task_id = data.get("task_id")
        task_status = str(data.get("status", "COMPLETED")).upper().strip()
        if task_status not in CASE_TASK_STATUSES:  # WF-01: closed vocabulary (stored and rendered in the console)
            raise HTTPException(status_code=400, detail=f"Task status must be one of {sorted(CASE_TASK_STATUSES)}")
        current_rec = self.orchestrator.recommendation_store.get_recommendation(rec_id) or self.orchestrator.recommendation_store.get_by_alert_id(rec_id)
        if not current_rec:
            raise HTTPException(status_code=404, detail=f"Recommendation '{rec_id}' not found")
        case_file = current_rec.get("analyst_review", {}).get("case_file") or {}
        actor_name, actor_user_id = _actor(ctx, data, ("completed_by", "analyst"), default="SOC1 Analyst")
        tasks = list(case_file.get("tasks", []))
        for t in tasks:
            if t.get("task_id") == task_id:
                t["status"] = task_status
                t["completed_by"] = actor_name if task_status == "COMPLETED" else None
                break
        else:
            raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found in case")
        status = current_rec.get("status", "NEW")
        updated = self.orchestrator.recommendation_store.update_status(
            recommendation_id=rec_id,
            status=status,
            tasks=tasks,
            reviewed_by=actor_name,
            actor_user_id=actor_user_id,
        )
        await self.events.publish("recommendation-updated", {"recommendation_id": rec_id, "status": status, "task_updated": task_id})
        return JSONResponse(updated)

    # ------------------------------------------------------------------
    # Approval persistence helpers (source of truth = recommendation store)
    # ------------------------------------------------------------------
    def _find_recommendation_for_approval(self, approval_id: str) -> tuple:
        """Trả về (approval_dict_đã_lưu, recommendation) hoặc (None, None). Dùng API chung của cả SQLite và PostgreSQL store."""
        store = self.orchestrator.recommendation_store
        if not store:
            return None, None
        persisted = None
        try:
            persisted = store.get_approval(approval_id)
        except Exception as exc:  # store không khả dụng -> coi như không có bản lưu, ghi log để vận hành biết
            logger.warning("approval lookup failed for %s: %s", approval_id, exc)
        rec = None
        if persisted:
            event_id = persisted.get("event_id")
            rec = (store.get_by_alert_id(event_id) if event_id else None) or (
                store.get_recommendation(f"rec-{event_id}") if event_id else None
            )
        if rec:
            stored = (rec.get("analyst_review") or {}).get("approval") or {}
            if stored.get("approval_id") == approval_id:
                # JSON trong analyst_review chứa đủ trường (requested_by username); bảng soar_approvals chỉ có user id.
                merged = {**(persisted or {}), **{k: v for k, v in stored.items() if v is not None}}
                return merged, rec
        return persisted, rec

    def _stamp_approval_requester(self, rec: Optional[Dict[str, Any]], username: str, user_id: Optional[str],
                                  re_request_note: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Người escalate trở thành requested_by của approval (Four-Eyes: không tự duyệt được). ADR-59: cửa sổ quyết
        định tính từ lúc con người yêu cầu; đề xuất đã hết hạn được cấp approval mới (bản cũ vào approval_history)."""
        if not rec:
            return None
        review = dict(rec.get("analyst_review") or {})
        approval, expired, action = open_for_human_request(dict(review.get("approval") or {}), username, user_id)
        if action == "unchanged":
            return None
        if expired is not None:
            review["approval_history"] = (list(review.get("approval_history") or []) + [expired])[-20:]
        if re_request_note:
            review["escalations"] = (list(review.get("escalations") or []) + [{
                "by": username or "unknown", "user_id": user_id, "at": approval.get("created_at"),
                "note": str(re_request_note).strip()[:2000], "from_status": "ESCALATED", "re_request": True,
                "renewed_from": approval.get("renewed_from")}])[-20:]
        review["approval"] = approval
        self.orchestrator.approval_store.hydrate({**approval, "event_id": approval.get("event_id") or rec.get("alert_id")})
        self.orchestrator.approval_store.set_requester(approval["approval_id"], username, user_id)
        return self.orchestrator.recommendation_store.update_review(
            rec["recommendation_id"],
            status=rec.get("status") or "ESCALATED",
            analyst_review=review,
            reviewed_by=username,
            actor_user_id=user_id,
            audit_action="renew_expired_approval_on_escalation" if action == "renewed" else "request_approval_escalation",
        )

    async def record_approval(self, request: Request) -> JSONResponse:
        _require_local(request)
        ctx = require_permission(request, "response.approve")
        approval_id = request.path_params["approval_id"]
        data = await _read_json(request)
        decision = str(data.get("decision", "APPROVED"))
        # Danh tính approver lấy từ phiên đăng nhập; trường "approver" trong body chỉ dùng ở dev không strict.
        approver, approver_user_id = _actor(ctx, data, ("approver",))
        note = data.get("note") or data.get("decision_note") or f"Quyết định bởi {approver}"

        if hasattr(self, "_approvals_cache") and hasattr(self._approvals_cache, "clear"):
            self._approvals_cache.clear()
        self._approvals_cache_ts = 0.0
        self._approvals_cache_time = 0.0

        store = self.orchestrator.approval_store
        persisted, rec = self._find_recommendation_for_approval(approval_id)
        if persisted:
            # Bản lưu bền vững là nguồn sự thật: khôi phục requested_by/trạng thái sau restart.
            store.hydrate({**persisted, "approval_id": approval_id})
        record = store.get(approval_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Approval ID {approval_id} not found")

        # Four-Eyes ở lớp API (so khớp cả username và user id). Lớp store kiểm tra lại độc lập.
        if ctx and is_self_approval(record, (approver, approver_user_id)):
            raise HTTPException(
                status_code=403,
                detail=f"Vi phạm quy tắc Dual Control (Four-Eyes principle): Approver '{approver}' không được tự phê duyệt yêu cầu của chính mình ({record.requested_by}).",
            )

        try:
            record = store.record_decision(
                approval_id=approval_id,
                decision=decision,
                approver=approver,
                note=note,
                approver_user_id=approver_user_id,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from None
        except ValueError as exc:
            if "four-eyes" in str(exc).lower() or "own request" in str(exc).lower():
                raise HTTPException(
                    status_code=403,
                    detail=f"Vi phạm quy tắc Dual Control (Four-Eyes principle): {exc}"
                ) from None
            # Hợp đồng API hiện hành: quyết định lặp lại / không hợp lệ -> 400 (được khóa bởi test_09).
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except TimeoutError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

        # Cập nhật bản sao trong pipeline (chế độ demo/mock)
        for item in self.pipeline.alerts.values():
            orch = item.get("orchestration")
            if orch and orch.get("approval_request") and orch["approval_request"].get("approval_id") == approval_id:
                orch["approval_request"]["status"] = record.status
                orch["approval_request"]["decided_at"] = record.decided_at
                orch["approval_request"]["approver"] = record.approver
                orch["status"] = record.status

        # Ghi quyết định bền vững qua API chung (SQLite & PostgreSQL). Trước đây dùng SQL SQLite thô qua
        # _get_connection() -> AttributeError (HTTP 500) khi chạy PostgreSQL; quyết định chỉ nằm trong RAM.
        new_status = "IN_REVIEW"
        if rec is None:
            rec = self.orchestrator.recommendation_store.get_by_alert_id(record.event_id) or \
                self.orchestrator.recommendation_store.get_recommendation(f"rec-{record.event_id}")
        if rec:
            rev = dict(rec.get("analyst_review") or {})
            appr = dict(rev.get("approval") or {})
            appr.update({
                "approval_id": approval_id,
                "status": record.status,
                "decided_at": record.decided_at,
                "approver": record.approver,
                "approver_user_id": record.approver_user_id,
                "requested_by": record.requested_by,
                "requested_by_user_id": record.requested_by_user_id,
                "decision_note": record.decision_note,
                "executed": False,
            })
            rev["approval"] = appr
            cf = dict(rev.get("case_file") or {})
            if not cf.get("status") or cf.get("status") in ("NEW", "OPEN"):
                cf["status"] = "IN_PROGRESS"
            rev["case_file"] = cf
            rev["decision_note"] = record.decision_note
            from soar.approval_store import ApprovalAlreadyDecidedError
            try:
                self.orchestrator.recommendation_store.update_review(
                    rec["recommendation_id"],
                    status=new_status,
                    analyst_review=rev,
                    reviewed_by=approver,
                    actor_user_id=approver_user_id,
                )
            except ApprovalAlreadyDecidedError as exc:
                # APR-01: another approver (possibly in another API process) decided first. Resync this process's
                # in-memory record from the database and report the conflict instead of a false success.
                persisted_now, _ = self._find_recommendation_for_approval(approval_id)
                if persisted_now:
                    store.approvals.pop(approval_id, None)
                    store.hydrate({**persisted_now, "approval_id": approval_id})
                raise HTTPException(status_code=409, detail=str(exc)) from None
            await self.events.publish("recommendation-updated", {
                "recommendation_id": rec["recommendation_id"],
                "status": new_status,
                "reviewed_by": approver,
            })

        # EDR-LIVE-01 (ADR-47): an APPROVED block of an executable scenario (S4/S7) runs through the governed gateway
        # when live response is enabled; every refusal is recorded with its rule. Off => advisory behaviour unchanged.
        response_execution = None
        if rec and str(record.status).upper() == "APPROVED":
            from soar.edr.live_bridge import KEY as EXEC_KEY, execute_for_approval
            store_r = self.orchestrator.recommendation_store
            fresh = store_r.get_recommendation(rec["recommendation_id"]) or rec
            response_execution = await run_in_threadpool(
                lambda: execute_for_approval(record, fresh, approver=approver, approver_user_id=approver_user_id,
                                             store=store_r))
            if response_execution is not None:
                review_x = dict(fresh.get("analyst_review") or {})
                review_x[EXEC_KEY] = response_execution
                store_r.update_review(fresh["recommendation_id"], status=fresh.get("status") or new_status,
                                      analyst_review=review_x, reviewed_by=approver, actor_user_id=approver_user_id,
                                      audit_action="active_response_execution")
                logger.warning("active response %s for approval %s: %s", response_execution.get("state"),
                               approval_id, response_execution.get("reason") or response_execution.get("error") or "")

        await self.events.publish("approval-decided", {"approval": record.to_dict(), "mode": "SOAR_PIPELINE"})
        return JSONResponse({"status": "SUCCESS", "approval": record.to_dict(), "recommendation_status": new_status,
                             "response_execution": response_execution})

    async def simulate_web_alert(self, request: Request) -> JSONResponse:
        _require_local(request)
        # 4N.38 AUTHZ-01: simulation runs the real orchestrator (alert + case + pending approval + audit).
        # RBAC-LP-01: it injects synthetic telemetry into the alert queue, so it needs the dedicated
        # ``telemetry.replay`` permission (administration / engineering), not ``case.create`` which every analyst holds.
        require_permission(request, "telemetry.replay")
        if console_live_only():  # LIVE-01: no lab/synthetic alerts on the operational host
            raise HTTPException(status_code=403, detail="Lab simulation is disabled on this host (SOAR_CONSOLE_LIVE_ONLY)")
        scenario = "sqli"
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                body = await request.json()
                if isinstance(body, dict) and body.get("scenario"):
                    scenario = str(body["scenario"]).lower()
            except Exception:
                pass
        else:
            scenario = request.query_params.get("scenario", "sqli").lower()

        from soar.simulator.wazuh_simulator import build_wazuh_alert, SCENARIOS
        if scenario not in SCENARIOS:
            scenario = random.choice(["sqli", "lfi", "xss", "command_injection", "brute_force", "webshell"])

        raw_alert = build_wazuh_alert(scenario_key=scenario)
        sim_id = raw_alert["id"]

        import anyio
        orch_res = await anyio.to_thread.run_sync(
            self.orchestrator.process_raw_alert,
            raw_alert,
            "wazuh",
            True,
        )

        pub_alert = _public_alert(orch_res.alert)
        await self.events.publish("new-alert", {"alert_id": sim_id, "alert": pub_alert, "mode": "SOAR_PIPELINE"})
        await self.events.publish("analysis-completed", {
            "alert_id": sim_id,
            "alert": pub_alert,
            "context": orch_res.ai_analysis or {},
            "analysis": orch_res.ai_analysis or {},
            "orchestration": orch_res.to_dict(),
            "recommendation": orch_res.recommendation,
            "mode": "SOAR_PIPELINE",
        })

        return JSONResponse({
            "status": "SIMULATED",
            "alert_id": sim_id,
            "scenario": scenario,
            # UI-01: the simulator runs the pipeline in-process; nothing is written to the durable ingest queue.
            "durable": False,
            "queue_backend": "none (direct pipeline)",
            "provenance": "simulation",
            "orchestration": orch_res.to_dict(),
            "recommendation": orch_res.recommendation,
            "mode": "SOAR_PIPELINE",
        })

    async def list_waf_playbooks(self, request: Request) -> JSONResponse:
        require_permission(request, "playbook.view")
        from soar.playbook_engine import playbook_engine
        manifest = playbook_engine.get_waf_manifest()
        return JSONResponse(manifest)

    async def get_waf_playbook(self, request: Request) -> JSONResponse:
        require_permission(request, "playbook.view")
        waf_id = request.path_params.get("playbook_id", "")
        from soar.playbook_engine import playbook_engine
        data = playbook_engine.get_waf_playbook_yaml(waf_id)
        if data is None:
            raise HTTPException(status_code=404, detail=f"Playbook {waf_id} not found")
        return JSONResponse(data)

    async def list_approvals(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "alert.view")
        status_filter = request.query_params.get("status")
        try:
            limit = max(1, min(1000, int(request.query_params.get("limit", "100"))))
        except ValueError:
            limit = 100
        try:
            offset = max(0, int(request.query_params.get("offset", "0")))
        except ValueError:
            offset = 0

        # Collect approvals: Memory store first, then DB recommendations
        approvals_map: Dict[str, Dict[str, Any]] = {}

        # 1. In-memory approval store
        if hasattr(self.orchestrator, "approval_store") and self.orchestrator.approval_store.approvals:
            for aid, a_rec in self.orchestrator.approval_store.approvals.items():
                appr_dict = a_rec.to_dict()
                appr_dict["status"] = effective_approval_status(appr_dict)  # APR-02
                appr_dict["executed"] = False  # STRICT ADVISORY INVARIANT
                approvals_map[aid] = appr_dict

        # 2. From recommendation store
        if hasattr(self.orchestrator, "recommendation_store") and self.orchestrator.recommendation_store:
            try:
                db_recs = self.orchestrator.recommendation_store.list_recommendations(limit=500, source_mode=console_source_mode())
                for r in db_recs:
                    appr = r.get("analyst_review", {}).get("approval")
                    if appr and isinstance(appr, dict):
                        aid = appr.get("approval_id") or f"appr-{r.get('alert_id')}"
                        if aid not in approvals_map:
                            appr_dict = dict(appr)
                            appr_dict["approval_id"] = aid
                            appr_dict["event_id"] = appr.get("event_id") or r.get("alert_id")
                            appr_dict["trace_id"] = appr.get("trace_id") or r.get("correlation_id")
                            appr_dict["status"] = effective_approval_status(appr)  # APR-02: past expires_at => EXPIRED
                            appr_dict["action"] = appr.get("action") or r.get("recommended_action") or "BLOCK"
                            appr_dict["target"] = appr.get("target") or r.get("target") or "unknown"
                            appr_dict["reason"] = appr.get("reason") or r.get("summary") or "Security Alert"
                            appr_dict["risk_score"] = appr.get("risk_score") or r.get("risk_score") or 50
                            appr_dict["executed"] = False  # STRICT ADVISORY INVARIANT
                            approvals_map[aid] = appr_dict
            except Exception:
                pass

        if console_live_only():  # LIVE-01: keep approvals whose alert is a live record
            store = getattr(self.orchestrator, "recommendation_store", None)
            live_ids = set()
            if store is not None:
                try:
                    live_ids = {r.get("alert_id") for r in store.list_recommendations(limit=1000, source_mode="live", summary=True)}
                except Exception:
                    live_ids = set()
            approvals_map = {k: v for k, v in approvals_map.items() if v.get("event_id") in live_ids}
        all_approvals = list(approvals_map.values())
        # APR-03 (owner, VM 2026-12-02): the merge order put the oldest (expired, 11-28) first and pushed today's
        # PENDING proposals to the end — past the default limit. Decidable proposals first, newest first in each group.
        all_approvals.sort(key=lambda a: str(a.get("created_at") or "")[:19], reverse=True)
        all_approvals.sort(key=lambda a: str(a.get("status") or "").upper() != "PENDING")

        if status_filter:
            target_status = status_filter.strip().upper()
            filtered = [a for a in all_approvals if a.get("status", "").upper() == target_status]
        else:
            filtered = all_approvals

        total = len(filtered)
        paginated = filtered[offset : offset + limit]

        return JSONResponse({
            "approvals": paginated,
            "total": total,
            "limit": limit,
            "offset": offset,
        }, headers={"Cache-Control": "private, no-cache, no-store, must-revalidate", "Vary": "Authorization"})

    async def get_overview_metrics(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_auth(request)

        # Mission 4N.32: đếm bằng SQL trên toàn bảng (trước đây nạp tối đa 1000 bản ghi -> sai khi > 1000).
        rec_store = getattr(self.orchestrator, "recommendation_store", None)
        agg = rec_store.aggregate_metrics(source_mode=console_source_mode()) if rec_store and hasattr(rec_store, "aggregate_metrics") else {
            "total": 0, "severity_counts": {}, "status_counts": {}, "pending_approvals": 0}

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for key, value in (agg.get("severity_counts") or {}).items():
            if str(key).upper() in sev_counts:
                sev_counts[str(key).upper()] += int(value)
        status_counts = {"NEW": 0, "ACKNOWLEDGED": 0, "IN_REVIEW": 0, "RESOLVED": 0, "DISMISSED": 0}
        for key, value in (agg.get("status_counts") or {}).items():
            if str(key).upper() in status_counts:
                status_counts[str(key).upper()] += int(value)
        active_count = sum(int(v) for k, v in (agg.get("status_counts") or {}).items()
                           if str(k).upper() in ("NEW", "IN_REVIEW", "ACKNOWLEDGED"))
        pending_approvals = int(agg.get("pending_approvals") or 0)

        # Alert của pipeline demo/mock trong bộ nhớ (không thuộc store) được cộng riêng và gắn nhãn.
        demo_rows = [] if console_live_only() else list(self.pipeline.alerts.values())  # LIVE-01
        demo_alerts = len(demo_rows)
        for row in demo_rows:
            st = str(row.get("status", "NEW")).upper()
            if st in status_counts:
                status_counts[st] += 1
            if st in ("NEW", "IN_REVIEW", "ACKNOWLEDGED"):
                active_count += 1
        total_alerts = int(agg.get("total") or 0) + demo_alerts

        if hasattr(self.orchestrator, "approval_store") and not console_live_only():  # LIVE-01: store count is mode-aware
            mem_pending = sum(1 for a in self.orchestrator.approval_store.approvals.values()
                              if a.status == "PENDING" and not a.is_expired())  # APR-02
            pending_approvals = max(pending_approvals, mem_pending)

        from soar.soc_metrics import compute_response_metrics, human_duration
        try:
            kw = {"limit": 2000, "summary": True}
            if console_live_only():
                kw["source_mode"] = "live"
            recs_for_kpi = await run_in_threadpool(lambda: self.orchestrator.recommendation_store.list_recommendations(**kw))
            resp_m: Dict[str, Any] = compute_response_metrics(recs_for_kpi)
        except Exception as exc:  # metrics never break the overview
            logger.warning("response metrics unavailable: %s", type(exc).__name__)
            resp_m = {"status": "ERROR"}

        from soar.durable_queue import durable_queue
        q_metrics = durable_queue.get_metrics()
        qm_payload = {
            "capacity": q_metrics.get("capacity", 10000),
            "breakdown": q_metrics.get("breakdown", {}),
            "queued_count": q_metrics.get("queued_count", 0),
            "dead_letter_count": q_metrics.get("dead_letter_count", 0),
        }

        return JSONResponse({
            "total_alerts": total_alerts,
            "active_alerts": active_count,
            "severity_counts": sev_counts,
            "status_counts": status_counts,
            "pending_approvals": pending_approvals,
            "live_only": console_live_only(),  # LIVE-01: the console hides the simulator and the source filter
            "demo_pipeline_alerts": demo_alerts,
            # KPI-01: measured from persisted timestamps (soar/soc_metrics.py); null only when there is no sample.
            "mtta": human_duration(resp_m.get("mtta_seconds")),
            "mtti": human_duration(resp_m.get("mtti_seconds")),
            "mtta_mtti_status": resp_m.get("status"),
            "response_metrics": resp_m,
            "queue_metrics": qm_payload,
            "timestamp": utc_now_iso(),
        }, headers={"Cache-Control": "private, max-age=5", "Vary": "Authorization"})

    async def get_osg_graph(self, request: Request) -> JSONResponse:
        """OSG-01: graph of persisted extracted entities (see soc_dashboard/osg_builder.py); never empty by accident."""
        _require_local(request)
        require_permission(request, "graph.view")
        from soc_dashboard.osg_builder import build_osg, find_recommendation

        store = self.orchestrator.recommendation_store
        alert_id = request.path_params.get("alert_id")
        if alert_id:
            rec = await run_in_threadpool(find_recommendation, store, alert_id)
            # Existing contract (test_mission4e): an unknown alert is 200 with an empty graph, marked NOT_FOUND.
            return JSONResponse({"alert_id": alert_id, "status": "FOUND" if rec else "NOT_FOUND",
                                 **build_osg([rec] if rec else [])})
        try:
            limit = max(1, min(500, int(request.query_params.get("limit", "50"))))
        except ValueError:
            limit = 50
        recs = await run_in_threadpool(store.list_recommendations, limit=limit, source_mode=console_source_mode())  # LIVE-01
        return JSONResponse({**build_osg(recs), "limit": limit},
                            headers={"Cache-Control": "private, max-age=10", "Vary": "Authorization"})

    async def system_integrations(self, request: Request) -> JSONResponse:
        """
        4N.39: every state below comes from a real check made now. Before 4N.39 this endpoint returned constants
        ("PostgreSQL CONNECTED, 27 tables intact", workers RUNNING, system_status OPERATIONAL) regardless of reality.
        Response shape (subsystems.{name,state,detail,is_live}) is unchanged for existing clients.
        """
        _require_local(request)
        require_permission(request, "system.health_check")
        import anyio
        from soar.config_store import config_manager

        live_gemini_enabled = (
            self.orchestrator.live_enrichment_enabled
            and bool(getattr(self.orchestrator.ai_analyst, "client", None))
        )
        live_neo4j_enabled = (
            self.orchestrator.live_enrichment_enabled
            and config_manager.get_config().neo4j_kb.live_traversal_enabled
        )

        def collect() -> dict:
            from soar import system_health as sh
            from soar.durable_queue import durable_queue
            from soar.integration_health import integration_health

            pg = sh.check_recommendation_persistence()
            chroma = sh.check_chroma()
            neo = sh.check_neo4j(probe=False)
            try:
                metrics = durable_queue.get_metrics()
                queue_error = None
            except Exception as exc:  # pragma: no cover - defensive
                metrics, queue_error = {}, f"{type(exc).__name__}"
            ih = integration_health()
            return {"pg": pg, "chroma": chroma, "neo": neo, "metrics": metrics, "queue_error": queue_error, "ih": ih}

        r = await anyio.to_thread.run_sync(collect)
        wazuh = next(i for i in r["ih"]["integrations"] if i["name"] == "wazuh")
        wazuh_live = wazuh["status"] == "RECEIVING"
        ingress = wazuh.get("ingress") or {}
        metrics = r["metrics"]

        def from_check(hc, name):
            return {"name": name, "state": hc.overall, "detail": hc.detail or (hc.last_error or ""),
                    "is_live": hc.operational == "YES", "latency_ms": hc.latency_ms, "checked_at": hc.checked_at}

        subsystems = {
            "wazuh": {
                "name": "Wazuh Security Telemetry Manager",
                "state": "CONNECTED" if wazuh_live else "NOT VERIFIED",
                "evidence_status": wazuh["status"],
                "detail": (f"Events accepted by the authenticated webhook; last at {ingress.get('last_accepted_at')}"
                           if wazuh_live else
                           f"No recent authenticated events (evidence: {wazuh['status']}); "
                           "a reachable host or online Tailscale peer is not counted as connected"),
                "is_live": wazuh_live,
                "auth_mode": "HMAC-SHA256 + Timestamp Anti-Replay",
            },
            "postgresql": from_check(r["pg"], "PostgreSQL ACID Store & Durable Queue"),
            "neo4j": {
                "name": "Neo4j Aura Cloud Security Knowledge Graph",
                "state": "LIVE_TRAVERSAL_ENABLED (not probed)" if live_neo4j_enabled else "STANDBY_MOCK",
                "detail": r["neo"].detail or "Curated MITRE ATT&CK & OSG traversal",
                "is_live": False,
            },
            "chromadb": from_check(r["chroma"], "ChromaDB Semantic Vector Store"),
            "gemini": {
                "name": "Google Gemini AI Investigation Engine",
                "state": "ENABLED (not probed)" if live_gemini_enabled else "STANDBY_FALLBACK",
                "detail": "Bounded read-only investigations, zero OpenAI fallback; deterministic rules when degraded",
                "is_live": False,
            },
            "workers": {
                "name": "Asynchronous SOAR Worker Pool",
                "state": "QUEUE_METRICS_ONLY" if not r["queue_error"] else "FAILED",
                "detail": (f"queued={metrics.get('queued_count', '?')} in_flight={metrics.get('in_flight_count', '?')} "
                           f"dead_letter={metrics.get('dead_letter_count', '?')} "
                           f"oldest_pending_s={metrics.get('oldest_pending_age_seconds', '?')} "
                           "(worker process liveness is not observable from the API process)"
                           if not r["queue_error"] else f"queue metrics failed: {r['queue_error']}"),
                "is_live": False,
            },
        }
        hard_failures = [k for k in ("postgresql",) if subsystems[k]["state"] == "FAILED"]
        system_status = "DEGRADED" if hard_failures or r["queue_error"] else (
            "OPERATIONAL" if subsystems["postgresql"]["is_live"] else "PARTIALLY_VERIFIED")

        return JSONResponse({
            "subsystems": subsystems,
            "system_status": system_status,
            "checked_at": utc_now_iso(),
        }, headers={"Cache-Control": "private, no-cache, no-store, must-revalidate", "Vary": "Authorization"})

    async def worker_health(self, request: Request) -> JSONResponse:
        from soar.durable_queue import durable_queue
        metrics = durable_queue.get_metrics()
        return JSONResponse({
            "service": "soar-worker",
            "status": "HEALTHY",
            "metrics": metrics,
            "timestamp": utc_now_iso(),
        })

    async def queue_metrics(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "alert.view")
        from soar.durable_queue import durable_queue
        return JSONResponse(durable_queue.get_metrics())

    async def list_dlq(self, request: Request) -> JSONResponse:
        _require_local(request)
        require_permission(request, "alert.view")
        from soar.durable_queue import durable_queue
        items = durable_queue.list_dead_letter_items(limit=100)
        return JSONResponse({"dead_letters": items, "total": len(items)})

    async def replay_dlq(self, request: Request) -> JSONResponse:
        _require_local(request)
        ctx = require_permission(request, "ingest.dlq.replay")
        ingress_id = request.path_params.get("ingress_id", "")
        from soar.durable_queue import durable_queue
        ok, res_data, err_msg = durable_queue.replay_dead_letter(ingress_id)
        actor = ctx[0].username if ctx else "local_admin"
        actor_id = getattr(ctx[0], "id", None) if ctx else None
        try:
            from soar.iam.db import SessionFactory
            from soar.iam.audit_logger import IAMAuditLogger
            with SessionFactory() as session:
                IAMAuditLogger.log(
                    session=session,
                    action="INGEST_DLQ_REPLAY",
                    resource_type="queue_dlq",
                    result="SUCCESS" if ok else "FAILED",
                    actor_username=actor,
                    actor_user_id=actor_id,
                    resource_id=ingress_id,
                    metadata={"ingress_id": ingress_id, "success": ok, "error": err_msg},
                )
                session.commit()
        except Exception as audit_err:
            import logging
            logging.getLogger("soc_dashboard").warning("Failed to record DLQ replay audit: %s", audit_err)

        if not ok:
            raise HTTPException(status_code=404, detail=err_msg or f"DLQ item {ingress_id} not found or could not be replayed")
        return JSONResponse({"status": "REPLAYED", "ingress_id": ingress_id})

    async def ingest_status(self, request: Request) -> JSONResponse:
        ingress_id = request.path_params.get("ingress_id", "")
        from soar.durable_queue import durable_queue
        item = durable_queue.get_item(ingress_id)
        if not item:
            raise HTTPException(status_code=404, detail=f"Ingress item {ingress_id} not found")
        data = item.to_dict()
        stage_map = {
            "QUEUED": "2_DURABLY_PERSISTED",
            "PROCESSING": "3_WORKER_CLAIMED",
            "PROCESSED": "5_INVESTIGATION_COMPLETED",
            "DEAD_LETTER": "DEAD_LETTER",
        }
        data["lifecycle_stage"] = stage_map.get(item.status, item.status)
        rec_id = None
        if isinstance(item.result_summary, dict):
            rec_id = item.result_summary.get("recommendation_id")
        if not rec_id and hasattr(self, "orchestrator") and self.orchestrator.recommendation_store:
            from soar.ingest_envelope import event_id_of
            event_id = getattr(item, "event_id", None) or event_id_of(item.payload)
            if event_id:
                existing_rec = self.orchestrator.recommendation_store.get_by_alert_id(str(event_id))
                if not existing_rec:
                    existing_rec = self.orchestrator.recommendation_store.get_recommendation(f"rec-{event_id}")
                if existing_rec:
                    rec_id = existing_rec.get("recommendation_id")
        data["recommendation_id"] = rec_id
        return JSONResponse(data)


service = DashboardService()
from soar.integration_health import register_persisted_evidence as _reg_evidence  # EVID-01
_reg_evidence("wazuh", _newest_live_record_epoch)
routes = [
    Route("/login", service.login_page, methods=["GET"]),
    Route("/logout", service.logout_page, methods=["GET", "POST"]),
    Route("/", service.index),
    Route("/soc1", service.soc1_page),
    Route("/soc1.html", service.soc1_page),
    Route("/config", service.config_page),
    Route("/soc_config.html", service.config_page),
    Route("/api/soar/config", service.get_soar_config, methods=["GET"]),
    Route("/api/soar/config", service.update_soar_config, methods=["POST", "PUT"]),
    Route("/api/soar/playbooks", service.list_playbooks, methods=["GET"]),
    Route("/api/v1/playbooks/waf", service.list_waf_playbooks, methods=["GET"]),
    Route("/api/playbooks/waf", service.list_waf_playbooks, methods=["GET"]),
    Route("/api/v1/playbooks/waf/{playbook_id:str}", service.get_waf_playbook, methods=["GET"]),
    Route("/api/playbooks/waf/{playbook_id:str}", service.get_waf_playbook, methods=["GET"]),
    Route("/api/health", service.health),
    Route("/api/catalog", service.catalog),
    Route("/api/dry-runs", service.dry_run, methods=["POST"]),
    Route("/api/ingest/{run_id:str}", service.ingest, methods=["POST"]),
    Route("/api/alerts", service.alerts, methods=["GET"]),
    Route("/api/alerts", service.receive_alert, methods=["POST"]),
    Route("/api/webhook/wazuh", service.receive_alert, methods=["POST"]),
    Route("/api/history", service.history),
    Route("/api/graph/status", service.graph_status),
    Route("/api/graph/check-live", service.check_live_neo4j, methods=["POST"]),
    Route("/api/v1/graph/osg", service.get_osg_graph, methods=["GET"]),
    Route("/api/v1/graph/osg/{alert_id:str}", service.get_osg_graph, methods=["GET"]),
    Route("/api/knowledge/config", service.knowledge_config, methods=["GET", "PUT"]),
    Route("/api/knowledge/sources", service.knowledge_sources),
    Route("/api/knowledge/dry-run", service.knowledge_base_dry_run, methods=["POST"]),
    Route("/api/knowledge/retrieval-test", service.retrieval_test, methods=["POST"]),
    Route("/api/knowledge/index/{run_id:str}", service.document_index, methods=["POST"]),
    Route("/api/v1/overview/metrics", service.get_overview_metrics, methods=["GET"]),
    Route("/api/v1/recommendations", service.soc1_recommendations, methods=["GET"]),
    Route("/api/recommendations", service.soc1_recommendations, methods=["GET"]),
    Route("/api/soc1/recommendations", service.soc1_recommendations, methods=["GET"]),
    Route("/api/v1/recommendations/{recommendation_id:str}", service.get_recommendation_detail, methods=["GET"]),
    Route("/api/recommendations/{recommendation_id:str}", service.get_recommendation_detail, methods=["GET"]),
    Route("/api/v1/recommendations/{recommendation_id:str}/status", service.update_recommendation_status, methods=["PATCH", "POST"]),
    Route("/api/recommendations/{recommendation_id:str}/status", service.update_recommendation_status, methods=["PATCH", "POST"]),
    Route("/api/soc1/recommendations/{recommendation_id:str}/status", service.update_recommendation_status, methods=["PATCH", "POST"]),
    Route("/api/v1/recommendations/{recommendation_id:str}/case-note", service.add_case_note, methods=["POST"]),
    Route("/api/recommendations/{recommendation_id:str}/case-note", service.add_case_note, methods=["POST"]),
    Route("/api/v1/recommendations/{recommendation_id:str}/case-task", service.update_case_task, methods=["POST"]),
    Route("/api/recommendations/{recommendation_id:str}/case-task", service.update_case_task, methods=["POST"]),
    Route("/api/v1/approvals", service.list_approvals, methods=["GET"]),
    Route("/api/v1/edr/status", service.edr_status, methods=["GET"]),
    Route("/api/v1/approvals/{approval_id:str}/decision", service.record_approval, methods=["POST"]),
    Route("/api/approvals/{approval_id:str}/decision", service.record_approval, methods=["POST"]),
    Route("/api/v1/alerts/simulate", service.simulate_web_alert, methods=["POST"]),
    Route("/api/v1/system/integrations", service.system_integrations, methods=["GET"]),
    Route("/api/v1/worker/health", service.worker_health, methods=["GET"]),
    Route("/api/v1/integrations/health", service.integrations_health, methods=["GET"]),
    Route("/api/v1/ingest/queue/metrics", service.queue_metrics, methods=["GET"]),
    Route("/api/v1/ingest/queue/dlq", service.list_dlq, methods=["GET"]),
    Route("/api/v1/ingest/queue/dlq/{ingress_id:str}/replay", service.replay_dlq, methods=["POST"]),
    Route("/api/v1/ingest/status/{ingress_id:str}", service.ingest_status, methods=["GET"]),
    Route("/{asset:str}", service.assets),
    WebSocketRoute("/ws/events", service.websocket_events),
    *iam_routes,
    *governance_routes,
    *get_ai_routes(),
    *get_incident_routes(service),
    *get_agent_routes(service),  # ADR-48 role agents
]

# Tự động đảm bảo Schema CSDL IAM và tài khoản Quản trị viên
try:
    bootstrap_iam()
except Exception as _b_err:
    import logging
    logging.getLogger("soc_dashboard").warning(f"IAM Bootstrap note: {_b_err}")

# PB-GOV-01: the playbooks reviewed in git are registered in the governance registry the pipeline reads.
try:
    from soar.governance.playbook_registry import sync_repository_playbooks
    from soar.iam.db import get_iam_db as _get_iam_db
    with _get_iam_db() as _db:
        _pb_sync = sync_repository_playbooks(_db)
    if _pb_sync.get("imported") or _pb_sync.get("new_revisions") or _pb_sync.get("invalid"):
        import logging
        logging.getLogger("soc_dashboard").info("Playbook registry sync: %s", _pb_sync)
except Exception as _pb_err:
    import logging
    logging.getLogger("soc_dashboard").warning("Playbook registry sync skipped: %s", type(_pb_err).__name__)

async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, HTTPException):  # registered for HTTPException only
        raise exc
    return JSONResponse(
        {"detail": exc.detail, "status_code": exc.status_code},
        status_code=exc.status_code,
        headers=getattr(exc, "headers", None),
    )


TRIAGE_AUDIT_OUTBOX_POLL_SECONDS = 5.0


async def _triage_review_audit_outbox_worker() -> None:
    while True:
        try:
            delivered = await run_in_threadpool(
                service.orchestrator.recommendation_store.flush_pending_triage_review_audits
            )
            if delivered:
                logger.info("Delivered %d pending L1 triage audit event(s)", delivered)
        except Exception:
            logger.exception("L1 triage audit outbox pass failed; pending events will be retried")
        await asyncio.sleep(TRIAGE_AUDIT_OUTBOX_POLL_SECONDS)


# UI-RT-01 (2026-12-04, VM): with SOAR_ASYNC_INGESTION=true the soar-worker process writes the recommendation, but the
# EventHub lives in this API process, so the console got no WebSocket event and needed F5 (the CLI polls and saw it).
# While a console is connected, this task compares the newest persisted rows with the last pass and publishes one
# "recommendations-changed" event for what changed (own type: the legacy app.js expects an alert in analysis-completed); the console then fetches the newest page as for a synchronous ingest.
PERSISTED_SYNC_POLL_SECONDS = 2.0
PERSISTED_SYNC_WINDOW = 20


def _persisted_marks(limit: int = PERSISTED_SYNC_WINDOW) -> Dict[str, str]:
    rows = service.orchestrator.recommendation_store.list_recommendations(limit=limit, summary=True)
    return {str(r.get("recommendation_id")): str(r.get("updated_at") or r.get("created_at") or "") for r in rows
            if r.get("recommendation_id")}


async def persisted_sync_pass(previous: Optional[Dict[str, str]], hub: "EventHub") -> Dict[str, str]:
    """One comparison pass; returns the new baseline. The first pass (previous is None) only sets the baseline."""
    marks = await run_in_threadpool(_persisted_marks)
    if previous is not None:
        changed = [rid for rid, mark in marks.items() if previous.get(rid) != mark]
        if changed:
            await hub.publish("recommendations-changed", {"recommendation_ids": changed, "mode": "ASYNC_WORKER",
                                                     "origin": "persisted-sync"})
    return marks


async def _persisted_recommendation_sync() -> None:
    baseline: Optional[Dict[str, str]] = None
    while True:
        try:
            if service.events.subscribers:
                baseline = await persisted_sync_pass(baseline, service.events)
            else:
                baseline = None  # nobody listening: a console that connects later loads the full list itself
        except Exception:
            logger.warning("persisted recommendation sync pass failed; retrying", exc_info=True)
        await asyncio.sleep(PERSISTED_SYNC_POLL_SECONDS)


@asynccontextmanager
async def _app_lifespan(_app: Any):
    tasks = [asyncio.create_task(_triage_review_audit_outbox_worker()),
             asyncio.create_task(_persisted_recommendation_sync())]
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except asyncio.CancelledError:
                pass


app = Starlette(
    debug=False,
    routes=routes,
    middleware=[Middleware(ObservabilityMiddleware), Middleware(SelectiveGZipMiddleware)],
    exception_handlers={HTTPException: http_exception_handler},
    lifespan=_app_lifespan,
)


def main() -> None:
    import os
    os.environ.setdefault("SOC_IAM_STRICT", "true")
    import sys
    if sys.platform == "win32":
        import asyncio
        try:
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        except Exception:
            pass
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8765, log_level="info")


if __name__ == "__main__":
    main()
