from __future__ import annotations

import asyncio
import json
import os
import random
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.endpoints import WebSocketEndpoint
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from .core import MockPipeline, safe_preview, validate_mapping
from soc_knowledge.catalog import source_catalog
from soc_knowledge.dry_run import run_knowledge_dry_run
from soar.orchestrator import SOAROrchestrator
from soar.rule_engine import RuleEngine
from soar.approval_store import ApprovalStore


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
    host = request.client.host if request.client else ""
    if host in ("localhost", "127.0.0.1", "::1", "testclient"):
        return True
    try:
        return __import__("ipaddress").ip_address(host).is_loopback
    except ValueError:
        return False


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

    async def index(self, request: Request) -> FileResponse:
        _require_local(request)
        return FileResponse(WEB_ROOT / "index.html")

    async def soc1_page(self, request: Request) -> FileResponse:
        _require_local(request)
        return FileResponse(WEB_ROOT / "soc1.html")

    async def config_page(self, request: Request) -> FileResponse:
        _require_local(request)
        return FileResponse(WEB_ROOT / "soc_config.html")

    async def get_soar_config(self, request: Request) -> JSONResponse:
        _require_local(request)
        from soar.config_store import config_manager
        return JSONResponse(config_manager.get_config().to_dict())

    async def update_soar_config(self, request: Request) -> JSONResponse:
        _require_local(request)
        from soar.config_store import config_manager
        data = await _read_json(request)
        updated = config_manager.update_config(data)
        return JSONResponse(updated.to_dict())

    async def list_playbooks(self, request: Request) -> JSONResponse:
        _require_local(request)
        from soar.playbook_engine import playbook_engine
        return JSONResponse({"playbooks": playbook_engine.list_playbooks_metadata()})

    async def assets(self, request: Request) -> FileResponse:
        _require_local(request)
        asset = request.path_params["asset"]
        if asset not in {"app.js", "styles.css"}:
            raise HTTPException(status_code=404)
        return FileResponse(WEB_ROOT / asset)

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
            "thehive": "internalized",
            "neo4j_writes_enabled": False,
            "live_enrichment_enabled": self.orchestrator.live_enrichment_enabled,
            "live_gemini_enabled": live_gemini_enabled,
            "live_neo4j_enabled": live_neo4j_enabled,
            "security_actions_enabled": False,
            "websocket": "/ws/events",
        })

    async def catalog(self, request: Request) -> JSONResponse:
        _require_local(request)
        from .core import dataset_catalog
        return JSONResponse(dataset_catalog())

    async def dry_run(self, request: Request) -> JSONResponse:
        _require_local(request)
        content_type = request.headers.get("content-type", "")
        try:
            if "multipart/form-data" in content_type:
                form = await request.form()
                upload = form.get("file")
                if upload is not None and getattr(upload, "filename", None):
                    raw = await upload.read(MAX_REQUEST_BYTES + 1)
                    if len(raw) > MAX_REQUEST_BYTES:
                        raise HTTPException(status_code=413, detail="Upload exceeds the 6 MiB request limit")
                    file_name = Path(upload.filename).name
                    mapping_text = form.get("mapping")
                    mapping = json.loads(mapping_text) if mapping_text else None
                    result = self.pipeline.dry_run(file_name=file_name, content=raw.decode("utf-8-sig"), mapping=mapping)
                else:
                    source_path = str(form.get("source_path") or "")
                    mapping_text = form.get("mapping")
                    mapping = json.loads(mapping_text) if mapping_text else None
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
        _require_local(request)
        data = await _read_json(request)
        payload = data.get("alert", data)
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Alert must be a JSON object")

        # Run solely through SOAR Orchestrator as the unified processing pipeline (non-blocking thread)
        import anyio
        is_mock_flag = bool(data.get("is_mock", payload.get("source_mode") != "live"))
        orch_res = await anyio.to_thread.run_sync(
            self.orchestrator.process_raw_alert,
            payload,
            str(data.get("source") or payload.get("source_type") or "wazuh"),
            is_mock_flag,
        )

        if orch_res.status == "ERROR":
            err_msg = "; ".join(orch_res.errors) if orch_res.errors else "Invalid alert schema or payload"
            raise HTTPException(status_code=400, detail=err_msg)

        if orch_res.status == "DUPLICATE":
            return JSONResponse({
                "status": "DUPLICATE",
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
            "alert_id": alert_id,
            "trace_id": orch_res.trace_id,
            "alert": alert,
            "context": orch_res.ai_analysis or {},
            "analysis": orch_res.ai_analysis or {},
            "orchestration": orch_res.to_dict(),
            "recommendation": recommendation,
            "mode": "SOAR_PIPELINE",
        }, status_code=202)

    async def alerts(self, request: Request) -> JSONResponse:
        _require_local(request)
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
        return JSONResponse({"alerts": items, "total": len(items), "mode": "DATASET_STORE" if items else "MOCK_ONLY"})

    async def history(self, request: Request) -> JSONResponse:
        _require_local(request)
        try:
            after = max(0, int(request.query_params.get("after", "0")))
        except ValueError:
            raise HTTPException(status_code=400, detail="after must be an integer event cursor") from None
        return JSONResponse({"events": self.events.history(after), "latest_event_id": self.events.latest_event_id})

    async def graph_status(self, request: Request) -> JSONResponse:
        _require_local(request)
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
        load_dotenv()
        uri, user, password = (os.getenv(name) for name in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"))
        if not all((uri, user, password)):
            return JSONResponse({"status": "NOT_CONFIGURED", "connected": False, "detail": "Neo4j connection settings are incomplete; values are not displayed."})
        driver = None
        try:
            from neo4j import GraphDatabase
            driver = GraphDatabase.driver(uri, auth=(user, password))
            driver.verify_connectivity()
            database = os.getenv("NEO4J_DATABASE")
            with driver.session(database=database) as session:
                nodes = session.run("MATCH (n) RETURN count(n) AS count").single()["count"]
                relationships = session.run("MATCH ()-[r]->() RETURN count(r) AS count").single()["count"]
                labels = session.run("CALL db.labels() YIELD label RETURN collect(label) AS labels").single()["labels"]
                rel_types = session.run("CALL db.relationshipTypes() YIELD relationshipType RETURN collect(relationshipType) AS types").single()["types"]
            return JSONResponse({"status": "READ_ONLY_CHECKED", "connected": True, "database": database or "server default", "counts": {"nodes": nodes, "relationships": relationships}, "labels": labels, "relationships": rel_types, "writes_performed": False})
        except Exception as exc:
            return JSONResponse({"status": "CHECK_FAILED", "connected": False, "detail": type(exc).__name__, "writes_performed": False}, status_code=502)
        finally:
            if driver is not None:
                driver.close()

    async def knowledge_config(self, request: Request) -> JSONResponse:
        _require_local(request)
        if request.method == "GET":
            return JSONResponse({**self.pipeline.knowledge_config, "mode": "MOCK_ONLY", "index_status": f"{len(self.pipeline.documents)} in-memory chunks; Chroma unchanged"})
        data = await _read_json(request)
        try:
            config = self.pipeline.set_knowledge_config(data)
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        return JSONResponse({**config, "mode": "MOCK_ONLY"})

    async def knowledge_sources(self, request: Request) -> JSONResponse:
        _require_local(request)
        return JSONResponse(source_catalog())

    async def knowledge_base_dry_run(self, request: Request) -> JSONResponse:
        _require_local(request)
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
        data = await _read_json(request)
        question = data.get("question")
        if not isinstance(question, str) or not question.strip() or len(question) > 1000:
            raise HTTPException(status_code=400, detail="question must be a non-empty string of at most 1000 characters")
        return JSONResponse(self.pipeline.test_retrieval(question.strip()))

    async def document_index(self, request: Request) -> JSONResponse:
        _require_local(request)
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
        if not is_local:
            await websocket.close(code=1008)
            return
        try:
            cursor = max(0, int(websocket.query_params.get("since", "0")))
        except ValueError:
            await websocket.close(code=1008)
            return
        await websocket.accept()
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
        except WebSocketDisconnect:
            pass
        finally:
            self.events.subscribers.discard(queue)

    async def soc1_recommendations(self, request: Request) -> JSONResponse:
        """SOC1 analyst endpoint - trả về danh sách kiến nghị từ RecommendationStore và pipeline."""
        _require_local(request)
        limit = int(request.query_params.get("limit", 100))
        status = request.query_params.get("status")
        severity = request.query_params.get("severity")
        attack_type = request.query_params.get("attack_type")

        recs = self.orchestrator.recommendation_store.list_recommendations(
            limit=limit,
            status=status,
            severity=severity,
            attack_type=attack_type,
        )

        items = []
        for r in recs:
            proposed_act = r.get("proposed_actions", [{}])[0] if r.get("proposed_actions") else {}
            src_alert = r.get("source_alert") or {}
            analyst_rev = r.get("analyst_review") or {}
            appr = analyst_rev.get("approval")
            if not appr and hasattr(self.orchestrator, "approval_store"):
                for a_rec in self.orchestrator.approval_store.approvals.values():
                    if a_rec.event_id == r.get("alert_id") or a_rec.trace_id == r.get("correlation_id"):
                        appr = a_rec.to_dict()
                        break
            if appr and appr.get("action") == "THEHIVE":
                appr["action"] = proposed_act.get("action") if (proposed_act.get("action") and proposed_act.get("action") != "MONITOR") else "INVESTIGATE"

            th = analyst_rev.get("thehive") or {}
            case_file = analyst_rev.get("case_file") or {}

            item = {
                **r,
                # Flattened fields for SOC1 card and detail views:
                "source_ip": src_alert.get("src_ip") or src_alert.get("ip") or proposed_act.get("target") or "unknown",
                "host": src_alert.get("host") or src_alert.get("agent") or "ecommerce-web-production",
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
                "thehive": th,
                "case_file": case_file,
                "observables": case_file.get("observables", []),
                "tasks": case_file.get("tasks", []),
                "notes": case_file.get("notes", []),
                "verdict": case_file.get("verdict"),
                "enrichment_status": r.get("enrichment_status") or ("ENRICHED" if r.get("evidence") else "NO_CONTEXT"),
                "ai_status": r.get("ai_status") or "DISABLED",
                "ai_summary": r.get("summary", ""),
                "mitre_techniques": r.get("recommended_playbook", {}).get("mitre_techniques", []),
                "mode": "RECOMMENDATION_ONLY",
            }
            items.append(item)

        # Fallback to in-memory pipeline alerts if SQLite store has no items
        if not items and self.pipeline.alerts:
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

        return JSONResponse({
            "recommendations": items,
            "total": len(items),
            "mode": "RECOMMENDATION_ONLY",
            "execution_mode": "advisory_only",
            "pipeline_note": "Tất cả các kiến nghị đang ở chế độ Advisory (executed: false). Chưa thực thi can thiệp tự động.",
        })

    async def get_recommendation_detail(self, request: Request) -> JSONResponse:
        _require_local(request)
        rec_id = request.path_params["recommendation_id"]
        rec = self.orchestrator.recommendation_store.get_recommendation(rec_id)
        if not rec:
            rec = self.orchestrator.recommendation_store.get_by_alert_id(rec_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Recommendation '{rec_id}' not found")
        return JSONResponse(rec)

    async def update_recommendation_status(self, request: Request) -> JSONResponse:
        _require_local(request)
        rec_id = request.path_params["recommendation_id"]
        data = await _read_json(request)
        new_status = data.get("status")
        reviewed_by = data.get("reviewed_by") or data.get("analyst", "soc1_analyst")
        decision_note = data.get("decision_note") or data.get("note", "")
        tasks = data.get("tasks")
        verdict = data.get("verdict")
        case_note = data.get("case_note")

        if not new_status:
            current_rec = self.orchestrator.recommendation_store.get_recommendation(rec_id) or self.orchestrator.recommendation_store.get_by_alert_id(rec_id)
            new_status = current_rec.get("status", "NEW") if current_rec else "NEW"

        try:
            updated = self.orchestrator.recommendation_store.update_status(
                recommendation_id=rec_id,
                status=new_status,
                reviewed_by=reviewed_by,
                decision_note=decision_note,
                tasks=tasks,
                verdict=verdict,
                case_note=case_note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

        if not updated:
            raise HTTPException(status_code=404, detail=f"Recommendation '{rec_id}' not found")

        await self.events.publish("recommendation-updated", {
            "recommendation_id": rec_id,
            "status": new_status,
            "reviewed_by": reviewed_by,
            "verdict": verdict,
        })
        return JSONResponse(updated)

    async def add_case_note(self, request: Request) -> JSONResponse:
        _require_local(request)
        rec_id = request.path_params["recommendation_id"]
        data = await _read_json(request)
        note = data.get("note") or data.get("text", "")
        author = data.get("author") or "soc1_analyst"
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
        )
        await self.events.publish("recommendation-updated", {"recommendation_id": rec_id, "status": status, "note_added": True})
        return JSONResponse(updated)

    async def update_case_task(self, request: Request) -> JSONResponse:
        _require_local(request)
        rec_id = request.path_params["recommendation_id"]
        data = await _read_json(request)
        task_id = data.get("task_id")
        task_status = data.get("status", "COMPLETED")
        current_rec = self.orchestrator.recommendation_store.get_recommendation(rec_id) or self.orchestrator.recommendation_store.get_by_alert_id(rec_id)
        if not current_rec:
            raise HTTPException(status_code=404, detail=f"Recommendation '{rec_id}' not found")
        case_file = current_rec.get("analyst_review", {}).get("case_file") or {}
        tasks = list(case_file.get("tasks", []))
        for t in tasks:
            if t.get("task_id") == task_id:
                t["status"] = task_status
                t["completed_by"] = "SOC1 Analyst" if task_status == "COMPLETED" else None
                break
        status = current_rec.get("status", "NEW")
        updated = self.orchestrator.recommendation_store.update_status(
            recommendation_id=rec_id,
            status=status,
            tasks=tasks,
        )
        await self.events.publish("recommendation-updated", {"recommendation_id": rec_id, "status": status, "task_updated": task_id})
        return JSONResponse(updated)

    async def record_approval(self, request: Request) -> JSONResponse:
        _require_local(request)
        approval_id = request.path_params["approval_id"]
        data = await _read_json(request)
        decision = data.get("decision", "APPROVED")
        approver = data.get("approver", "soc1_analyst")
        note = data.get("note", f"Quyết định bởi {approver}")

        # Check in memory or recover from recommendation store
        record = self.orchestrator.approval_store.get(approval_id)
        if not record:
            for r in self.orchestrator.recommendation_store.list_recommendations(limit=100):
                appr = r.get("analyst_review", {}).get("approval")
                if appr and appr.get("approval_id") == approval_id:
                    from soar.approval_store import ApprovalRecord
                    record = ApprovalRecord(
                        approval_id=approval_id,
                        event_id=appr.get("event_id") or r.get("alert_id"),
                        trace_id=appr.get("trace_id") or r.get("correlation_id"),
                        action=appr.get("action") or r.get("recommended_action") or "BLOCK",
                        target=appr.get("target") or r.get("target") or "unknown",
                        reason=appr.get("reason") or r.get("summary") or "Security Alert",
                        risk_score=appr.get("risk_score") or r.get("risk_score") or 50,
                        status=appr.get("status") or "PENDING",
                    )
                    self.orchestrator.approval_store.approvals[approval_id] = record
                    break

        try:
            record = self.orchestrator.approval_store.record_decision(
                approval_id=approval_id,
                decision=decision,
                approver=approver,
                note=note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from None
        except (ValueError, TimeoutError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

        # Update in pipeline alerts
        for item in self.pipeline.alerts.values():
            orch = item.get("orchestration")
            if orch and orch.get("approval_request") and orch["approval_request"].get("approval_id") == approval_id:
                orch["approval_request"]["status"] = record.status
                orch["approval_request"]["decided_at"] = record.decided_at
                orch["approval_request"]["approver"] = record.approver
                orch["status"] = "APPROVED" if decision == "APPROVED" else "REJECTED"

        # Sync decision into SQLite recommendation store
        new_status = "RESOLVED" if decision == "APPROVED" else "DISMISSED"
        rec = self.orchestrator.recommendation_store.get_by_alert_id(record.event_id)
        if not rec:
            rec = self.orchestrator.recommendation_store.get_recommendation(f"rec-{record.event_id}")
        if rec:
            rev = dict(rec.get("analyst_review") or {})
            if "approval" in rev and rev["approval"]:
                rev["approval"]["status"] = record.status
                rev["approval"]["decided_at"] = record.decided_at
                rev["approval"]["approver"] = record.approver
                rev["approval"]["decision_note"] = record.decision_note

            cf = dict(rev.get("case_file") or {})
            cf["status"] = "CLOSED"
            cf["verdict"] = "TRUE_POSITIVE" if decision == "APPROVED" else "FALSE_POSITIVE"
            tasks = list(cf.get("tasks", []))
            for t in tasks:
                if t.get("task_id") in ("TSK-05", "TSK-06"):
                    t["status"] = "COMPLETED"
                    t["completed_by"] = approver
            cf["tasks"] = tasks
            rev["case_file"] = cf

            now = utc_now_iso()
            rev["reviewed_by"] = approver
            rev["reviewed_at"] = now
            rev["decision_note"] = record.decision_note
            with self.orchestrator.recommendation_store._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    UPDATE recommendations
                    SET status = ?, analyst_review_json = ?, updated_at = ?
                    WHERE recommendation_id = ?
                """, (new_status, json.dumps(rev, ensure_ascii=False), now, rec["recommendation_id"]))
                conn.commit()

            await self.events.publish("recommendation-updated", {
                "recommendation_id": rec["recommendation_id"],
                "status": new_status,
                "reviewed_by": approver,
            })

        await self.events.publish("approval-decided", {"approval": record.to_dict(), "mode": "SOAR_PIPELINE"})
        return JSONResponse({"status": "SUCCESS", "approval": record.to_dict(), "recommendation_status": new_status})

    async def simulate_web_alert(self, request: Request) -> JSONResponse:
        _require_local(request)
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
            "orchestration": orch_res.to_dict(),
            "recommendation": orch_res.recommendation,
            "mode": "SOAR_PIPELINE",
        })

    async def list_waf_playbooks(self, request: Request) -> JSONResponse:
        from soar.playbook_engine import playbook_engine
        manifest = playbook_engine.get_waf_manifest()
        return JSONResponse(manifest)

    async def get_waf_playbook(self, request: Request) -> JSONResponse:
        waf_id = request.path_params.get("playbook_id", "")
        from soar.playbook_engine import playbook_engine
        data = playbook_engine.get_waf_playbook_yaml(waf_id)
        if data is None:
            raise HTTPException(status_code=404, detail=f"Playbook {waf_id} not found")
        return JSONResponse(data)


service = DashboardService()
routes = [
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
    Route("/api/knowledge/config", service.knowledge_config, methods=["GET", "PUT"]),
    Route("/api/knowledge/sources", service.knowledge_sources),
    Route("/api/knowledge/dry-run", service.knowledge_base_dry_run, methods=["POST"]),
    Route("/api/knowledge/retrieval-test", service.retrieval_test, methods=["POST"]),
    Route("/api/knowledge/index/{run_id:str}", service.document_index, methods=["POST"]),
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
    Route("/api/v1/approvals/{approval_id:str}/decision", service.record_approval, methods=["POST"]),
    Route("/api/approvals/{approval_id:str}/decision", service.record_approval, methods=["POST"]),
    Route("/api/v1/alerts/simulate", service.simulate_web_alert, methods=["POST"]),
    Route("/{asset:str}", service.assets),
    WebSocketRoute("/ws/events", service.websocket_events),
]
app = Starlette(debug=False, routes=routes)


def main() -> None:
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8765, log_level="info")


if __name__ == "__main__":
    main()
