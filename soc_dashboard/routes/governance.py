"""
soc_dashboard/routes/governance.py
Định tuyến API Quản trị Playbook, Knowledge Integrity và Workflow Registry theo Mission 4N.6.
Thực thi kiểm soát phân quyền chặt chẽ giữa SOAR Developer và SOAR Administrator.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soar.governance.knowledge_service import KnowledgeGovernanceService
from soar.governance.playbook_service import PlaybookGovernanceService
from soar.iam.authorization_service import AuthorizationService
from soar.iam.db import get_iam_db
from soc_dashboard.iam_guard import require_auth, require_permission

logger = logging.getLogger("soc_dashboard.governance_routes")


async def _read_json(request: Request) -> Dict[str, Any]:
    try:
        body = await request.body()
        data = json.loads(body)
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="Payload phải là JSON Object.")
        return data
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Định dạng JSON không hợp lệ.")


# =====================================================================
# Playbook Governance Endpoints
# =====================================================================

async def api_list_governance_playbooks(request: Request) -> JSONResponse:
    """GET /api/v1/governance/playbooks — Xem danh mục và trạng thái Playbook."""
    require_permission(request, "playbook.read")
    with get_iam_db() as db:
        items = PlaybookGovernanceService.list_all_playbooks(db)
        return JSONResponse(
            {"playbooks": items, "total": len(items)},
            headers={"Cache-Control": "no-store"},  # PB-GOV-01: a decision must be visible at once
        )


async def api_create_playbook_draft(request: Request) -> JSONResponse:
    """POST /api/v1/governance/playbooks/draft — Soạn thảo Playbook (Chỉ SOAR_DEVELOPER)."""
    user, sess, perms = require_auth(request)
    require_permission(request, "playbook.create")
    data = await _read_json(request)

    playbook_id = data.get("playbook_id", "")
    name = data.get("name", "")
    description = data.get("description", "")
    content_yaml = data.get("content_yaml", "")
    version = data.get("version", "1.0.0")

    with get_iam_db() as db:
        ok, err, pb_ver = PlaybookGovernanceService.create_or_update_draft(
            db,
            playbook_id=playbook_id,
            name=name,
            description=description,
            content_yaml=content_yaml,
            version=version,
            author_id=user.id,
            security_classification=data.get("security_classification", "STANDARD"),
            required_permissions=data.get("required_permissions", []),
            allowed_parameters=data.get("allowed_parameters", []),
            allowed_scopes=data.get("allowed_scopes", ["*"]),
            changelog=data.get("changelog", "Initial draft"),
        )
        if not ok or not pb_ver:
            status_code = 409 if "bất biến" in (err or "").lower() else 400
            raise HTTPException(status_code=status_code, detail=err or "Lỗi lưu draft Playbook.")

        return JSONResponse({"status": "success", "playbook": pb_ver.to_dict()}, status_code=201)


async def api_test_playbook_version(request: Request) -> JSONResponse:
    """POST /api/v1/governance/playbooks/{playbook_id}/test — Kiểm thử Playbook (Chỉ SOAR_DEVELOPER)."""
    user, sess, perms = require_auth(request)
    require_permission(request, "playbook.test")
    playbook_id = request.path_params.get("playbook_id", "")
    data = await _read_json(request)
    version = data.get("version", "")

    with get_iam_db() as db:
        ok, err, pb_ver = PlaybookGovernanceService.test_version(
            db, playbook_id=playbook_id, version=version, actor_id=user.id
        )
        if not ok or not pb_ver:
            raise HTTPException(status_code=400, detail=err or "Lỗi chạy test Playbook.")

        return JSONResponse({"status": "success", "playbook": pb_ver.to_dict()})


async def api_publish_playbook_version(request: Request) -> JSONResponse:
    """POST /api/v1/governance/playbooks/{playbook_id}/publish — Phát hành bản bất biến (Chỉ SOAR_DEVELOPER)."""
    user, sess, perms = require_auth(request)
    require_permission(request, "playbook.publish")
    playbook_id = request.path_params.get("playbook_id", "")
    data = await _read_json(request)
    version = data.get("version", "")

    with get_iam_db() as db:
        ok, err, pb_ver = PlaybookGovernanceService.publish_version(
            db, playbook_id=playbook_id, version=version, publisher_id=user.id
        )
        if not ok or not pb_ver:
            raise HTTPException(status_code=409, detail=err or "Lỗi phát hành Playbook.")

        return JSONResponse({"status": "success", "playbook": pb_ver.to_dict()})


async def api_activate_playbook_version(request: Request) -> JSONResponse:
    """POST /api/v1/governance/playbooks/{playbook_id}/activate — Kích hoạt vận hành (Chỉ SOAR_ADMINISTRATOR)."""
    user, sess, perms = require_auth(request)
    playbook_id = request.path_params.get("playbook_id", "")
    data = await _read_json(request)
    version = data.get("version", "")
    reason = data.get("reason", "Kích hoạt vận hành bởi Quản trị viên")

    with get_iam_db() as db:
        # Thẩm định ABAC với trạng thái Playbook hiện tại
        from soar.iam.models import PlaybookVersion
        pb_ver = db.query(PlaybookVersion).filter(PlaybookVersion.playbook_id == playbook_id, PlaybookVersion.version == version).first()
        resource = {
            "type": "soar_playbook",
            "playbook_id": playbook_id,
            "version": version,
            "status": pb_ver.release_status if pb_ver else "UNKNOWN",
            "test_status": pb_ver.test_status if pb_ver else "UNKNOWN",
        }
        auth_res = AuthorizationService.authorize(db, user=user, action="playbook.enable", resource=resource)
        if not auth_res.allowed:
            raise HTTPException(status_code=auth_res.status_code, detail=auth_res.reason)

        ok, err, act = PlaybookGovernanceService.activate_version(
            db,
            playbook_id=playbook_id,
            version=version,
            actor_id=user.id,
            scope=data.get("scope"),
            runtime_parameters=data.get("runtime_parameters"),
            reason=reason,
        )
        if not ok or not act:
            raise HTTPException(status_code=409, detail=err or "Lỗi kích hoạt Playbook.")

        return JSONResponse({"status": "success", "activation": act.to_dict()})


async def api_disable_playbook_version(request: Request) -> JSONResponse:
    """POST /api/v1/governance/playbooks/{playbook_id}/disable — Vô hiệu hóa Playbook (Chỉ SOAR_ADMINISTRATOR)."""
    user, sess, perms = require_auth(request)
    require_permission(request, "playbook.disable")
    playbook_id = request.path_params.get("playbook_id", "")
    data = await _read_json(request)
    reason = data.get("reason", "Vô hiệu hóa bởi Quản trị viên")

    with get_iam_db() as db:
        ok, err = PlaybookGovernanceService.disable_playbook(
            db, playbook_id=playbook_id, actor_id=user.id, reason=reason
        )
        if not ok:
            raise HTTPException(status_code=400, detail=err or "Lỗi vô hiệu hóa Playbook.")

        return JSONResponse({"status": "success", "message": f"Playbook '{playbook_id}' đã bị vô hiệu hóa."})


async def api_rollback_playbook_version(request: Request) -> JSONResponse:
    """POST /api/v1/governance/playbooks/{playbook_id}/rollback — Rollback Playbook (Chỉ SOAR_ADMINISTRATOR)."""
    user, sess, perms = require_auth(request)
    require_permission(request, "playbook.rollback.request")
    playbook_id = request.path_params.get("playbook_id", "")
    data = await _read_json(request)
    target_version = data.get("target_version", "")
    reason = data.get("reason", "")

    with get_iam_db() as db:
        ok, err, act = PlaybookGovernanceService.rollback_version(
            db,
            playbook_id=playbook_id,
            target_version=target_version,
            actor_id=user.id,
            reason=reason,
        )
        if not ok or not act:
            raise HTTPException(status_code=400, detail=err or "Lỗi rollback Playbook.")

        return JSONResponse({"status": "success", "activation": act.to_dict()})


# =====================================================================
# Knowledge Governance Endpoints
# =====================================================================

async def api_list_knowledge_sources(request: Request) -> JSONResponse:
    """GET /api/v1/governance/knowledge/sources — Danh mục nguồn tri thức (Read-only)."""
    require_permission(request, "knowledge.read")
    with get_iam_db() as db:
        items = KnowledgeGovernanceService.list_sources_status(db)
        return JSONResponse({"sources": items, "total": len(items)})


async def api_register_knowledge_source(request: Request) -> JSONResponse:
    """POST /api/v1/governance/knowledge/sources — Đăng ký nguồn tri thức (Chỉ SOAR_DEVELOPER)."""
    user, sess, perms = require_auth(request)
    require_permission(request, "knowledge.source.import")
    data = await _read_json(request)

    with get_iam_db() as db:
        ok, err, source = KnowledgeGovernanceService.register_or_update_source(
            db,
            name=data.get("name", ""),
            source_type=data.get("source_type", "MITRE_ATTACK"),
            url_or_path=data.get("url_or_path", ""),
            description=data.get("description"),
            actor_id=user.id,
        )
        if not ok or not source:
            raise HTTPException(status_code=400, detail=err or "Lỗi đăng ký nguồn tri thức.")

        return JSONResponse({"status": "success", "source": source.to_dict()}, status_code=201)


async def api_import_knowledge_data(request: Request) -> JSONResponse:
    """POST /api/v1/governance/knowledge/import — Nạp dữ liệu và xuất SHA-256 (Chỉ SOAR_DEVELOPER)."""
    user, sess, perms = require_auth(request)
    require_permission(request, "knowledge.source.import")
    data = await _read_json(request)

    with get_iam_db() as db:
        ok, err, release = KnowledgeGovernanceService.import_source_data(
            db,
            source_name=data.get("source_name", ""),
            version=data.get("version", "1.0"),
            records=data.get("records", []),
            actor_id=user.id,
            notes=data.get("notes"),
        )
        if not ok or not release:
            raise HTTPException(status_code=400, detail=err or "Lỗi nạp tri thức.")

        return JSONResponse({"status": "success", "release": release.to_dict()}, status_code=201)


async def api_rollback_knowledge_release(request: Request) -> JSONResponse:
    """POST /api/v1/governance/knowledge/rollback — Rollback tri thức (Chỉ SOAR_DEVELOPER)."""
    user, sess, perms = require_auth(request)
    require_permission(request, "knowledge.rollback")
    data = await _read_json(request)

    with get_iam_db() as db:
        ok, err, release = KnowledgeGovernanceService.rollback_release(
            db,
            source_name=data.get("source_name", ""),
            target_version=data.get("target_version", ""),
            actor_id=user.id,
            reason=data.get("reason", "Rollback tri thức có kiểm soát"),
        )
        if not ok or not release:
            raise HTTPException(status_code=400, detail=err or "Lỗi rollback tri thức.")

        return JSONResponse({"status": "success", "release": release.to_dict()})


# =====================================================================
# Mission 4N.27 Enhanced Knowledge & Playbook Governance Endpoints
# =====================================================================

async def api_list_knowledge_domains(request: Request) -> JSONResponse:
    """GET /api/v1/governance/knowledge/domains — Danh mục 15 miền tri thức an ninh."""
    require_permission(request, "knowledge.read")
    from soar.knowledge_taxonomy import knowledge_catalog
    domains = knowledge_catalog.list_domains()
    return JSONResponse(
        {"domains": domains, "total": len(domains)},
        headers={"Cache-Control": "public, max-age=300, stale-while-revalidate=60"},
    )


async def api_search_knowledge_documents(request: Request) -> JSONResponse:
    """GET /api/v1/governance/knowledge/documents — Tìm kiếm tài liệu tri thức."""
    require_permission(request, "knowledge.read")
    from soar.knowledge_taxonomy import knowledge_catalog, KnowledgeDomain
    domain_str = request.query_params.get("domain")
    tech_id = request.query_params.get("technique_id")
    cve_id = request.query_params.get("cve_id")
    pb_id = request.query_params.get("playbook_id")

    domain_enum = None
    if domain_str:
        try:
            domain_enum = KnowledgeDomain(domain_str.upper())
        except Exception:
            pass

    chunks = knowledge_catalog.search_by_entity(
        technique_id=tech_id,
        cve_id=cve_id,
        playbook_id=pb_id,
        domain=domain_enum,
    )
    if not chunks and not (tech_id or cve_id or pb_id or domain_str):
        chunks = knowledge_catalog._chunks

    return JSONResponse({"documents": [c.to_dict() for c in chunks], "total": len(chunks)})


async def api_list_playbook_proposals(request: Request) -> JSONResponse:
    """GET /api/v1/governance/playbooks/proposals — Danh sách đề xuất cải tiến Playbook của AI."""
    require_permission(request, "playbook.read")
    from soar.playbook_catalog import playbook_proposal_manager
    status_filter = request.query_params.get("status")
    proposals = playbook_proposal_manager.list_proposals(status=status_filter)
    return JSONResponse({"proposals": [p.to_dict() for p in proposals], "total": len(proposals)})


async def api_review_playbook_proposal(request: Request) -> JSONResponse:
    """POST /api/v1/governance/playbooks/proposals/{proposal_id}/review — Admin duyệt / từ chối đề xuất của AI."""
    user, sess, perms = require_auth(request)
    require_permission(request, "playbook.enable")  # Only Admin
    proposal_id = request.path_params.get("proposal_id", "")
    data = await _read_json(request)
    decision = str(data.get("decision", "")).upper()
    notes = str(data.get("notes", ""))

    from soar.playbook_catalog import playbook_proposal_manager
    ok, msg = playbook_proposal_manager.review_proposal(
        proposal_id=proposal_id,
        reviewer_id=user.id,
        decision=decision,
        notes=notes,
    )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return JSONResponse({"status": "success", "message": msg})


async def api_get_playbook_diff(request: Request) -> JSONResponse:
    """GET /api/v1/governance/playbooks/{playbook_id}/diff — So sánh khác biệt giữa các phiên bản Playbook."""
    require_permission(request, "playbook.read")
    playbook_id = request.path_params.get("playbook_id", "")
    v1 = request.query_params.get("v1", "")
    v2 = request.query_params.get("v2", "")

    with get_iam_db() as db:
        from soar.iam.models import PlaybookVersion
        vers = db.query(PlaybookVersion).filter(PlaybookVersion.playbook_id == playbook_id).all()
        v_map = {ver.version: ver for ver in vers}

        content1 = v_map[v1].content_yaml if v1 in v_map else (vers[-2].content_yaml if len(vers) >= 2 else "")
        content2 = v_map[v2].content_yaml if v2 in v_map else (vers[-1].content_yaml if vers else "")

        import difflib
        diff = list(difflib.unified_diff(
            content1.splitlines(),
            content2.splitlines(),
            fromfile=f"version_{v1 or 'prior'}",
            tofile=f"version_{v2 or 'current'}",
            lineterm=""
        ))

        return JSONResponse({
            "playbook_id": playbook_id,
            "v1": v1,
            "v2": v2,
            "diff": diff,
            "identical": content1 == content2,
        })


# Danh sách Route Governance công bố
governance_routes = [
    # Playbook Governance
    Route("/api/v1/governance/playbooks", api_list_governance_playbooks, methods=["GET"]),
    Route("/api/v1/governance/playbooks/draft", api_create_playbook_draft, methods=["POST"]),
    Route("/api/v1/governance/playbooks/proposals", api_list_playbook_proposals, methods=["GET"]),
    Route("/api/v1/governance/playbooks/proposals/{proposal_id:str}/review", api_review_playbook_proposal, methods=["POST"]),
    Route("/api/v1/governance/playbooks/{playbook_id:str}/test", api_test_playbook_version, methods=["POST"]),
    Route("/api/v1/governance/playbooks/{playbook_id:str}/publish", api_publish_playbook_version, methods=["POST"]),
    Route("/api/v1/governance/playbooks/{playbook_id:str}/activate", api_activate_playbook_version, methods=["POST"]),
    Route("/api/v1/governance/playbooks/{playbook_id:str}/disable", api_disable_playbook_version, methods=["POST"]),
    Route("/api/v1/governance/playbooks/{playbook_id:str}/rollback", api_rollback_playbook_version, methods=["POST"]),
    Route("/api/v1/governance/playbooks/{playbook_id:str}/diff", api_get_playbook_diff, methods=["GET"]),
    # Knowledge Governance
    Route("/api/v1/governance/knowledge/domains", api_list_knowledge_domains, methods=["GET"]),
    Route("/api/v1/governance/knowledge/documents", api_search_knowledge_documents, methods=["GET"]),
    Route("/api/v1/governance/knowledge/sources", api_list_knowledge_sources, methods=["GET"]),
    Route("/api/v1/governance/knowledge/sources", api_register_knowledge_source, methods=["POST"]),
    Route("/api/v1/governance/knowledge/import", api_import_knowledge_data, methods=["POST"]),
    Route("/api/v1/governance/knowledge/rollback", api_rollback_knowledge_release, methods=["POST"]),
]
