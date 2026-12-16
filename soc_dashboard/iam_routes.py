"""
soc_dashboard/iam_routes.py
Định tuyến API quản trị danh tính, xác thực và phân quyền (IAM REST Endpoints).
Tích hợp Starlette ASGI Server.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

from soar.governance.break_glass_service import BreakGlassService
from soar.iam.auth_service import AuthService
from soar.iam.db import get_iam_db
from soar.iam.models import IAMAuditLog, Role, User
from soar.iam.rbac_service import RBACService
from soc_dashboard.iam_guard import extract_bearer_token, require_auth, require_permission

logger = logging.getLogger("soc_dashboard.iam_api")


async def _read_json(request: Request) -> Dict[str, Any]:
    try:
        body = await request.body()
        data = json.loads(body)
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="Payload phải là JSON Object.")
        return data
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Định dạng JSON không hợp lệ.")


# -------------------------------------------------------------------
# Authentication Endpoints
# -------------------------------------------------------------------

async def api_login(request: Request) -> JSONResponse:
    """POST /api/v1/auth/login — Đăng nhập người dùng."""
    data = await _read_json(request)
    username = data.get("username", "")
    password = data.get("password", "")
    
    client_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent", "")

    perms = []
    user_dict = {}
    with get_iam_db() as db:
        ok, err, user, token = AuthService.login(
            db,
            username=username,
            password=password,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        if ok and user and token:
            perms = list(RBACService.get_user_permissions(db, user.id))
            user_dict = user.to_dict(include_roles=True)

    if not ok or not user or not token:
        err_lower = (err or "").lower()
        status_code = 403 if ("khóa" in err_lower or "vô hiệu hóa" in err_lower) else 401
        raise HTTPException(status_code=status_code, detail=err or "Đăng nhập thất bại.")

    resp = JSONResponse({
        "status": "success",
        "token": token,
        "user": user_dict,
        "roles": [r.name for r in user.roles],
        "permissions": perms,
    })
    is_secure = os.getenv("SOC_COOKIE_SECURE", "false").lower() in ("true", "1", "yes")
    resp.set_cookie(
        key="soc_session_token",
        value=token,
        max_age=43200,
        path="/",
        samesite="lax",
        httponly=True,
        secure=is_secure,
    )
    return resp


async def api_logout(request: Request) -> JSONResponse:
    """POST /api/v1/auth/logout — Đăng xuất và thu hồi phiên."""
    token = extract_bearer_token(request)
    if token:
        with get_iam_db() as db:
            AuthService.logout(db, token)
    is_secure = os.getenv("SOC_COOKIE_SECURE", "false").lower() in ("true", "1", "yes")
    resp = JSONResponse({"status": "success", "message": "Đăng xuất thành công."})
    # TAB-01: several tabs may hold different sessions; the shared page cookie is removed only when it is the session
    # being closed (otherwise another tab would be signed out on its next page load).
    cookie_token = request.cookies.get("soc_session_token")
    if cookie_token and token and cookie_token.strip() != token:
        return resp
    resp.delete_cookie(
        key="soc_session_token",
        path="/",
        httponly=True,
        samesite="lax",
        secure=is_secure,
    )
    return resp


def safe_next_path(next_path: str) -> str:
    """
    Chống open-redirect: chỉ chấp nhận đường dẫn tương đối cùng origin.
    Trình duyệt chuẩn hóa '\\' thành '/' nên '/\\evil.com' == '//evil.com' (protocol-relative) -> bị từ chối,
    cùng với ký tự điều khiển (tab/CR/LF bị trình duyệt loại bỏ trước khi phân tích URL).
    """
    value = str(next_path or "/")
    if (
        not value.startswith("/")
        or value.startswith("//")
        or "\\" in value
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        return "/"
    return value


async def api_sso_exchange(request: Request) -> RedirectResponse:
    """GET /api/v1/auth/sso-exchange — Đổi token SSO qua query param thành HttpOnly cookie và redirect tới clean URL."""
    raw_token = request.query_params.get("token")
    next_path = request.query_params.get("next", "/")
    next_path = safe_next_path(next_path)

    if not raw_token:
        return RedirectResponse(url=f"/login?next={next_path}", status_code=303)

    with get_iam_db() as db:
        res = AuthService.authenticate_token(db, raw_token)
        if not res:
            return RedirectResponse(url=f"/login?next={next_path}&error=invalid_token", status_code=303)

    is_secure = os.getenv("SOC_COOKIE_SECURE", "false").lower() in ("true", "1", "yes")
    resp = RedirectResponse(url=next_path, status_code=303)
    resp.set_cookie(
        key="soc_session_token",
        value=raw_token.strip(),
        max_age=43200,
        path="/",
        samesite="lax",
        httponly=True,
        secure=is_secure,
    )
    return resp


async def api_me(request: Request) -> JSONResponse:
    """GET /api/v1/auth/me — Lấy thông tin tài khoản và danh sách quyền hạn hiện tại."""
    user, sess, perms = require_auth(request)
    with get_iam_db() as db:
        db_user = db.query(User).filter(User.id == user.id).first()
        if not db_user:
            raise HTTPException(status_code=404, detail="Không tìm thấy người dùng.")
        user_dict = db_user.to_dict(include_roles=True)
        effective_perms = list(RBACService.get_user_permissions(db, db_user.id))

    return JSONResponse({
        "status": "success",
        "user": user_dict,
        "permissions": effective_perms,
    })


async def api_change_password(request: Request) -> JSONResponse:
    """POST /api/v1/auth/change-password — Đổi mật khẩu cá nhân."""
    user, sess, perms = require_auth(request)
    data = await _read_json(request)
    old_pw = data.get("old_password", "")
    new_pw = data.get("new_password", "")

    if not old_pw or not new_pw:
        raise HTTPException(status_code=400, detail="Vui lòng cung cấp đầy đủ old_password và new_password.")

    with get_iam_db() as db:
        ok, err = AuthService.change_password(db, user.id, old_pw, new_pw, actor_user_id=user.id)
        if not ok:
            raise HTTPException(status_code=400, detail=err or "Đổi mật khẩu thất bại.")

    return JSONResponse({"status": "success", "message": "Đổi mật khẩu thành công. Các phiên làm việc cũ đã bị thu hồi."})


# -------------------------------------------------------------------
# User Management Endpoints
# -------------------------------------------------------------------

async def api_list_users(request: Request) -> JSONResponse:
    """GET /api/v1/iam/users — Danh sách người dùng (cần user.view)."""
    require_auth(request)
    require_permission(request, "user.view")
    with get_iam_db() as db:
        users = db.query(User).order_by(User.created_at.desc()).all()
        return JSONResponse({"users": [u.to_dict(include_roles=True) for u in users]})


def _require_known_roles(db, roles: Any) -> list:
    """Role names must exist and be active; unknown names were silently dropped before (user left without a role)."""
    if not isinstance(roles, list) or not roles or not all(isinstance(r, str) and r for r in roles):
        raise HTTPException(status_code=400, detail="Field 'roles' must be a non-empty list of role names.")
    known = {r.name for r in db.query(Role).filter(Role.is_active.is_(True)).all()}
    unknown = sorted(set(roles) - known)
    if unknown:
        raise HTTPException(status_code=400, detail=f"Unknown role(s): {', '.join(unknown)}")
    return list(dict.fromkeys(roles))


async def api_create_user(request: Request) -> JSONResponse:
    """POST /api/v1/iam/users — Tạo người dùng mới (cần user.create)."""
    actor, _, _ = require_auth(request)
    require_permission(request, "user.create")
    data = await _read_json(request)

    username = data.get("username", "")
    email = data.get("email", "")
    password = data.get("password", "")
    display_name = data.get("display_name", "")
    roles = data.get("roles", ["TIER1_ANALYST"])
    must_change = bool(data.get("must_change_password", False))

    with get_iam_db() as db:
        roles = _require_known_roles(db, roles)
        ok, err, new_user = RBACService.create_user(
            db,
            username=username,
            email=email,
            password=password,
            display_name=display_name,
            role_names=roles,
            must_change_password=must_change,
            actor_user_id=actor.id,
        )
        if not ok or not new_user:
            raise HTTPException(status_code=400, detail=err or "Tạo người dùng thất bại.")

        db.flush()
        db.refresh(new_user)  # load the role links just written, so the response shows the assigned role
        return JSONResponse({"status": "success", "user": new_user.to_dict(include_roles=True)}, status_code=201)


async def api_update_user(request: Request) -> JSONResponse:
    """PATCH /api/v1/iam/users/{user_id} — Cập nhật người dùng (cần user.update)."""
    actor, _, _ = require_auth(request)
    require_permission(request, "user.update")
    user_id = request.path_params.get("user_id", "")
    data = await _read_json(request)

    if user_id == actor.id and data.get("status") not in (None, "ACTIVE"):
        raise HTTPException(status_code=400, detail="Không thể tự vô hiệu hóa tài khoản của chính mình.")
    with get_iam_db() as db:
        if "roles" in data:
            require_permission(request, "role.assign")
            data["roles"] = _require_known_roles(db, data["roles"])
        ok, err, updated_user = RBACService.update_user(
            db,
            user_id=user_id,
            display_name=data.get("display_name"),
            email=data.get("email"),
            status=data.get("status"),
            must_change_password=data.get("must_change_password"),
            actor_user_id=actor.id,
        )
        if not ok or not updated_user:
            raise HTTPException(status_code=400, detail=err or "Cập nhật người dùng thất bại.")

        # Nếu có cập nhật vai trò (chỉ khi thực sự thay đổi: gửi lại cùng vai trò không bị coi là "tự gán")
        if "roles" in data and set(data["roles"]) != {r.name for r in updated_user.roles}:
            ok_roles, err_roles = RBACService.assign_roles_to_user(
                db, user_id=user_id, role_names=data["roles"], actor_user_id=actor.id
            )
            if not ok_roles:
                raise HTTPException(status_code=400, detail=err_roles)

        # IAM-DEL-01: admin đặt lại mật khẩu (chính sách độ phức tạp, thu hồi mọi phiên của tài khoản đó)
        if data.get("password"):
            if user_id == actor.id:
                raise HTTPException(status_code=400, detail="Use /api/v1/auth/change-password for your own password.")
            ok_pw, err_pw = RBACService.admin_reset_password(
                db, user_id=user_id, new_password=str(data["password"]), actor_user_id=actor.id,
                must_change_password=bool(data.get("must_change_password", False)),
            )
            if not ok_pw:
                raise HTTPException(status_code=400, detail=err_pw)
        db.flush()
        db.refresh(updated_user)

        return JSONResponse({"status": "success", "user": updated_user.to_dict(include_roles=True)})


async def api_delete_user(request: Request) -> JSONResponse:
    """DELETE /api/v1/iam/users/{user_id} — Xóa tài khoản (cần user.delete). Tài khoản đã có lịch sử thao tác được
    giữ lại ở trạng thái RETIRED (vô hiệu hóa, không vai trò, không phiên) để không phá audit / bằng chứng Four-Eyes."""
    actor, _, _ = require_auth(request)
    require_permission(request, "user.delete")
    user_id = request.path_params.get("user_id", "")
    with get_iam_db() as db:
        ok, err, result = RBACService.delete_user(db, user_id=user_id, actor_user_id=actor.id)
        if not ok:
            raise HTTPException(status_code=404 if err == "Người dùng không tồn tại." else 400, detail=err)
    return JSONResponse({"status": "success", **(result or {})})


async def api_unlock_user(request: Request) -> JSONResponse:
    """POST /api/v1/iam/users/{user_id}/unlock — Mở khóa tài khoản (cần user.unlock)."""
    actor, _, _ = require_auth(request)
    require_permission(request, "user.unlock")
    user_id = request.path_params.get("user_id", "")

    with get_iam_db() as db:
        ok, err = RBACService.unlock_user(db, user_id=user_id, actor_user_id=actor.id)
        if not ok:
            raise HTTPException(status_code=400, detail=err or "Mở khóa tài khoản thất bại.")

    return JSONResponse({"status": "success", "message": f"Tài khoản '{user_id}' đã được mở khóa thành công."})


# -------------------------------------------------------------------
# Role & Permission Endpoints
# -------------------------------------------------------------------

async def api_list_roles(request: Request) -> JSONResponse:
    """GET /api/v1/iam/roles — Danh sách vai trò (cần role.view)."""
    require_auth(request)
    require_permission(request, "role.view")
    with get_iam_db() as db:
        roles = RBACService.list_roles(db)
        return JSONResponse({"roles": roles})


async def api_list_permissions(request: Request) -> JSONResponse:
    """GET /api/v1/iam/permissions — Danh mục quyền hạn hệ thống (cần role.view)."""
    require_auth(request)
    require_permission(request, "role.view")
    with get_iam_db() as db:
        perms = RBACService.list_permissions(db)
        return JSONResponse({"permissions": perms})


async def api_create_role(request: Request) -> JSONResponse:
    """POST /api/v1/iam/roles — Tạo vai trò tùy chỉnh mới (cần role.create)."""
    actor, _, _ = require_auth(request)
    require_permission(request, "role.create")
    data = await _read_json(request)

    name = data.get("name", "")
    description = data.get("description", "")
    perms = data.get("permissions", [])

    with get_iam_db() as db:
        ok, err, new_role = RBACService.create_custom_role(
            db, name=name, description=description, permission_codes=perms, actor_user_id=actor.id
        )
        if not ok or not new_role:
            raise HTTPException(status_code=400, detail=err or "Tạo vai trò thất bại.")

        return JSONResponse({"status": "success", "role": new_role.to_dict(include_permissions=True)}, status_code=201)


async def api_delete_role(request: Request) -> JSONResponse:
    """DELETE /api/v1/iam/roles/{role_name} — Xóa vai trò tùy chỉnh (cần role.delete)."""
    actor, _, _ = require_auth(request)
    require_permission(request, "role.delete")
    role_name = request.path_params.get("role_name", "")

    with get_iam_db() as db:
        ok, err = RBACService.delete_custom_role(db, role_name=role_name, actor_user_id=actor.id)
        if not ok:
            raise HTTPException(status_code=400, detail=err or "Xóa vai trò thất bại.")

    return JSONResponse({"status": "success", "message": f"Đã xóa vai trò '{role_name}'."})


# -------------------------------------------------------------------
# Audit Log Endpoints
# -------------------------------------------------------------------

async def api_list_audit_logs(request: Request) -> JSONResponse:
    """GET /api/v1/iam/audit-logs — Xem nhật ký kiểm toán IAM (cần audit.view)."""
    require_auth(request)
    require_permission(request, "audit.view")
    limit = min(200, max(1, int(request.query_params.get("limit", 50))))

    with get_iam_db() as db:
        logs = db.query(IAMAuditLog).order_by(IAMAuditLog.timestamp.desc()).limit(limit).all()
        items = []
        for l in logs:
            items.append({
                "id": l.id,
                "actor_user_id": l.actor_user_id,
                "actor_username": l.actor_username,
                "target_user_id": l.target_user_id,
                "action": l.action,
                "resource_type": l.resource_type,
                "resource_id": l.resource_id,
                "result": l.result,
                "timestamp": l.timestamp.isoformat() if l.timestamp else None,
                "metadata": json.loads(l.sanitized_metadata) if l.sanitized_metadata else {},
            })
        # "total" stays the page size (existing clients); "total_records" is the real count of audit entries.
        return JSONResponse({"audit_logs": items, "total": len(items), "total_records": db.query(IAMAuditLog).count()})


# -------------------------------------------------------------------
# Break-Glass Emergency Endpoints
# -------------------------------------------------------------------

async def api_break_glass_activate(request: Request) -> JSONResponse:
    """POST /api/v1/auth/break-glass/activate — Kích hoạt phiên cứu hộ khẩn cấp Break-Glass."""
    user, sess, perms = require_auth(request)
    data = await _read_json(request)
    reason = data.get("reason", "")
    ticket_ref = data.get("ticket_ref")
    duration = int(data.get("duration_minutes", 15))

    with get_iam_db() as db:
        ok, err, bg_sess = BreakGlassService.activate_emergency_session(
            db,
            user_id=user.id,
            reason=reason,
            ticket_ref=ticket_ref,
            duration_minutes=duration,
            session_id=sess.id,
        )
        if not ok or not bg_sess:
            raise HTTPException(status_code=403, detail=err or "Không thể kích hoạt Break-Glass.")

        return JSONResponse({
            "status": "success",
            "message": "Phiên Break-Glass đã được kích hoạt thành công.",
            "session": bg_sess.to_dict(),
        })


async def api_break_glass_status(request: Request) -> JSONResponse:
    """GET /api/v1/auth/break-glass/status — Kiểm tra phiên Break-Glass đang hoạt động."""
    user, sess, perms = require_auth(request)
    with get_iam_db() as db:
        info = BreakGlassService.get_active_session_info(db, user_id=user.id)
        return JSONResponse({"active": info is not None, "session": info})


async def api_break_glass_revoke(request: Request) -> JSONResponse:
    """POST /api/v1/auth/break-glass/revoke — Thu hồi phiên cứu hộ khẩn cấp Break-Glass."""
    user, sess, perms = require_auth(request)
    data = await _read_json(request)
    session_id = data.get("session_id")
    reason = data.get("reason", "Người dùng kết thúc phiên Break-Glass.")

    with get_iam_db() as db:
        if not session_id:
            active_info = BreakGlassService.get_active_session_info(db, user_id=user.id)
            if active_info:
                session_id = active_info["id"]

        if not session_id:
            raise HTTPException(status_code=404, detail="Không tìm thấy phiên Break-Glass cần thu hồi.")

        ok, err = BreakGlassService.revoke_emergency_session(
            db, session_id=session_id, actor_id=user.id, reason=reason
        )
        if not ok:
            raise HTTPException(status_code=400, detail=err or "Thu hồi Break-Glass thất bại.")

        return JSONResponse({"status": "success", "message": "Phiên Break-Glass đã được thu hồi thành công."})


# Danh sách các Route IAM công bố cho Starlette app
iam_routes = [
    Route("/api/v1/auth/login", api_login, methods=["POST"]),
    Route("/api/v1/auth/logout", api_logout, methods=["POST"]),
    Route("/api/v1/auth/sso-exchange", api_sso_exchange, methods=["GET"]),
    Route("/api/v1/auth/me", api_me, methods=["GET"]),
    Route("/api/v1/auth/change-password", api_change_password, methods=["POST"]),
    Route("/api/v1/auth/break-glass/activate", api_break_glass_activate, methods=["POST"]),
    Route("/api/v1/auth/break-glass/status", api_break_glass_status, methods=["GET"]),
    Route("/api/v1/auth/break-glass/revoke", api_break_glass_revoke, methods=["POST"]),
    Route("/api/v1/iam/users", api_list_users, methods=["GET"]),
    Route("/api/v1/iam/users", api_create_user, methods=["POST"]),
    Route("/api/v1/iam/users/{user_id:str}", api_update_user, methods=["PUT", "PATCH"]),
    Route("/api/v1/iam/users/{user_id:str}", api_delete_user, methods=["DELETE"]),
    Route("/api/v1/iam/users/{user_id:str}/unlock", api_unlock_user, methods=["POST"]),
    Route("/api/v1/iam/roles", api_list_roles, methods=["GET"]),
    Route("/api/v1/iam/roles", api_create_role, methods=["POST"]),
    Route("/api/v1/iam/roles/{role_name:str}", api_delete_role, methods=["DELETE"]),
    Route("/api/v1/iam/permissions", api_list_permissions, methods=["GET"]),
    Route("/api/v1/iam/audit-logs", api_list_audit_logs, methods=["GET"]),
]
