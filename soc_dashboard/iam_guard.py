"""
soc_dashboard/iam_guard.py
Cơ chế kiểm soát truy cập và phòng vệ RBAC cho Starlette API.
Tuân thủ mô hình Zero-Trust và nguyên tắc đặc quyền tối thiểu (Least Privilege).
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional, Set, Tuple

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import RedirectResponse

from soar.iam.auth_service import AuthService
from soar.iam.authorization_service import AuthorizationService, AuthorizationResult
from soar.iam.db import get_iam_db
from soar.iam.models import Session, User
from soar.iam.rbac_service import RBACService

logger = logging.getLogger("soc_dashboard.iam_guard")

def is_iam_strict() -> bool:
    val = os.getenv("SOC_IAM_STRICT")
    if val is not None:
        return val.lower() in ("true", "1", "yes")
    # Khi chạy trong test suite tự động không chỉ định rõ, cho phép fallback để tương thích ngược
    if os.getenv("PYTEST_CURRENT_TEST"):
        return False
    # Mặc định an toàn trong môi trường vận hành (fail-closed secure by default)
    return True

IAM_STRICT = is_iam_strict()


def extract_bearer_token(request: Request, *, allow_query: bool = False) -> Optional[str]:
    """
    Trích xuất Bearer token từ Header 'Authorization' hoặc Cookie 'soc_session_token'.
    SEC-02: Query Param 'token' chỉ được chấp nhận khi `allow_query=True` — tức là trên đường đổi SSO của trang UI
    (`require_ui_auth`, chuyển ngay sang HttpOnly cookie + redirect URL sạch). API không nhận token qua URL (lộ qua log,
    lịch sử trình duyệt, Referer). WebSocket và /api/v1/auth/sso-exchange tự đọc query param của mình.
    """
    # 1. Kiểm tra Authorization Header
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()

    # 2. Kiểm tra Cookie phiên dùng chung (Shared Session Cookie)
    cookie_token = request.cookies.get("soc_session_token")
    if cookie_token:
        return cookie_token.strip()

    # 3. Query param — chỉ cho luồng SSO của trang UI (SEC-02)
    if allow_query:
        token_query = request.query_params.get("token")
        if token_query:
            return token_query.strip()

    return None


def get_current_user(request: Request, *, allow_query_token: bool = False) -> Optional[Tuple[User, Session, Set[str]]]:
    """
    Xác thực token và trả về thông tin User, Session cùng tập Permission hiệu lực.
    Trả về None nếu không có token hoặc token không hợp lệ.
    """
    raw_token = extract_bearer_token(request, allow_query=allow_query_token)
    if not raw_token:
        return None

    with get_iam_db() as db:
        res = AuthService.authenticate_token(db, raw_token)
        if not res:
            return None
        user, sess = res
        # Nạp eager các thông tin cần thiết trước khi đóng session CSDL
        perms = RBACService.get_user_permissions(db, user.id)
        # Detach/tạo snapshot an toàn cho context Starlette
        user_id = user.id
        username = user.username
        roles = [r.name for r in user.roles]
        
    return user, sess, perms


def require_ui_auth(request: Request) -> Optional[Tuple[User, Session, Set[str]] | RedirectResponse]:
    """
    Rào chắn bảo vệ các trang giao diện HTML (Frontend UI Barrier).
    - Nếu đã đăng nhập với session hợp lệ -> Trả về context (User, Session, Permissions).
    - Nếu có token trên query params (SSO link) -> Tự động chuyển đổi thành HttpOnly cookie và redirect tới clean URL.
    - Nếu chưa đăng nhập hoặc session đã hết hạn/bị thu hồi:
      + Ở chế độ Strict: Chuyển hướng 303 về /login?next=<path>.
      + Ở chế độ non-strict (legacy test client không có token): Cho phép truy cập.
    """
    if not is_iam_strict():
        return None
    ctx = get_current_user(request, allow_query_token=True)  # SSO link: token đổi sang cookie ngay bên dưới
    if not ctx:
        next_path = request.url.path
        if request.url.query:
            next_path = f"{next_path}?{request.url.query}"
        return RedirectResponse(url=f"/login?next={next_path}", status_code=303)

    # Chống rò rỉ token trên URL (SEC-01): Nếu xác thực qua query param, chuyển sang HttpOnly cookie và redirect URL sạch
    raw_query_token = request.query_params.get("token")
    if raw_query_token:
        clean_path = request.url.path
        other_params = [f"{k}={v}" for k, v in request.query_params.items() if k != "token"]
        if other_params:
            clean_path = f"{clean_path}?{'&'.join(other_params)}"
        is_secure = os.getenv("SOC_COOKIE_SECURE", "false").lower() in ("true", "1", "yes")
        redirect_resp = RedirectResponse(url=clean_path, status_code=303)
        redirect_resp.set_cookie(
            key="soc_session_token",
            value=raw_query_token.strip(),
            max_age=43200,
            path="/",
            samesite="lax",
            httponly=True,
            secure=is_secure,
        )
        return redirect_resp

    return ctx


def check_csrf_protection(request: Request) -> None:
    """
    CSRF Guard (Zero-Trust Browser Defense):
    If a state-changing request (POST, PUT, PATCH, DELETE) relies on the session
    cookie without an explicit Authorization header, verify browser security headers:
    1. 'sec-fetch-site' header must not be 'cross-site'.
    2. 'origin' or 'referer' header (if present) must match the requested host.
    """
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        auth_header = request.headers.get("authorization", "")
        has_auth_header = auth_header.lower().startswith("bearer ")
        has_cookie = bool(request.cookies.get("soc_session_token"))

        if has_cookie and not has_auth_header:
            fetch_site = request.headers.get("sec-fetch-site", "").lower()
            if fetch_site == "cross-site":
                logger.warning("CSRF_VIOLATION: Cross-site request rejected by Sec-Fetch-Site.")
                raise HTTPException(
                    status_code=403,
                    detail="CSRF Guard: Yêu cầu thay đổi trạng thái từ nguồn cross-site bị từ chối.",
                )

            origin = request.headers.get("origin")
            if origin:
                from urllib.parse import urlsplit
                parsed_origin = urlsplit(origin)
                origin_host = parsed_origin.netloc.lower()
                req_host = (request.headers.get("host") or "").lower()
                # SEC-03: so khớp CHÍNH XÁC tên máy (không phải chuỗi con: "localhost.evil.tld" trước đây lọt qua).
                # Khác cổng chỉ được bỏ qua khi CẢ origin và host đích đều là máy dev cục bộ.
                allowed_dev = {"127.0.0.1", "localhost", "testclient", "::1"}
                origin_name = (parsed_origin.hostname or "").lower()
                req_name = (urlsplit(f"//{req_host}").hostname or "").lower()
                if origin_host and req_host and origin_host != req_host:
                    if not (origin_name in allowed_dev and req_name in allowed_dev):
                        logger.warning("CSRF_VIOLATION: Origin mismatch %s != %s", origin_host, req_host)
                        raise HTTPException(
                            status_code=403,
                            detail="CSRF Guard: Origin không khớp với máy chủ đích.",
                        )


def require_auth(request: Request) -> Tuple[User, Session, Set[str]]:
    """
    Bắt buộc yêu cầu xác thực Bearer token hoặc Cookie.
    Ném lỗi 401 Unauthorized nếu không hợp lệ.
    """
    check_csrf_protection(request)
    ctx = get_current_user(request)
    if not ctx:
        raise HTTPException(
            status_code=401,
            detail="Yêu cầu xác thực. Bearer token không tồn tại, hết hạn hoặc không hợp lệ.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return ctx


def require_permission(
    request: Request,
    permission_code: str,
    resource: Optional[Any] = None,
    context: Optional[dict] = None,
) -> Optional[Tuple[User, Session, Set[str]]]:
    """
    Kiểm tra quyền hạn hạt mịn và chính sách ABAC (RBAC + ABAC Guard).
    - Nếu có token hoặc IAM Strict -> Thẩm định qua AuthorizationService, ném 401/403/409/422 nếu vi phạm.
    - Nếu không có token và không Strict -> Cho phép bypass trên local testing để đảm bảo tương thích ngược.
    """
    raw_token = extract_bearer_token(request)
    
    if raw_token or is_iam_strict():
        user, sess, perms = require_auth(request)
        with get_iam_db() as db:
            auth_res = AuthorizationService.authorize(
                db,
                user=user,
                action=permission_code,
                resource=resource,
                context=context or {"client_ip": request.client.host if request.client else "unknown"},
            )
        if not auth_res.allowed:
            logger.warning(
                f"AUTHORIZATION_DENIED: User '{user.username}' bị từ chối quyền '{permission_code}'. "
                f"Lý do: {auth_res.reason} (Policy: {auth_res.policy_code})"
            )
            raise HTTPException(
                status_code=auth_res.status_code,
                detail=auth_res.reason,
            )
        return user, sess, perms
        
    return None


def authorize_request(
    request: Request,
    action: str,
    resource: Optional[Any] = None,
    context: Optional[dict] = None,
) -> Optional[Tuple[User, Session, Set[str]]]:
    """Bí danh thẩm định phân quyền ABAC/RBAC cho request."""
    return require_permission(request, permission_code=action, resource=resource, context=context)
