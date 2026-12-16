"""
soar/edr/wazuh_client.py — Cổng tích hợp Wazuh (port) + adapter HTTP + mock cho contract test.

- ``WazuhApiPort``: giao diện domain dùng (không phụ thuộc HTTP/SDK).
- ``WazuhHttpClient``: adapter Wazuh server API v4 (JWT qua POST /security/user/authenticate). Transport được tiêm
  (callable) -> test không cần mạng. TẮT mặc định: chỉ hoạt động khi ``WAZUH_API_ENABLED=true`` và có
  ``WAZUH_API_URL`` + thông tin xác thực trong môi trường. Không hardcode URL/mật khẩu; không ghi mật khẩu/JWT vào
  log hay thông điệp lỗi; TLS verify mặc định bật.
- Retry có giới hạn + circuit breaker + rate limit (token bucket) => lỗi Wazuh không làm sập SOAR.
- ``MockWazuhApi``: mô phỏng có thể cấu hình lỗi (unavailable, timeout, partial) — CHỈ dùng cho test, được gắn nhãn
  ``is_mock=True`` trong mọi kết quả.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Protocol
from ..typing_utils import dict_or


class WazuhApiError(RuntimeError):
    pass


class WazuhUnavailableError(WazuhApiError):
    pass


class IntegrationDisabledError(WazuhApiError):
    pass


class WazuhApiPort(Protocol):
    is_mock: bool

    def health(self) -> Dict[str, Any]: ...

    def list_agents(self, *, limit: int = 500) -> List[Dict[str, Any]]: ...

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]: ...

    def run_active_response(self, agent_id: str, command: str, arguments: List[str], *, timeout_s: float,
                            alert_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]: ...


# EDR-AR-01 (lab evidence, Wazuh 4.14.11): Wazuh RBAC restricts active-response only by agent id/group, never by command
# name, and a "!<script>" command bypasses the <command>/<active-response> configuration (no timeout, duplicated rules).
# The caller therefore enforces the command allowlist itself and never sends a "!" command.
DEFAULT_AR_ALLOWED_COMMANDS = ("firewall-drop", "netsh")


def allowed_ar_commands() -> frozenset:
    raw = os.getenv("SOAR_EDR_AR_ALLOWED_COMMANDS", "").strip()
    names = [c.strip() for c in raw.split(",") if c.strip()] if raw else list(DEFAULT_AR_ALLOWED_COMMANDS)
    return frozenset(c for c in names if not c.startswith("!"))


def check_ar_command(command: str) -> None:
    if not command or command.startswith("!"):
        raise ValueError("active-response command must be a configured name, never a '!<script>' call")
    if command not in allowed_ar_commands():
        raise ValueError(f"active-response command '{command}' is not in the SOAR allowlist")


class _CircuitBreaker:
    def __init__(self, threshold: int = 3, reset_after_s: float = 60.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.threshold, self.reset_after_s, self.clock = threshold, reset_after_s, clock
        self.failures = 0
        self.opened_at: Optional[float] = None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        if self.clock() - self.opened_at >= self.reset_after_s:
            return True  # half-open
        return False

    def success(self) -> None:
        self.failures, self.opened_at = 0, None

    def failure(self) -> None:
        self.failures += 1
        if self.failures >= self.threshold:
            self.opened_at = self.clock()

    @property
    def state(self) -> str:
        return "OPEN" if self.opened_at is not None and not self.allow() else ("HALF_OPEN" if self.opened_at else "CLOSED")


class _RateLimiter:
    def __init__(self, rate_per_s: float = 5.0, burst: int = 10, clock: Callable[[], float] = time.monotonic) -> None:
        self.rate, self.capacity, self.clock = rate_per_s, burst, clock
        self.tokens, self.last = float(burst), clock()
        self.lock = threading.Lock()

    def acquire(self) -> bool:
        with self.lock:
            now = self.clock()
            self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
            self.last = now
            if self.tokens >= 1:
                self.tokens -= 1
                return True
            return False


Transport = Callable[..., Dict[str, Any]]  # transport(method, url, headers=..., json=..., timeout=..., verify=...) -> {"status": int, "json": {...}}


class WazuhHttpClient:
    is_mock = False

    def __init__(self, *, base_url: Optional[str] = None, username: Optional[str] = None, password: Optional[str] = None,
                 transport: Optional[Transport] = None, verify_tls: Optional[bool] = None, timeout_s: float = 10.0,
                 max_retries: int = 2, enabled: Optional[bool] = None,
                 breaker: Optional[_CircuitBreaker] = None, limiter: Optional[_RateLimiter] = None) -> None:
        self.enabled = (os.getenv("WAZUH_API_ENABLED", "").strip().lower() in {"1", "true", "yes"}) if enabled is None else enabled
        self.base_url = (base_url or os.getenv("WAZUH_API_URL") or "").rstrip("/")
        self._username = username or os.getenv("WAZUH_API_USER")
        self._password = password or os.getenv("WAZUH_API_PASSWORD")
        self.verify_tls = (os.getenv("WAZUH_API_VERIFY_TLS", "true").lower() != "false") if verify_tls is None else verify_tls
        self.timeout_s, self.max_retries = timeout_s, max(0, min(3, max_retries))
        self._transport = transport
        self._token: Optional[str] = None
        self.breaker = breaker or _CircuitBreaker()
        self.limiter = limiter or _RateLimiter()

    def __repr__(self) -> str:  # không lộ thông tin xác thực
        return f"WazuhHttpClient(base_url={'<set>' if self.base_url else '<unset>'}, enabled={self.enabled})"

    def _guard(self) -> None:
        if not self.enabled:
            raise IntegrationDisabledError("Tích hợp Wazuh API đang TẮT (WAZUH_API_ENABLED != true).")
        if not self.base_url or not self._username or not self._password:
            raise IntegrationDisabledError("Thiếu WAZUH_API_URL / WAZUH_API_USER / WAZUH_API_PASSWORD.")
        if not self.base_url.startswith("https://"):
            raise IntegrationDisabledError("Wazuh API phải dùng HTTPS.")
        self._require_transport()

    def _require_transport(self) -> Transport:
        if self._transport is None:
            raise IntegrationDisabledError("Chưa cấu hình transport HTTP (không tự mở kết nối mạng).")
        return self._transport

    def _call(self, method: str, path: str, *, json_body: Any = None, auth: bool = True, timeout_s: Optional[float] = None) -> Dict[str, Any]:
        self._guard()
        if not self.breaker.allow():
            raise WazuhUnavailableError("Circuit breaker OPEN: Wazuh API tạm thời bị ngắt sau nhiều lỗi liên tiếp.")
        if not self.limiter.acquire():
            raise WazuhUnavailableError("Rate limit nội bộ: vượt ngưỡng request tới Wazuh API.")
        last: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            headers = {"Content-Type": "application/json"}
            if auth:
                headers["Authorization"] = f"Bearer {self._get_token()}"
            try:
                resp = self._require_transport()(method, f"{self.base_url}{path}", headers=headers, json=json_body,
                                       timeout=timeout_s or self.timeout_s, verify=self.verify_tls)
            except TimeoutError:
                last = WazuhUnavailableError(f"Timeout gọi Wazuh API {method} {path}")
                self.breaker.failure()
                continue
            except (ConnectionError, OSError) as exc:
                last = WazuhUnavailableError(f"Không kết nối được Wazuh API {method} {path}: {type(exc).__name__}")
                self.breaker.failure()
                continue
            status = int(resp.get("status", 0))
            if status == 401 and auth and attempt == 0:
                self._token = None  # JWT hết hạn -> xác thực lại một lần
                continue
            if status >= 500 or status == 429:
                last = WazuhUnavailableError(f"Wazuh API {method} {path} trả {status}")
                self.breaker.failure()
                continue
            if status >= 400:
                self.breaker.success()
                body = dict_or(resp.get("json"))
                why = " ".join(str(body.get(k) or "") for k in ("title", "detail")).strip()[:200]  # Wazuh's own reason
                raise WazuhApiError(f"Wazuh API {method} {path} trả {status}" + (f": {why}" if why else ""))
            self.breaker.success()
            return resp.get("json") or {}
        raise last or WazuhUnavailableError(f"Wazuh API {method} {path} thất bại")

    def _get_token(self) -> str:
        if self._token:
            return self._token
        resp = self._require_transport()("POST", f"{self.base_url}/security/user/authenticate", headers={}, json=None,
                               timeout=self.timeout_s, verify=self.verify_tls, auth=(self._username, self._password))
        if int(resp.get("status", 0)) != 200:
            raise WazuhApiError(f"Xác thực Wazuh API thất bại (HTTP {resp.get('status')})")  # không chứa mật khẩu
        token = ((resp.get("json") or {}).get("data") or {}).get("token")
        if not token:
            raise WazuhApiError("Wazuh API không trả token")
        self._token = token
        return token

    def health(self) -> Dict[str, Any]:
        try:
            data = self._call("GET", "/")
            return {"status": "UP", "circuit": self.breaker.state, "api_version": (data.get("data") or {}).get("api_version")}
        except IntegrationDisabledError as exc:
            return {"status": "DISABLED", "detail": str(exc)}
        except WazuhApiError as exc:
            return {"status": "DOWN", "circuit": self.breaker.state, "detail": str(exc)}

    def list_agents(self, *, limit: int = 500) -> List[Dict[str, Any]]:
        # VM 2026-12-03 (Wazuh 4.14.11): the former `select=…,os,…` list was refused with HTTP 400; the full agent
        # record is small and is what get_agent() already reads, so no field selection is sent.
        data = self._call("GET", f"/agents?limit={int(limit)}")
        return list(((data.get("data") or {}).get("affected_items")) or [])

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        if not str(agent_id).isdigit():
            raise ValueError("agent_id phải là số")
        items = ((self._call("GET", f"/agents?agents_list={agent_id}").get("data") or {}).get("affected_items")) or []
        return items[0] if items else None

    def run_active_response(self, agent_id: str, command: str, arguments: List[str], *, timeout_s: float,
                            alert_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not str(agent_id).isdigit():
            raise ValueError("agent_id phải là số")
        check_ar_command(command)
        # EDR-AR-01: Wazuh >= 4.2 scripts (firewall-drop, netsh) read the target from alert.data.srcip; "arguments" only
        # reach parameters.extra_args and are ignored. The old body (IP in arguments) was sent but blocked nothing.
        body = {"command": command, "arguments": list(arguments), "alert": {"data": dict(alert_data or {})}}
        data = self._call("PUT", f"/active-response?agents_list={agent_id}", json_body=body, timeout_s=timeout_s)
        d = data.get("data") or {}
        return {"affected": d.get("affected_items") or [], "failed": d.get("failed_items") or [], "is_mock": False}


class MockWazuhApi:
    """Mock cho contract test — KHÔNG phải tích hợp thật (is_mock=True trong mọi kết quả)."""

    is_mock = True

    def __init__(self, agents: Optional[List[Dict[str, Any]]] = None) -> None:
        self.agents = {str(a["id"]): dict(a) for a in (agents or [])}
        self.down = False
        self.ar_timeout = False
        self.ar_partial_fail_agents: set = set()
        self.calls: List[Dict[str, Any]] = []

    def _check(self) -> None:
        if self.down:
            raise WazuhUnavailableError("mock: Wazuh API unavailable")

    def health(self) -> Dict[str, Any]:
        return {"status": "DOWN" if self.down else "UP", "is_mock": True}

    def list_agents(self, *, limit: int = 500) -> List[Dict[str, Any]]:
        self._check()
        return list(self.agents.values())[:limit]

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        self._check()
        return self.agents.get(str(agent_id))

    def run_active_response(self, agent_id: str, command: str, arguments: List[str], *, timeout_s: float,
                            alert_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self._check()
        check_ar_command(command)
        self.calls.append({"agent_id": agent_id, "command": command, "arguments": list(arguments),
                           "alert_data": dict(alert_data or {})})
        if self.ar_timeout:
            raise TimeoutError("mock: active response timed out")
        if str(agent_id) in self.ar_partial_fail_agents:
            return {"affected": [], "failed": [{"id": agent_id, "error": "mock partial failure"}], "is_mock": True}
        return {"affected": [agent_id], "failed": [], "is_mock": True}
