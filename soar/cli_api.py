"""
soar/cli_api.py — HTTP client and terminal helpers for the console commands of `soar` (stdlib only).

The console commands talk to the running API exactly like the browser console does: same endpoints, same session,
so RBAC, Four-Eyes, CSRF-free Bearer auth and the audit trail are enforced by the backend, never by the CLI.

Configuration (flags win over environment):
    --url / SOAR_API_URL        default http://127.0.0.1:8765 (the API's loopback port on the Ubuntu host)
    --ca-file / SOAR_CA_FILE    extra CA bundle for https; certificate verification is never disabled
    SOAR_TOKEN                  session token for scripts (otherwise the one saved by `soar login`)
    SOAR_CLI_CONFIG_DIR         where the session is saved (default $XDG_CONFIG_HOME/soar-cli or ~/.config/soar-cli)
"""

from __future__ import annotations

import json
import os
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_URL = "http://127.0.0.1:8765"
USER_AGENT = "soar-cli/2.3"

Transport = Callable[[str, str, Optional[bytes], Dict[str, str]], Tuple[int, bytes]]


class ApiError(Exception):
    """An HTTP error from the API, carrying the server's own `detail` text (never a stack trace)."""

    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status
        self.detail = detail


# ----------------------------------------------------------------------------------------------------------------
# Session storage (token only; the password is never stored)
# ----------------------------------------------------------------------------------------------------------------

def config_dir() -> Path:
    override = os.getenv("SOAR_CLI_CONFIG_DIR")
    if override:
        return Path(override)
    base = os.getenv("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "soar-cli"


def session_path() -> Path:
    return config_dir() / "session.json"


def save_session(url: str, token: str, username: str, roles: List[str]) -> Path:
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    path = session_path()
    tmp = path.with_suffix(".tmp")
    # Create with 0600 before writing the token so it is never world-readable, even briefly.
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"url": url, "token": token, "username": username, "roles": roles}, fh)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def load_session() -> Dict[str, Any]:
    path = session_path()
    if not path.exists():
        return {}
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            print(f"warning: {path} is readable by other users (mode {oct(mode)}); run: chmod 600 {path}",
                  file=sys.stderr)
    try:
        return json.loads(path.read_text(encoding="utf-8")) or {}
    except (OSError, ValueError):
        return {}


def clear_session() -> bool:
    path = session_path()
    if path.exists():
        path.unlink()
        return True
    return False


# ----------------------------------------------------------------------------------------------------------------
# Client
# ----------------------------------------------------------------------------------------------------------------

def _urllib_transport(ca_file: Optional[str], timeout: float) -> Transport:
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()

    def send(method: str, url: str, body: Optional[bytes], headers: Dict[str, str]) -> Tuple[int, bytes]:
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read() or b""

    return send


@dataclass
class ApiClient:
    base_url: str
    token: Optional[str] = None
    transport: Optional[Transport] = None  # None: a verified-TLS urllib transport is built in __post_init__
    ca_file: Optional[str] = None
    timeout: float = 15.0

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")
        if self.transport is None:
            self.transport = _urllib_transport(self.ca_file, self.timeout)

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None,
                query: Optional[Dict[str, Any]] = None, auth: bool = True) -> Any:
        url = self.base_url + path
        if query:
            q = {k: v for k, v in query.items() if v not in (None, "")}
            if q:
                url += "?" + urllib.parse.urlencode(q)
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            transport = self.transport or _urllib_transport(self.ca_file, self.timeout)
            status, raw = transport(method, url, data, headers)
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise ApiError(0, f"cannot reach {self.base_url} ({reason}). Is soar-api running? Try: soar services") from None
        except (OSError, TimeoutError) as exc:
            raise ApiError(0, f"cannot reach {self.base_url} ({type(exc).__name__})") from None
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, ValueError):
            payload = None
        if status >= 400:
            detail = payload.get("detail") if isinstance(payload, dict) else None
            raise ApiError(status, str(detail or (raw[:200].decode("utf-8", "replace") if raw else "error")))
        return payload

    def get(self, path: str, **query: Any) -> Any:
        return self.request("GET", path, query=query)

    def post(self, path: str, body: Dict[str, Any]) -> Any:
        return self.request("POST", path, body=body)

    def patch(self, path: str, body: Dict[str, Any]) -> Any:
        return self.request("PATCH", path, body=body)


def client_from_args(args: Any, *, require_token: bool = True) -> ApiClient:
    sess = load_session()
    url = getattr(args, "url", None) or os.getenv("SOAR_API_URL") or sess.get("url") or DEFAULT_URL
    token = os.getenv("SOAR_TOKEN") or sess.get("token")
    if require_token and not token:
        raise ApiError(401, "not logged in. Run: soar login")
    ca = getattr(args, "ca_file", None) or os.getenv("SOAR_CA_FILE")
    return ApiClient(url, token=token, ca_file=ca)


def friendly_error(exc: ApiError) -> str:
    if exc.status == 401:
        return "error: session missing or expired (HTTP 401). Run: soar login"
    if exc.status == 403:
        return f"error: denied by the server (HTTP 403): {exc.detail}"
    if exc.status == 0:
        return f"error: {exc.detail}"
    return f"error: HTTP {exc.status}: {exc.detail}"


# ----------------------------------------------------------------------------------------------------------------
# Terminal output
# ----------------------------------------------------------------------------------------------------------------

_SEV_COLOR = {"CRITICAL": "1;97;41", "HIGH": "1;31", "MEDIUM": "33", "LOW": "36", "INFO": "2"}
_STATUS_COLOR = {"NEW": "1;34", "ACKNOWLEDGED": "36", "IN_PROGRESS": "36", "IN_REVIEW": "35", "ESCALATED": "1;35",
                 "RESOLVED": "32", "DISMISSED": "2", "FAILED": "31", "PENDING": "1;33", "APPROVED": "32",
                 "REJECTED": "31", "EXPIRED": "2"}


def use_color(stream: Any = None) -> bool:
    stream = stream or sys.stdout
    if os.getenv("NO_COLOR") is not None or os.getenv("TERM") == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def paint(text: str, code: Optional[str]) -> str:
    return f"\033[{code}m{text}\033[0m" if code and use_color() else text


def sev(text: Any) -> str:
    s = str(text or "-").upper()
    return paint(s, _SEV_COLOR.get(s))


def status_text(text: Any) -> str:
    s = str(text or "-").upper()
    return paint(s, _STATUS_COLOR.get(s))


def _visible_len(s: str) -> int:
    out, i = 0, 0
    while i < len(s):
        if s[i] == "\033":
            j = s.find("m", i)
            i = j + 1 if j != -1 else len(s)
            continue
        out += 1
        i += 1
    return out


def truncate(value: Any, width: int) -> str:
    s = " ".join(str(value if value is not None else "").split())
    return s if len(s) <= width else s[: max(1, width - 1)] + "…"


def table(headers: List[str], rows: List[List[Any]]) -> str:
    """Aligned plain-text table; colour codes do not break the alignment."""
    cells = [[str(c if c is not None else "") for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in cells:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], _visible_len(c))

    def line(r: List[str]) -> str:
        return "  ".join(c + " " * (widths[i] - _visible_len(c)) for i, c in enumerate(r)).rstrip()

    out = [paint(line(headers), "1"), "  ".join("-" * w for w in widths)]
    out.extend(line(r) for r in cells)
    return "\n".join(out)


def emit_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))
