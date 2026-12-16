"""
soar/llm_data_policy.py — Mission 4N.33: chính sách dữ liệu gửi ra Gemini (outbound LLM data policy).

Mục tiêu: trước khi một alert rời hệ thống để tới Gemini,
  1. luôn che (redact) bí mật: mật khẩu trong command line, token, API key, private key, chuỗi xác thực;
  2. tùy chọn giả danh (pseudonymize) tên tài khoản người dùng THẬT một cách nhất quán (``user_1``, ``user_2`` ...)
     để giảm dữ liệu cá nhân mà không làm mất ý nghĩa bằng chứng (cùng một người -> cùng một bí danh);
  3. trả về báo cáo những gì đã thay đổi (để ghi vào model_metadata / audit), KHÔNG chứa giá trị gốc.

Không thay đổi dữ liệu lưu trữ — chỉ áp dụng cho bản sao dùng để dựng prompt.
Bật giả danh: ``SOAR_LLM_PSEUDONYMIZE_USERS=true`` (mặc định tắt để giữ tương thích).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

REDACTED = "[REDACTED]"

# (tên mẫu, regex, cách thay): "all" = thay toàn bộ; "keep1" = giữ group(1) rồi [REDACTED];
# "keep1_3" = group(1) + [REDACTED] + group(3). Giữ ngữ cảnh lệnh để bằng chứng vẫn có nghĩa.
_SECRET_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "all"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}"), "all"),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "all"),
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b"), "all"),
    ("slack_token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b"), "all"),
    ("jwt", re.compile(r"\beyJ[0-9A-Za-z_\-]{8,}\.[0-9A-Za-z_\-]{8,}\.[0-9A-Za-z_\-]{8,}"), "all"),
    ("bearer_token", re.compile(r"(?i)(\bbearer\s+)(?!\[REDACTED\])[0-9A-Za-z._\-~+/=]{12,}"), "keep1"),
    ("key_value_secret", re.compile(
        r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\s*[=:]\s*)"
        r"(?!\[REDACTED\])(\"[^\"]*\"|'[^']*'|[^\s&;,\"']+)"), "keep1"),
    # net user <name> <password> /add (Windows) — mật khẩu là đối số sau tên user
    ("net_user_password", re.compile(r"(?i)(\bnet1?(?:\.exe)?\"?\s+user\s+[^\s/]+\s+)(?!/|\*|\[REDACTED\])([^\s/]+)"), "keep1"),
    ("cli_password_flag", re.compile(r"(?i)((?:\s-p|\s--password|\s/p:|\s-password)\s*)(?!\[REDACTED\])([^\s\"']{3,})"), "keep1"),
    ("basic_auth_url", re.compile(r"(?i)(\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:)([^\s@/]+)(@)"), "keep1_3"),
]

# Tài khoản hệ thống / nhóm phổ biến — không phải dữ liệu cá nhân, giữ nguyên vì có giá trị điều tra.
WELL_KNOWN_ACCOUNTS = {
    "system", "nt authority\\system", "local service", "network service", "administrator", "administrators",
    "users", "guests", "guest", "domain users", "domain admins", "everyone", "authenticated users", "root",
    "nobody", "daemon", "www-data", "sshd", "unknown", "none", "null", "n/a", "-", "",
    "dwm-1", "umfd-0", "umfd-1", "defaultaccount", "wdagutilityaccount",
}


@dataclass
class DataPolicyReport:
    secrets_redacted: Dict[str, int] = field(default_factory=dict)
    users_pseudonymized: int = 0
    pseudonymization_enabled: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "secrets_redacted": dict(self.secrets_redacted),
            "secrets_redacted_total": sum(self.secrets_redacted.values()),
            "users_pseudonymized": self.users_pseudonymized,
            "pseudonymization_enabled": self.pseudonymization_enabled,
        }


def redact_secrets(text: str, report: Optional[DataPolicyReport] = None) -> str:
    if not text:
        return text
    out = str(text)
    for name, pat, mode in _SECRET_PATTERNS:
        def _sub(m: re.Match, _name: str = name, _mode: str = mode) -> str:
            if report is not None:
                report.secrets_redacted[_name] = report.secrets_redacted.get(_name, 0) + 1
            if _mode == "keep1":
                return f"{m.group(1)}{REDACTED}"
            if _mode == "keep1_3":
                return f"{m.group(1)}{REDACTED}{m.group(3)}"
            return REDACTED
        out = pat.sub(_sub, out)
    return out


def pseudonymization_enabled() -> bool:
    return os.getenv("SOAR_LLM_PSEUDONYMIZE_USERS", "").strip().lower() in {"1", "true", "yes", "on"}


class Pseudonymizer:
    """Ánh xạ nhất quán tên tài khoản người dùng -> user_N trong phạm vi một prompt."""

    def __init__(self) -> None:
        self.mapping: Dict[str, str] = {}

    @staticmethod
    def _bare(name: str) -> str:
        n = str(name or "").strip().strip('"')
        return n.split("\\")[-1] if "\\" in n else n

    def register(self, name: Any) -> None:
        bare = self._bare(str(name or ""))
        if not bare or bare.lower() in WELL_KNOWN_ACCOUNTS or str(name).lower() in WELL_KNOWN_ACCOUNTS:
            return
        if bare.endswith("$"):  # tài khoản máy
            return
        if bare.lower().startswith("s-1-"):  # SID — không phải tên người
            return
        if bare not in self.mapping:
            self.mapping[bare] = f"user_{len(self.mapping) + 1}"

    def apply(self, text: str) -> str:
        if not text or not self.mapping:
            return text
        out = str(text)
        for real in sorted(self.mapping, key=len, reverse=True):
            out = re.sub(rf"(?<![A-Za-z0-9_.-]){re.escape(real)}(?![A-Za-z0-9_-])", self.mapping[real], out, flags=re.IGNORECASE)
        return out


USER_FIELD_KEYS = {"user", "targetusername", "subjectusername", "srcuser", "dstuser", "username", "account", "membername"}


def _walk_users(obj: Any, pseudo: Pseudonymizer) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in USER_FIELD_KEYS and isinstance(v, str):
                pseudo.register(v)
            else:
                _walk_users(v, pseudo)
    elif isinstance(obj, list):
        for v in obj:
            _walk_users(v, pseudo)


def _transform(obj: Any, fn) -> Any:
    if isinstance(obj, dict):
        return {k: _transform(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_transform(v, fn) for v in obj]
    if isinstance(obj, str):
        return fn(obj)
    return obj


def apply_outbound_policy(payload: Any, *, pseudonymize: Optional[bool] = None) -> Tuple[Any, DataPolicyReport]:
    """Trả về (bản sao đã xử lý, báo cáo). ``payload`` có thể là dict/list/str."""
    report = DataPolicyReport(pseudonymization_enabled=pseudonymization_enabled() if pseudonymize is None else bool(pseudonymize))
    redacted = _transform(payload, lambda t: redact_secrets(t, report))
    if report.pseudonymization_enabled:
        pseudo = Pseudonymizer()
        _walk_users(redacted, pseudo)
        redacted = _transform(redacted, pseudo.apply)
        report.users_pseudonymized = len(pseudo.mapping)
    return redacted, report
