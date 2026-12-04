"""
SEC-05: the demo passwords that were published in login.html must not reappear in code, and helper scripts read demo
credentials from the environment. The guard stores only SHA-256 digests — never the values.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# SHA-256 of the 10 demo passwords removed from soc_dashboard/web/login.html on 2026-11-28 (values not stored).
PUBLISHED_DEMO_PASSWORD_SHA256 = {
    "01865d649aedeaad5cb14c9e386086ec5bcc1e8312fb9f302901aeb8c8ea627b",
    "3c2d67b400e7c74867fb577cb9f8abb8d47f60ac4fcda4a7fb1224dc0588fcd2",
    "43bc0d788d3833103055f97fc4e4767b0ef49664ca32b26b41d0e9b4688dba3b",
    "52dc28ab8e0e131b26455a57c5352a4c5691571d3e5285881a62d01db5933478",
    "627b4ec86e3278a7d8ca47247db0b1bf4559e60840d57656e6da99f015f2a6d9",
    "8586ccbc5f3611ad80437c3da0b93380dea709b24b3473defe9ac113811a7ca7",
    "c09f93120800d7f4c6b47c0ab94200eff1cc277df91bcab95e8d5bb7b6e0a0cf",
    "e967791dbfaa076c75dfbbe92573bc54a5ac885ece0b2867c628aa923e96d3d1",
    "ed91178c9efb56a874374627373f4bf484a2c0e441dbae8bca257c2940d6a800",
    "fc0dee950965a4dcccf81128316f6eec531cc1836b82db272601e7a57e6405a2",
}
SCANNED_DIRS = ("soar", "soc_dashboard", "scripts", "integrations", "deploy", "tests")
SCANNED_SUFFIXES = {".py", ".html", ".js", ".sh", ".bat", ".ps1", ".json", ".yml", ".yaml", ".env", ".example"}
_LITERAL = re.compile(r"[\"'`]([^\"'`\s]{6,64})[\"'`]|=\s*([^\s\"'`]{6,64})")


def _files():
    for d in SCANNED_DIRS:
        for p in (ROOT / d).rglob("*"):
            if p.is_file() and p.suffix.lower() in SCANNED_SUFFIXES and "__pycache__" not in p.parts:
                yield p
    for name in (".env.example", "README.md", "deploy_to_vm.bat", "quick_start.sh"):
        if (ROOT / name).is_file():
            yield ROOT / name


def test_published_demo_passwords_absent_from_code():
    hits = []
    for path in _files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in _LITERAL.finditer(text):
            token = m.group(1) or m.group(2)
            if hashlib.sha256(token.encode()).hexdigest() in PUBLISHED_DEMO_PASSWORD_SHA256:
                hits.append(str(path.relative_to(ROOT)))
    assert not hits, f"published demo password literal found in: {sorted(set(hits))}"


def test_login_page_has_no_credential_options():
    html = (ROOT / "soc_dashboard/web/login.html").read_text(encoding="utf-8")
    assert not re.search(r"<option[^>]+value=\"[^\"]*\|[^\"]+\"", html)
    assert "demo-accounts" not in html


def _helper():
    spec = importlib.util.spec_from_file_location("_demo_credentials", ROOT / "scripts/_demo_credentials.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_helper_prefers_per_account_variable(monkeypatch):
    h = _helper()
    monkeypatch.setenv("SOAR_DEMO_PASSWORD", "shared-dev-value")
    monkeypatch.setenv("SOAR_DEMO_PASSWORD_SOC_L1", "per-account-value")
    assert h.demo_password("soc_l1") == "per-account-value"
    assert h.demo_password("soc_l2") == "shared-dev-value"


def test_helper_missing_value_fails_closed_without_leaking(monkeypatch):
    h = _helper()
    monkeypatch.delenv("SOAR_DEMO_PASSWORD", raising=False)
    monkeypatch.delenv("SOAR_DEMO_PASSWORD_BREAKGLASS", raising=False)
    with pytest.raises(SystemExit) as e:
        h.demo_password("breakglass")
    assert "SOAR_DEMO_PASSWORD_BREAKGLASS" in str(e.value)
