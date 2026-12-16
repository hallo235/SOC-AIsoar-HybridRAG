"""
tests/test_mission4n32_gemini_only_guard.py
Mission 4N.32 — chặn tái xuất hiện provider ngoài Gemini ở tầng phụ thuộc và import (AGENTS.md §2.1).
Trước 4N.32 requirements.txt vẫn khai báo openai>=1.50.0 và tiktoken dù không có code nào dùng.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN_PACKAGES = {"openai", "tiktoken", "langchain-openai", "langchain_openai", "anthropic"}
FORBIDDEN_IMPORT_ROOTS = {"openai", "tiktoken", "langchain_openai"}
SOURCE_DIRS = ("soar", "soc_dashboard", "soc_knowledge")
ROOT_MODULES = ("app.py", "soc_ui.py", "base_rag.py", "graph_rag.py", "ingest_log_chroma.py")


def _requirement_names(path: Path) -> set:
    names = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        names.add(re.split(r"[\s\[<>=!~;]", line, maxsplit=1)[0].lower())
    return names


def test_requirements_declare_no_non_gemini_llm_sdk():
    for name in ("requirements.txt", "requirements-dev.txt"):
        path = ROOT / name
        if path.exists():
            found = _requirement_names(path) & FORBIDDEN_PACKAGES
            assert not found, f"{name} khai báo SDK LLM bị cấm: {sorted(found)}"


def test_runtime_requirements_are_version_bounded():
    unbounded = []
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line and not line.startswith("-") and not re.search(r"(>=|==|~=)", line):
            unbounded.append(line)
    assert not unbounded, f"dependency không giới hạn version: {unbounded}"


def test_no_source_module_imports_forbidden_llm_sdk():
    files = [p for d in SOURCE_DIRS for p in (ROOT / d).rglob("*.py")]
    files += [ROOT / m for m in ROOT_MODULES if (ROOT / m).exists()]
    offenders = []
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                mods = [node.module]
            for mod in mods:
                if mod.split(".")[0] in FORBIDDEN_IMPORT_ROOTS:
                    offenders.append(f"{path.relative_to(ROOT)}:{getattr(node, 'lineno', 0)} import {mod}")
    assert not offenders, "\n".join(offenders)
