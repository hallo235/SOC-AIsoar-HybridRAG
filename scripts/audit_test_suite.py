"""
scripts/audit_test_suite.py — Mission 4N.32: kiểm toán bộ test bằng phân tích tĩnh (AST), không chạy test.

Phát hiện:
  * DUPLICATE_BODY   : hai test có thân hàm giống hệt sau khi chuẩn hóa (bỏ docstring, tên biến cục bộ giữ nguyên).
  * NO_ASSERTION     : test không có assert / pytest.raises / pytest.fail / .assert_* (mock) / helper assert_*.
  * DOC_STRING_ONLY  : test chỉ đọc file .md và kiểm tra chuỗi — bảo vệ tài liệu, không bảo vệ hành vi.
  * UNCONDITIONAL_SKIP: pytest.skip / mark.skip không điều kiện.
  * CATEGORY         : phân loại theo nhóm (security, iam, rag, ai, queue, ...).

Đầu ra: JSON (mặc định stdout) để tài liệu kiểm toán trích dẫn số liệu tái lập được.
Cách chạy:  python scripts/audit_test_suite.py > docs/engineering/mission_4n32/evidence/07_test_suite_static_audit.json
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"

CATEGORY_RULES = [
    ("security", r"security|adversarial|zero_trust|shadow|injection|xss|csrf|ssrf|web_security|safety"),
    ("iam_rbac", r"iam|rbac|role|breakglass|four_eyes|auth|guard"),
    ("ai_agent", r"ai_|analyst|gemini|token_optimization|investigation_planner|llm"),
    ("hybrid_rag", r"rag|knowledge|grounding|evidence|retriev|graph"),
    ("queue_worker", r"queue|worker|crash_recovery|ingestion|durable|continuous"),
    ("database", r"postgres|database|persistence|provenance|consistency|staging_data|audit_integrity"),
    ("event_ingestion", r"adapter|wazuh|linux|replay|event|canonical|correlation|scenario"),
    ("api_dashboard", r"dashboard|frontend|ui_|workspace|endpoints_api|soc_l1|acceptance"),
    ("pipeline_e2e", r"e2e|end_to_end|pipeline|orchestrator|integration|simulation|full_system"),
    ("performance", r"stress|load|benchmark|performance"),
]


def categorize(path: Path, name: str) -> str:
    key = f"{path.stem}::{name}".lower()
    for cat, pattern in CATEGORY_RULES:
        if re.search(pattern, path.stem.lower()):
            return cat
    for cat, pattern in CATEGORY_RULES:
        if re.search(pattern, key):
            return cat
    return "unit_other"


def _strip_docstring(body):
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        return body[1:]
    return body


def _has_assertion(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")
            if name in {"raises", "fail", "warns", "deprecated_call"} or name.startswith("assert"):
                return True
            if isinstance(f, ast.Name) and f.id.startswith(("_assert", "check_", "_check", "verify", "_verify")):
                return True
        if isinstance(node, ast.With):
            for item in node.items:
                ce = item.context_expr
                if isinstance(ce, ast.Call) and isinstance(ce.func, ast.Attribute) and ce.func.attr in {"raises", "warns"}:
                    return True
    return False


def _reads_only_markdown(fn: ast.AST) -> bool:
    src = ast.unparse(fn)
    return bool(re.search(r"\.md[\"']", src)) and not re.search(
        r"TestClient|client\.|orchestrator|Store\(|process_|\.post\(|\.get\(f?[\"']/api", src)


def _unconditional_skip(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for deco in fn.decorator_list:
        src = ast.unparse(deco)
        if re.search(r"mark\.skip\b(?!if)", src):
            return True
    body = _strip_docstring(fn.body)
    return bool(body) and isinstance(body[0], ast.Expr) and "pytest.skip(" in ast.unparse(body[0])


def _is_fixture(fn: ast.AST) -> bool:
    return any("fixture" in ast.unparse(d) for d in getattr(fn, "decorator_list", []))


def iter_tests(tree: ast.Module):
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test") and not _is_fixture(node):
            yield None, node
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name.startswith("test"):
                    yield node.name, sub


def main() -> int:
    records = []
    by_hash = defaultdict(list)
    for path in sorted(TESTS.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for cls, fn in iter_tests(tree):
            body = _strip_docstring(fn.body)
            normalized = "\n".join(ast.unparse(stmt) for stmt in body)
            digest = hashlib.sha256(normalized.encode()).hexdigest()[:16]
            test_id = f"{path.relative_to(ROOT).as_posix()}::{cls + '::' if cls else ''}{fn.name}"
            parametrized = any("parametrize" in ast.unparse(d) for d in fn.decorator_list)
            rec = {
                "id": test_id,
                "file": path.name,
                "category": categorize(path, fn.name),
                "statements": len(body),
                "has_assertion": _has_assertion(fn),
                "doc_string_only": _reads_only_markdown(fn),
                "unconditional_skip": _unconditional_skip(fn),
                "parametrized": parametrized,
                "body_hash": digest,
            }
            records.append(rec)
            if len(body) >= 3:  # thân quá ngắn trùng nhau là bình thường (vd. 'assert x')
                by_hash[digest].append(test_id)

    duplicates = {h: ids for h, ids in by_hash.items() if len(ids) > 1}
    summary = {
        "test_functions": len(records),
        "files": len({r["file"] for r in records}),
        "by_category": {},
        "no_assertion": [r["id"] for r in records if not r["has_assertion"]],
        "doc_string_only": [r["id"] for r in records if r["doc_string_only"]],
        "unconditional_skip": [r["id"] for r in records if r["unconditional_skip"]],
        "duplicate_body_groups": list(duplicates.values()),
    }
    for r in records:
        summary["by_category"][r["category"]] = summary["by_category"].get(r["category"], 0) + 1
    json.dump({"summary": summary, "tests": records}, sys.stdout, ensure_ascii=False, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
