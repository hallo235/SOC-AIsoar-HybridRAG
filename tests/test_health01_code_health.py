"""
HEALTH-01 (2026-12-07): regressions for the confirmed defects of the repository-wide code-health audit
(docs/audit/FULL_CODE_HEALTH_AUDIT.md). Hermetic: no Gemini, Chroma or network access (conftest blocks it; the
Chroma directory is the session's non-existent CHROMA_DB_DIR or a tmp_path).
"""
from __future__ import annotations

import importlib
import json
import os
import re
import typing
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


# ── playbook engine: dict alerts are really normalised (source= was missing -> TypeError swallowed) ───────────────

def _wazuh_dict() -> dict[str, Any]:
    return {
        "id": "health01-1", "timestamp": "2026-12-07T09:29:41.389Z", "source": "wazuh",
        "rule": {"id": "31103", "level": 10, "description": "SQL injection attempt", "groups": ["web", "attack"]},
        "agent": {"id": "001", "name": "web01"}, "data": {"srcip": "198.51.100.66", "url": "/q?id=1' OR '1'='1"},
    }


@pytest.mark.parametrize("entry", ["select", "run"])
def test_playbook_engine_normalises_dict_alerts_with_a_source(monkeypatch: pytest.MonkeyPatch, entry: str) -> None:
    from soar.playbook_engine import PlaybookEngine
    from soar.schemas import NormalizedAlert

    original = NormalizedAlert.from_raw_alert
    outcomes: list[tuple[str, Any, dict[str, Any]]] = []

    def spy(raw: dict[str, Any], **kwargs: Any) -> NormalizedAlert:
        try:
            result = original(raw, **kwargs)
        except Exception as exc:  # recorded, then re-raised so the engine's own fallback still applies
            outcomes.append(("error", type(exc).__name__, kwargs))
            raise
        outcomes.append(("ok", result, kwargs))
        return result

    monkeypatch.setattr(NormalizedAlert, "from_raw_alert", spy)
    engine = PlaybookEngine()
    if entry == "select":
        engine.select_playbook(_wazuh_dict())
    else:
        engine.run(_wazuh_dict())
    assert outcomes, "the dict path must try NormalizedAlert.from_raw_alert"
    assert all(o[0] == "ok" for o in outcomes), outcomes  # before HEALTH-01: TypeError (missing 'source')
    assert all(o[2]["source"] == "wazuh" for o in outcomes)
    assert isinstance(outcomes[0][1], NormalizedAlert)


def test_playbook_engine_dict_without_source_is_labelled_unknown_not_live(monkeypatch: pytest.MonkeyPatch) -> None:
    from soar.playbook_engine import PlaybookEngine
    from soar.schemas import NormalizedAlert

    seen: list[dict[str, Any]] = []
    original = NormalizedAlert.from_raw_alert

    def spy(raw: dict[str, Any], **kwargs: Any) -> NormalizedAlert:
        seen.append(kwargs)
        return original(raw, **kwargs)

    monkeypatch.setattr(NormalizedAlert, "from_raw_alert", spy)
    alert = _wazuh_dict()
    alert.pop("source")
    PlaybookEngine().select_playbook(alert)
    assert seen and seen[0]["source"] == "unknown"
    assert "source_mode" not in seen[0] and "is_mock" not in seen[0]  # provenance is not invented here


# ── base_rag.py ───────────────────────────────────────────────────────────────────────────────────────────────

def test_base_rag_imports_without_an_api_key_and_reports_the_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import base_rag

    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(base_rag, "_llm", None)
    answer, docs = base_rag.query_base_rag("powershell.exe làm gì?")
    assert answer.startswith("[LỖI BASE RAG]")  # same contract as any other Base RAG failure; no exception
    assert docs == []


def test_base_rag_uses_the_isolated_chroma_dir() -> None:
    import base_rag

    assert base_rag.DB_DIR == os.environ["CHROMA_DB_DIR"]
    assert not Path(base_rag.DB_DIR).exists()
    assert getattr(base_rag, "_query_chroma")("x") == ("", [])


def test_base_rag_chroma_failure_is_not_fed_to_the_prompt_as_knowledge(monkeypatch: pytest.MonkeyPatch,
                                                                     tmp_path: Path) -> None:
    import base_rag

    class _Boom:
        def __init__(self, *a: Any, **k: Any) -> None:
            raise RuntimeError("collection dimension mismatch")

    monkeypatch.setattr(base_rag, "DB_DIR", str(tmp_path))
    monkeypatch.setattr(base_rag, "Chroma", _Boom)
    monkeypatch.setattr(base_rag, "get_embeddings", lambda: object())
    assert getattr(base_rag, "_query_chroma")("x") == ("", [])


def test_base_rag_json_reader_skips_bad_records_instead_of_aborting(tmp_path: Path) -> None:
    import base_rag

    lines = [
        json.dumps({"EventID": 5156, "Hostname": "h1", "Application": None, "Direction": "%%14593",
                    "SourceAddress": "192.0.2.1", "DestAddress": "192.0.2.2", "DestPort": 443}),
        json.dumps([1, 2, 3]),
        "not json",
        json.dumps({"EventID": 5158, "Hostname": "h2", "Application": "\\device\\x\\powershell.exe",
                    "SourceAddress": "0.0.0.0", "SourcePort": 4444}),
    ]
    f = tmp_path / "events.json"
    f.write_text("\n".join(lines), encoding="utf-8")
    out: str = getattr(base_rag, "_read_json_events")(str(f))
    assert out.startswith("Tổng số sự kiện đọc được: 2")
    assert "Process=?(PID=?)" in out and "Process=powershell.exe" in out


# ── dependencies and annotations ──────────────────────────────────────────────────────────────────────────────

def test_every_langchain_chroma_import_is_a_declared_dependency() -> None:
    users = [p for p in ("app.py", "base_rag.py", "graph_rag.py", "ingest_log_chroma.py", "scripts/ingest_knowledge.py")
             if "langchain_chroma" in (ROOT / p).read_text(encoding="utf-8")]
    assert users
    reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert re.search(r"^langchain-chroma>=1\.1\.0,<2\s*$", reqs, re.M)


@pytest.mark.parametrize("module,qualname", [
    ("soar.knowledge_taxonomy", "KnowledgeCatalog.check_hard_negative"),
    ("soc_dashboard.iam_guard", "require_permission"),
    ("soc_dashboard.iam_guard", "authorize_request"),
])
def test_annotations_resolve(module: str, qualname: str) -> None:
    """`from __future__ import annotations` kept Tuple/Any undefined names latent; get_type_hints evaluates them."""
    obj: Any = importlib.import_module(module)
    for part in qualname.split("."):
        obj = getattr(obj, part)
    typing.get_type_hints(obj)
