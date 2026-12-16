"""CLEAN-03 (owner 2026-12-08): TheHive compatibility layer removed; type-checker-clean helpers keep their behaviour."""

from __future__ import annotations

import ast
import pathlib
import re

from soar.typing_utils import dict_or, list_or

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE_DIRS = ("soar", "soc_dashboard", "soc_knowledge")


def test_no_thehive_left_in_source() -> None:
    """Cases are native SOC1 cases; no TheHive alias, field, action or readiness key may come back."""
    offenders = []
    for d in SOURCE_DIRS:
        for path in (ROOT / d).rglob("*.py"):
            if re.search(r"the_?hive", path.read_text(encoding="utf-8"), re.IGNORECASE):
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


def test_package_all_lists_exactly_the_lazy_exports() -> None:
    tree = ast.parse((ROOT / "soar" / "__init__.py").read_text(encoding="utf-8"))
    values = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in ("_EXPORTS", "__all__"):
                values[node.targets[0].id] = ast.literal_eval(node.value)
    assert sorted(values["__all__"]) == sorted(values["_EXPORTS"])
    import soar
    for name in soar.__all__:
        assert getattr(soar, name) is not None


def test_dict_or_and_list_or() -> None:
    payload = {"data": {"a": 1}, "groups": ["web"], "bad": "x"}
    assert dict_or(payload.get("data")) == {"a": 1}
    assert dict_or(payload.get("data")) is payload["data"]  # no copy: callers may mutate the nested dict
    assert dict_or(payload.get("bad")) == {}
    assert dict_or(payload.get("missing"), payload) is payload
    assert list_or(payload.get("groups")) == ["web"]
    assert list_or(payload.get("bad")) == []
    first, second = dict_or(None), dict_or(None)
    first["k"] = 1
    assert second == {}  # each call gets its own empty dict


def test_invisible_character_filter_is_written_with_escapes() -> None:
    src = (ROOT / "soar" / "prompts" / "templates.py").read_text(encoding="utf-8")
    assert not re.search("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]", src)
    from soar.prompts.templates import _INVISIBLE_RE
    assert _INVISIBLE_RE.search("a\u200bb") and _INVISIBLE_RE.search("\u202e") and not _INVISIBLE_RE.search("abc")


def test_dict_alert_reaches_the_live_graph_query(monkeypatch) -> None:
    """F-104: a dict alert used to raise AttributeError on `alert.process`; the try/except hid it, so live Neo4j was
    never queried for dict alerts and the answer silently came from the local fallback."""
    from soar.knowledge_retriever import Neo4jKnowledgeRetriever

    seen = {}

    def fake_live(self, technique_id, ip=None, process=None):
        seen.update(technique_id=technique_id, ip=ip, process=process)
        return ([{"id": technique_id, "title": "Exploit Public-Facing Application", "tactics": ["Initial Access"]}], [], [])

    monkeypatch.setattr(Neo4jKnowledgeRetriever, "_query_live_neo4j", fake_live)
    monkeypatch.setattr(Neo4jKnowledgeRetriever, "_scenario_evidence", lambda self: [])
    alert = {"attack_type": "sqli", "url_path": "/products?id=1 UNION SELECT 1", "src_ip": "198.51.100.7",
             "process": "httpd", "rule": {"description": "SQL injection attempt"}}
    res = Neo4jKnowledgeRetriever().retrieve_for_alert(alert, allow_live=True)
    assert seen.get("ip") == "198.51.100.7" and seen.get("process") == "httpd"
    assert res.source == "neo4j_graph"
