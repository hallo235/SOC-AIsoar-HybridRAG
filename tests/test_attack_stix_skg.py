"""SKG nạp từ ATT&CK STIX (scripts/ingest_attack_stix.py) và cách retriever đọc nó. Hermetic: không có Neo4j thật."""
from typing import Any
import importlib.util
import json
from pathlib import Path

import pytest

from soar import knowledge_retriever as kr

ROOT = Path(__file__).resolve().parents[1]


def _load_ingest_module():
    spec = importlib.util.spec_from_file_location("ingest_attack_stix", ROOT / "scripts" / "ingest_attack_stix.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ref(eid, kind):
    return [{"source_name": "mitre-attack", "external_id": eid, "url": f"https://attack.mitre.org/{kind}/{eid}"}]


def _bundle():
    return {"type": "bundle", "objects": [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "99.0"},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--exec", "name": "Execution", "x_mitre_shortname": "execution",
         "external_references": _ref("TA0002", "tactics")},
        {"type": "attack-pattern", "id": "attack-pattern--cmd", "name": "Command and Scripting Interpreter",
         "description": "Adversaries may abuse [interpreters](https://example.org/x) to run <code>cmd</code>."
                        "(Citation: Vendor 2020) More text.",
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
         "x_mitre_platforms": ["Windows"], "external_references": _ref("T1059", "techniques")},
        {"type": "attack-pattern", "id": "attack-pattern--ps", "name": "PowerShell", "description": "PS.",
         "x_mitre_is_subtechnique": True,
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
         "external_references": _ref("T1059.001", "techniques")},
        {"type": "attack-pattern", "id": "attack-pattern--old", "name": "Old", "revoked": True,
         "external_references": _ref("T1086", "techniques")},
        {"type": "course-of-action", "id": "course-of-action--m", "name": "Execution Prevention",
         "description": "Block.", "external_references": _ref("M1038", "mitigations")},
        {"type": "course-of-action", "id": "course-of-action--dead", "name": "Dead", "x_mitre_deprecated": True,
         "external_references": _ref("T1059", "mitigations")},
        {"type": "intrusion-set", "id": "intrusion-set--g", "name": "APT-X", "aliases": ["APT-X", "Y"],
         "external_references": _ref("G0001", "groups")},
        {"type": "malware", "id": "malware--s", "name": "BadWare", "external_references": _ref("S0001", "software")},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "subtechnique-of",
         "source_ref": "attack-pattern--ps", "target_ref": "attack-pattern--cmd"},
        {"type": "relationship", "id": "relationship--2", "relationship_type": "mitigates",
         "source_ref": "course-of-action--m", "target_ref": "attack-pattern--ps"},
        {"type": "relationship", "id": "relationship--3", "relationship_type": "mitigates",
         "source_ref": "course-of-action--dead", "target_ref": "attack-pattern--ps"},
        {"type": "relationship", "id": "relationship--4", "relationship_type": "uses",
         "source_ref": "intrusion-set--g", "target_ref": "attack-pattern--ps"},
        {"type": "relationship", "id": "relationship--5", "relationship_type": "uses",
         "source_ref": "intrusion-set--g", "target_ref": "malware--s"},
        {"type": "relationship", "id": "relationship--6", "relationship_type": "uses",
         "source_ref": "malware--s", "target_ref": "attack-pattern--cmd"},
        {"type": "relationship", "id": "relationship--7", "relationship_type": "revoked-by",
         "source_ref": "attack-pattern--old", "target_ref": "attack-pattern--ps"},
        {"type": "relationship", "id": "relationship--8", "relationship_type": "uses", "revoked": True,
         "source_ref": "intrusion-set--g", "target_ref": "attack-pattern--cmd"},
    ]}


def test_parse_attack_stix_maps_objects_relations_and_provenance():
    mod = _load_ingest_module()
    d = mod.parse_attack_stix(_bundle())
    assert d["version"] == "99.0"
    assert [t["id"] for t in d["tactics"]] == ["TA0002"] and d["tactics"][0]["name_vi"] == "Thực thi"
    tech = {t["id"]: t for t in d["techniques"]}
    assert set(tech) == {"T1059", "T1059.001"}, "revoked technique không được tạo node mới"
    assert tech["T1059.001"]["is_subtechnique"] is True
    assert all(t["source"] == "MITRE ATT&CK Enterprise v99.0 (STIX)" and t["stix_id"] for t in d["techniques"])
    assert {"technique": "T1059.001", "tactic": "TA0002"} in d["has_tactic"]
    assert d["subtechnique_of"] == [{"src": "T1059.001", "dst": "T1059"}]
    assert d["mitigates"] == [{"src": "M1038", "dst": "T1059.001"}], "quan hệ từ mitigation deprecated bị bỏ"
    assert d["group_uses_tech"] == [{"src": "G0001", "dst": "T1059.001"}], "quan hệ revoked bị bỏ"
    assert d["group_uses_sw"] == [{"src": "G0001", "dst": "S0001"}]
    assert d["sw_uses_tech"] == [{"src": "S0001", "dst": "T1059"}]
    assert d["dead_techniques"] == [{"id": "T1086", "status": "revoked", "name": "Old", "stix_id": "attack-pattern--old",
                                     "revoked_by": "T1059.001",
                                     "title": "Old (ATT&CK đã thu hồi, thay bằng T1059.001)"}]


def test_clean_description_strips_citations_links_and_truncates():
    mod = _load_ingest_module()
    d = mod.parse_attack_stix(_bundle())
    desc = next(t for t in d["techniques"] if t["id"] == "T1059")["description"]
    assert desc == "Adversaries may abuse interpreters to run cmd. More text."
    long = mod.clean_description("word " * 400, 50)
    assert len(long) <= 52 and long.endswith("…")
    assert mod.clean_description(None, 10) == ""


def test_dry_run_never_connects(tmp_path, monkeypatch, capsys):
    mod = _load_ingest_module()
    p = tmp_path / "b.json"
    p.write_text(json.dumps(_bundle()), encoding="utf-8")
    monkeypatch.setitem(__import__("sys").modules, "neo4j", None)  # mọi import neo4j sẽ lỗi
    assert mod.main([str(p)]) == 0
    assert "DRY-RUN" in capsys.readouterr().out
    assert mod.main([str(p), "--apply"]) == 2, "--apply thiếu --confirm-live-neo4j phải bị từ chối"
    assert mod.main([str(p), "--expect-sha256", "00"]) == 2


class _Rec(dict):
    pass


class _FakeSession:
    def __init__(self, sink, rows):
        self.sink, self.rows = sink, rows

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, query, **params):
        self.sink.append((getattr(query, "text", query), params))
        return iter(self.rows if "MATCH (t:Technique)\n" in getattr(query, "text", query) else [])


class _FakeDriver:
    def __init__(self, rows):
        self.queries, self.rows, self.modes = [], rows, []

    def session(self, **kw):
        self.modes.append(kw.get("default_access_mode"))
        return _FakeSession(self.queries, self.rows)


def test_live_query_exact_or_parent_only_ordered_and_read_only():
    rows = [_Rec(id="T1059.001", title="PowerShell", description="Adversaries may abuse PowerShell.",
                 tactics=["Execution"], tools=[], mitigations=["M1038 Execution Prevention", None])]
    r = kr.Neo4jKnowledgeRetriever(uri="neo4j://x", user="u", password="p")
    r._driver = _FakeDriver(rows)  # Any-typed slot: the fake records queries and access modes
    techs, _ip, _tools = r._query_live_neo4j("T1059.001")
    text, params = r._driver.queries[0]
    assert "STARTS WITH" not in text, "không kéo sub-technique anh em không được alert chỉ ra"
    assert "t.id = $tech_prefix" in text and "ORDER BY CASE WHEN t.id = $tech_id" in text
    assert params["tech_id"] == "T1059.001" and params["tech_prefix"] == "T1059"
    assert params["mitigation_limit"] == kr.MITIGATION_EVIDENCE_LIMIT
    assert set(r._driver.modes) == {"READ"}
    assert techs[0]["title"] == "PowerShell" and techs[0]["mitigations"] == ["M1038 Execution Prevention"]


def test_technique_detail_once_per_technique_in_evidence(monkeypatch):
    r = kr.Neo4jKnowledgeRetriever(uri="neo4j://x", user="u", password="p")
    tech = {"id": "T1059.001", "title": "PowerShell", "description": "Adversaries may abuse PowerShell.",
            "mitigations": ["M1038 Execution Prevention"], "tactics": ["Execution", "Defense Evasion"], "tools": []}

    def fake_query(tid, ip=None, process=None):
        r._last_scenarios = []
        return [tech], [], []

    monkeypatch.setattr(r, "_query_live_neo4j", fake_query)

    class _A:
        rule_id = "92004"
    kb = r._retrieve_by_alert_mitre(_A(), ["T1059.001"], 0.0)
    descs = [e.description for e in kb.evidence]
    assert len(descs) == 2
    assert "PowerShell" in descs[0] and "M1038 Execution Prevention" in descs[0]
    assert "Mô tả ATT&CK" not in descs[1] and "không có mô tả" not in descs[1]
    assert "Biện pháp" not in kr._technique_detail({"description": ""}) and kr._technique_detail({}) == ""


@pytest.mark.parametrize("n", [kr.TECHNIQUE_DESCRIPTION_CHARS + 200])
def test_technique_detail_truncates(n):
    out = kr._technique_detail({"description": "x " * n})
    assert len(out) < kr.TECHNIQUE_DESCRIPTION_CHARS + 40 and out.rstrip().endswith("…")


def test_ingest_prunes_stale_tactics_once_with_full_valid_set():
    mod = _load_ingest_module()
    d = mod.parse_attack_stix(_bundle())
    keys = [k for k, _ in mod.WRITES]
    assert keys.index("prune_stale_tactics") > keys.index("has_tactic")
    calls = []

    class _Counters:
        relationships_deleted = 0

    class _Summary:
        counters = _Counters()

    class _Tx:
        def run(self, q, batch):
            calls.append((q, batch))

            class _R:
                def consume(self):
                    return _Summary()
            return _R()

    class _Sess:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, q):
            class _R:
                def consume(self):
                    return None
            return _R()

        def execute_write(self, fn):
            return fn(_Tx())

    class _Drv:
        def session(self, **kw):
            return _Sess()

    out = mod.ingest(_Drv(), None, d, batch_size=1)
    prune = [b for q, b in calls if "DELETE r" in q]
    assert prune == [d["has_tactic"]], "prune chạy đúng 1 lần với toàn bộ cạnh hợp lệ, không chia lô"
    assert "attack_status: 'active'" in next(q for q, _ in calls if "DELETE r" in q)
    assert out["prune_stale_tactics"] == 0


# --------------------------------------------------------------------- soar/neo4j_tls.py: không bao giờ bỏ xác minh
class _FakeNeoDriver:
    def __init__(self, uri, kwargs, fail):
        self.uri, self.kwargs, self.fail, self.closed = uri, kwargs, fail, False

    def verify_connectivity(self):
        if self.fail:
            raise self.fail

    def close(self):
        self.closed = True


def _patch_driver(monkeypatch, first_error):
    import neo4j
    created = []

    def fake_driver(uri, **kwargs):
        d = _FakeNeoDriver(uri, kwargs, first_error if not created else None)
        created.append(d)
        return d

    monkeypatch.setattr(neo4j.GraphDatabase, "driver", staticmethod(fake_driver))
    return created


def test_neo4j_tls_cert_error_retries_with_certifi_still_verified(monkeypatch):
    from soar import neo4j_tls
    err = RuntimeError("ServiceUnavailable")
    err.__cause__ = OSError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate in certificate chain")
    created = _patch_driver(monkeypatch, err)
    d: Any = neo4j_tls.open_verified_driver("neo4j+s://db.example:7687", "u", "p", connection_timeout=5)
    assert len(created) == 2 and created[0].closed
    assert d.uri == "neo4j://db.example:7687" and d.kwargs["encrypted"] is True
    assert type(d.kwargs["trusted_certificates"]).__name__ == "TrustCustomCAs"
    assert d.kwargs["connection_timeout"] == 5
    assert all("ssc" not in c.uri for c in created)


def test_neo4j_tls_non_cert_error_keeps_original_and_ssc_rejected(monkeypatch):
    from soar import neo4j_tls
    created = _patch_driver(monkeypatch, RuntimeError("authentication failure"))
    d: Any = neo4j_tls.open_verified_driver("neo4j+s://db.example:7687", "u", "p")
    assert len(created) == 1 and d.uri == "neo4j+s://db.example:7687"
    with pytest.raises(neo4j_tls.InsecureNeo4jUriError):
        neo4j_tls.open_verified_driver("neo4j+ssc://db.example:7687", "u", "p")


def test_no_ssc_downgrade_left_in_runtime_code():
    for rel in ("soar/knowledge_retriever.py", "soar/entity_extractor.py"):
        src = (ROOT / rel).read_text(encoding="utf-8")
        assert 'replace("neo4j+s://", "neo4j+ssc://")' not in src, rel
        assert "open_verified_driver" in src, rel


def test_attack_v20_tactic_names_map_to_kill_chain_order():
    from soar.incident_correlation import normalize_tactic
    assert normalize_tactic("Stealth") == "Defense Evasion"
    assert normalize_tactic("Defense Impairment") == "Defense Evasion"
    assert normalize_tactic("Defense Evasion") == "Defense Evasion"
