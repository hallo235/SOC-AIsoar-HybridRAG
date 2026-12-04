"""RAG-OPT-01: kênh tri thức BM25 (corpus, tokenizer, chỉ mục ngược, truy vấn) và quy tắc neo khi cấp phép MITRE.

Hermetic: chỉ đọc file trong repo (playbooks/, soar/knowledge_data/, data/evaluation/); không Gemini, Neo4j hay DB.
"""
import importlib.util
import math
from collections import Counter
from pathlib import Path

import pytest

from soar import hybrid_rag as hr
from soar.attack_classifier import classify_alert

ROOT = Path(__file__).resolve().parents[1]


def _chunk(cid, text, kclass="curated_knowledge", doc=None):
    return hr.CorpusChunk(chunk_id=cid, doc_id=doc or cid, title=cid, text=text, knowledge_class=kclass,
                          provenance={"chunk_id": cid, "doc_id": doc or cid})


def test_tokenizer_drops_stopwords_and_expands_technique_family():
    toks = hr._tokenize("The adversary may use T1059.003 via cmd.exe và của")
    assert "the" not in toks and "may" not in toks and "và" not in toks and "của" not in toks
    assert "t1059.003" in toks and "t1059" in toks and "cmd.exe" in toks


def _brute_force_scores(index, query):
    q = set(hr._tokenize(query))
    out = {}
    for i, d in enumerate(index.docs):
        s = 0.0
        for t in q:
            tf = d.get(t)
            if tf:
                denom = tf + index.k1 * (1 - index.b + index.b * index.lengths[i] / index.avgdl)
                s += index.idf[t] * tf * (index.k1 + 1) / denom
        if s > 0:
            out[index.chunks[i].chunk_id] = s
    return out


def test_inverted_index_matches_brute_force_bm25():
    idx = hr.BM25Index([_chunk("a", "powershell encoded command execution"),
                        _chunk("b", "sql injection union select"),
                        _chunk("c", "powershell download cradle bitsadmin powershell")])
    got = {c.chunk_id: s for c, s in idx.search("powershell bitsadmin", k=10)}
    want = _brute_force_scores(idx, "powershell bitsadmin")
    assert got.keys() == want.keys()
    assert all(math.isclose(got[k], want[k]) for k in got)
    assert [c.chunk_id for c, _ in idx.search("powershell bitsadmin", k=1)] == ["c"]
    assert idx.search("unrelated words", k=5) == []


def test_attack_reference_corpus_is_shipped_and_maps_previous_ids():
    chunks = hr.load_attack_reference_chunks()
    by_id = {c.chunk_id: c for c in chunks}
    assert len(chunks) >= 700
    t = by_id["attack:T1059.003"]
    assert "Windows Command Shell" in t.text and "T1059" in t.text and "Execution" in t.text
    assert t.knowledge_class == "curated_knowledge" and t.provenance["version"] == "20.1"
    assert t.provenance["license"] == "MITRE ATT&CK Terms of Use"
    revoked = by_id["attack:T1685.001"]  # thay cho T1562.002 (đã thu hồi trong v20)
    assert "T1562.002" in revoked.text and "T1562.002" in revoked.provenance["mitre"]
    # đường dẫn nằm trong soar/ -> đi kèm patch code-only (apply_patch.sh đóng gói soar/)
    assert hr.ATTACK_REFERENCE_PATH.relative_to(ROOT).parts[0] == "soar"


def test_lab_playbooks_are_indexed_with_catalog_mitre():
    chunks = {c.doc_id: c for c in hr.load_lab_playbook_chunks()}
    assert {"AD-001", "NET-001", "NET-002", "AD-002", "AD-003", "LAB-WAF-BLOCK"} <= set(chunks)
    assert "100301" in chunks["AD-001"].text and "T1110.003" in chunks["AD-001"].text
    assert chunks["NET-001"].provenance["mitre"] == ["T1046"]


def test_build_knowledge_index_contains_every_source_and_dedupes(monkeypatch):
    monkeypatch.setattr(hr, "load_chroma_chunks", lambda: [_chunk("chroma-dup", "WAF dup text"),
                                                           _chunk("chroma-dup2", "waf   DUP text")])
    idx = hr.build_knowledge_index(include_governed=False)
    ids = [c.chunk_id for c in idx.chunks]
    assert any(i.startswith("WAF-001#") for i in ids) and "AD-001#playbook" in ids and "attack:T1190" in ids
    assert ids.count("chroma-dup") + ids.count("chroma-dup2") == 1, "chunk trùng nội dung chuẩn hoá chỉ giữ một"


def test_query_reads_dict_alerts_and_does_not_mark_mitre_alerts_benign():
    alert = {"rule_id": "100304", "rule_level": "10", "description": "Registry run key persistence via reg.exe",
             "process": "C:\\Windows\\System32\\reg.exe", "command_line": "reg add HKCU\\...\\Run",
             "raw_event": {"rule": {"groups": ["persistence", "endpoint"], "mitre": {"id": ["T1547.001"]}}}}
    cls = classify_alert(alert)
    qclass, query = hr.classify_retrieval_query(alert, cls)
    assert qclass != hr.QueryClass.BENIGN_DISPOSITION
    assert "Registry run key" in query and "reg.exe" in query and "persistence" in query
    low = {"rule_id": "1", "rule_level": 3, "description": "routine thing"}
    assert hr.classify_retrieval_query(low, classify_alert(low))[0] == hr.QueryClass.BENIGN_DISPOSITION


def test_unclassified_alert_uses_stricter_threshold(monkeypatch):
    seen = {}

    def fake(query, **kw):
        seen.update(kw, query=query)
        return hr.RetrieverReport("vector_rag", "NOT_FOUND", query=query), []

    monkeypatch.setattr(hr, "retrieve_vector_evidence", fake)
    alert = {"rule_id": "1", "rule_level": 7, "description": "Something odd happened on the host"}
    hr.HybridRAGRetriever(index=hr.BM25Index([])).retrieve(alert)
    assert seen["min_score"] == hr.LEXICAL_MIN_SCORE_UNCLASSIFIED > hr.LEXICAL_MIN_SCORE
    assert "Something odd" in seen["query"]


def _vec(eid, mitre, kclass="curated_knowledge"):
    return hr.EvidenceItem(evidence_id=eid, origin="vector_lexical", knowledge_class=kclass, title=eid,
                           content=f"content {eid} " + " ".join(mitre), relevance=1.0, provenance={},
                           entities={"mitre": mitre, "waf_playbook": []})


def test_retrieved_chunk_only_licenses_anchored_ids_or_their_parent():
    cls = classify_alert({"rule_id": "1", "rule_level": 10, "description": "x",
                          "raw_event": {"rule": {"mitre": {"id": ["T1059.003"]}}}})
    assert "T1059.003" in [t.upper() for t in cls.alert_mitre_ids]
    rep = hr.RetrieverReport("vector_rag", "SUCCESS")
    res = hr.fuse_evidence(cls, [(rep, [_vec("v1", ["T1059", "T1059.001", "T1059.003"]),
                                        _vec("v2", ["T1197"])])])
    assert "T1059.003" in res.supported_mitre_ids and "T1059" in res.supported_mitre_ids
    assert "T1059.001" not in res.supported_mitre_ids, "không cấp phép sub-technique anh em"
    assert "T1197" not in res.supported_mitre_ids, "không cấp phép kỹ thuật alert không chỉ ra"
    # Ngữ cảnh vẫn được giữ làm bằng chứng tham khảo.
    assert {e.evidence_id for e in res.evidence} >= {"v1", "v2"}


def test_unanchored_alert_gets_no_mitre_from_retrieval():
    cls = classify_alert({"rule_id": "1", "rule_level": 10, "description": "nothing known"})
    res = hr.fuse_evidence(cls, [(hr.RetrieverReport("vector_rag", "SUCCESS"), [_vec("v", ["T1110"])])])
    assert res.supported_mitre_ids == []


# ------------------------------------------------------------------ cổng chất lượng trên partition TEST (holdout)
@pytest.fixture(scope="module")
def knowledge_eval():
    spec = importlib.util.spec_from_file_location("ekc", ROOT / "scripts" / "evaluate_knowledge_context.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    idx = mod.build_index("current")
    return {"normal": mod.evaluate(idx, label_blind=False), "blind": mod.evaluate(idx, label_blind=True)}


def test_knowledge_channel_quality_gate_on_test_partitions(knowledge_eval):
    # Ngưỡng = số đo RAG-OPT-01 (2026-12-04) trừ biên nhỏ; baseline trước tối ưu: hit@5 0.29 / 0.30, blind 0.17 / 0.30.
    n, b = knowledge_eval["normal"], knowledge_eval["blind"]
    assert n["independent:test"]["ctx_hit@5"] >= 0.95 and n["independent:test"]["ctx_hit@1"] >= 0.9
    assert n["real_lab:test"]["ctx_hit@5"] >= 0.95
    assert b["independent:test"]["ctx_hit@5"] >= 0.45
    assert b["real_lab:test"]["ctx_hit@5"] >= 0.3
    # alert lành tính không bị "gợi ý" kỹ thuật ATT&CK suy đoán
    assert n["independent:test"]["negatives_technique_context_rate"] <= 0.1
    for rep in (n, b):
        for key, m in rep.items():
            assert m["unsupported_auth_rate"] == 0.0, (key, m["unsupported_auth_examples"])


def _attack_index():
    return hr.BM25Index([c for c in hr.load_attack_reference_chunks()
                         if c.chunk_id in {"attack:T1218", "attack:T1218.005", "attack:T1218.001", "attack:T1609"}])


def test_attack_chunks_need_an_anchor_and_skip_siblings():
    idx = _attack_index()
    q = "mshta signed binary proxy execution container administration command docker"
    _r, none = hr.retrieve_vector_evidence(q, index=idx, k=5, min_score=0.0, reference_families=[])
    assert none == [], "không neo -> không có chunk kỹ thuật ATT&CK"
    _r, items = hr.retrieve_vector_evidence(q, index=idx, k=5, min_score=0.0, reference_families=["T1218.005"])
    got = {i.evidence_id for i in items}
    assert got == {"vec-attack:T1218.005", "vec-attack:T1218"}, got  # đúng mã + cha; không T1218.001, không T1609
    assert all(i.entities["mitre"] == [i.evidence_id.split(":")[1]] for i in items), "chunk chỉ mang mã của chính nó"
    _r, items = hr.retrieve_vector_evidence(q, index=idx, k=5, min_score=0.0, reference_families=["T1218"])
    assert {"vec-attack:T1218.005", "vec-attack:T1218.001"} <= {i.evidence_id for i in items}, "neo là cha -> các con"


def test_gather_is_the_path_used_by_retrieve():
    r = hr.HybridRAGRetriever(index=hr.build_knowledge_index(include_governed=False))
    alert = {"rule_id": "100322", "rule_level": "10", "description": "MSHTA executing remote HTML application",
             "process": r"C:\Windows\System32\mshta.exe",
             "raw_event": {"rule": {"groups": ["execution"], "mitre": {"id": ["T1218.005"]}}}}
    cls, groups = r.gather(alert)
    assert [g[0].name for g in groups] == ["log_evidence", "vector_rag", "graph_rag"]
    vec_ids = [i.evidence_id for i in groups[1][1]]
    assert "vec-attack:T1218.005" in vec_ids
    res = r.retrieve(alert)
    assert "T1218.005" in res.supported_mitre_ids
