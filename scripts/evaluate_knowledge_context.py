"""Đánh giá KÊNH TRI THỨC của Hybrid RAG (BM25 trên corpus cục bộ = đường duy nhất chạy được trên VM) — RAG-OPT-01.

Khác ``evaluate_rag_holdout_4n32.py`` (đo xếp hạng mã MITRE, phần lớn do log/static mapping quyết định), script này
đo NGỮ CẢNH tri thức mà retriever trả về cho analyst/LLM:

  ctx_hit@K        mẫu có >= 1 chunk liên quan trong top-K
  ctx_precision@5  tỉ lệ chunk liên quan trong các chunk trả về (top-5)
  ctx_mrr          1 / hạng chunk liên quan đầu tiên
  returned_rate    tỉ lệ mẫu có trả về ngữ cảnh
  unsupported_auth tỉ lệ mẫu mà một chunk TRUY XUẤT (vector/BM25) làm Hybrid RAG cấp phép (supported_mitre_ids) một họ
                   kỹ thuật không có neo — không thuộc nhãn kỳ vọng, MITRE của alert, hay bằng chứng log/mapping/graph
                   (an toàn grounding: càng thấp càng tốt)
  negatives_technique_context_rate  tỉ lệ alert BENIGN/INSUFFICIENT nhận chunk truy xuất mang mã kỹ thuật (nhiễu)
  latency_ms       p50 / p95 cho một lần truy xuất (baseline: chỉ kênh tri thức; current: gather đủ 3 kênh)

"Liên quan" = tài liệu (doc_id) của chunk nói tới cùng HỌ kỹ thuật (T1059.003 ~ T1059) với nhãn kỳ vọng. Nhãn chỉ dùng
để CHẤM; truy vấn được dựng từ alert (``build_retrieval_query``). Chế độ ``--label-blind`` xoá thêm mọi trường MITRE
do SIEM gắn trong alert. Offline hoàn toàn: không Gemini, không Neo4j, không DB (corpus dựng không có governed release).

    python scripts/evaluate_knowledge_context.py --out data/evaluation/knowledge_context_eval.json
"""
from __future__ import annotations

import io
import argparse
import ast
import inspect
import json
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

INDEPENDENT = ROOT / "data" / "evaluation" / "independent_dataset_v1.jsonl"
REAL = ROOT / "data" / "evaluation" / "real_alert_dataset_4n33.jsonl"
K_VALUES = (1, 3, 5)
_MITRE_KEYS = {"mitre", "mitre_id", "mitre_ids", "mitre_technique", "mitre_techniques", "technique_id",
               "technique_ids", "techniques"}


def _family(t: str) -> str:
    return str(t).split(".")[0].upper()


def _as_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, str):
        try:
            v = ast.literal_eval(v)
        except Exception:
            return [v] if v else []
    return [str(x) for x in v] if isinstance(v, (list, tuple)) else []


def strip_mitre(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: strip_mitre(v) for k, v in obj.items() if str(k).lower() not in _MITRE_KEYS}
    if isinstance(obj, list):
        return [strip_mitre(v) for v in obj]
    return obj


def load_samples() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for line in INDEPENDENT.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        alert = r["alert"]
        if isinstance(alert, str):
            alert = ast.literal_eval(alert)
        out.append({"dataset": "independent", "partition": r["partition"], "id": r["sample_id"],
                    "label": str(r.get("label")).upper(), "expected": _as_list(r.get("expected_mitre_techniques")),
                    "alert": alert})
    for line in REAL.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        gt = str(r.get("ground_truth") or "").upper()
        # Nhãn kỹ thuật của alert lab thật = MITRE do rule Wazuh gắn (telemetry); chỉ chấm mẫu TRUE_POSITIVE.
        expected = _as_list(r.get("rule_mitre_ids")) if gt == "TRUE_POSITIVE" else []
        out.append({"dataset": "real_lab", "partition": r.get("evaluation_split"), "id": str(r.get("alert_id")),
                    "label": gt, "expected": expected, "alert": r["raw_alert"]})
    return out


def _doc_families(index) -> Dict[str, set]:
    from soar.hybrid_rag import _entities_from_text
    fam: Dict[str, set] = {}
    for c in index.chunks:
        s = fam.setdefault(c.doc_id, set())
        s.update(_family(t) for t in _entities_from_text(c.text)["mitre"])
        s.update(_family(t) for t in (c.provenance.get("mitre") or []))
    return fam


def _alert_own_mitre(alert: Any) -> List[str]:
    from soar.attack_classifier import extract_alert_mitre_ids
    try:
        return list(extract_alert_mitre_ids(alert))
    except Exception:
        return []


TUNE_SPLITS = {"dev", "val", "development", "validation"}


def _split(partition: Any) -> str:
    return "tune" if str(partition) in TUNE_SPLITS else "test"


def evaluate(index, *, label_blind: bool, variant: str = "current") -> Dict[str, Any]:
    from soar.attack_classifier import classify_alert
    from soar.hybrid_rag import HybridRAGRetriever, build_retrieval_query, retrieve_vector_evidence

    doc_fam = _doc_families(index)
    chunk_doc = {c.chunk_id: c.doc_id for c in index.chunks}
    retriever = HybridRAGRetriever(index=index)
    groups: Dict[str, Dict[str, list]] = {}
    for s in load_samples():
        alert = strip_mitre(s["alert"]) if label_blind else s["alert"]
        if variant == "baseline":  # hành vi trước RAG-OPT-01: alert chưa phân loại không được tra ngữ cảnh
            cls = classify_alert(alert)
            has_basis = cls.is_known or bool(cls.alert_mitre_ids)
            query = build_retrieval_query(alert, cls) if has_basis else ""
            t0 = time.perf_counter()
            kwargs: Dict[str, Any] = {"min_score": 1.5} if "min_score" in inspect.signature(retrieve_vector_evidence).parameters else {}
            _rep, items = retrieve_vector_evidence(query, index=index, k=max(K_VALUES), **kwargs)
            lat = (time.perf_counter() - t0) * 1000.0
        else:  # đúng đường của pipeline: HybridRAGRetriever.gather (neo, ngưỡng, lọc ATT&CK theo neo)
            t0 = time.perf_counter()
            _cls, groups3 = retriever.gather(alert)
            lat = (time.perf_counter() - t0) * 1000.0
            items = groups3[1][1]
        exp_f = {_family(t) for t in s["expected"]}
        rel = []
        for it in items:
            cid = str(it.provenance.get("chunk_id") or it.evidence_id.removeprefix("vec-"))
            doc = chunk_doc.get(cid) or str(it.provenance.get("doc_id") or "")
            rel.append(bool(exp_f & doc_fam.get(doc, set())))
        res = retriever.retrieve(alert, allow_live_graph=False, allow_semantic=False)
        # Chỉ tính mã được cấp phép DO TRUY XUẤT (chunk vector/BM25) mà không có neo: nhãn kỳ vọng, MITRE của alert,
        # hay bằng chứng không phải truy xuất (log, mapping của bộ phân loại, graph).
        anchored = {_family(t) for e in res.evidence if not e.origin.startswith("vector") for t in e.entities.get("mitre", [])}
        allowed = exp_f | anchored | {_family(t) for t in _alert_own_mitre(alert)}
        unsupported = sorted({_family(t) for t in res.supported_mitre_ids} - allowed)
        key = f"{s['dataset']}:{_split(s['partition'])}"
        g = groups.setdefault(key, {"pos": [], "neg": [], "lat": [], "unsup": [], "returned": []})
        g["lat"].append(lat)
        g["returned"].append(bool(items))
        g["unsup"].append({"id": s["id"], "families": unsupported} if unsupported else None)
        if exp_f:
            g["pos"].append(rel)
        elif s["label"] in ("BENIGN", "INSUFFICIENT_EVIDENCE"):
            g["neg"].append(len(items))
            g.setdefault("neg_tech", []).append(any(e.origin.startswith("vector") and e.entities.get("mitre")
                                                    for e in res.evidence))

    report: Dict[str, Any] = {}
    for key, g in groups.items():
        pos = g["pos"]
        m: Dict[str, Any] = {"samples": len(g["lat"]), "positives": len(pos), "negatives": len(g["neg"])}
        for k in K_VALUES:
            m[f"ctx_hit@{k}"] = round(statistics.mean(any(r[:k]) for r in pos), 4) if pos else None
        m["ctx_precision@5"] = round(statistics.mean((sum(r[:5]) / len(r[:5])) if r else 0.0 for r in pos), 4) if pos else None
        m["ctx_mrr"] = round(statistics.mean(next((1 / i for i, x in enumerate(r, 1) if x), 0.0) for r in pos), 4) if pos else None
        m["returned_rate"] = round(statistics.mean(g["returned"]), 4)
        m["negatives_mean_chunks"] = round(statistics.mean(g["neg"]), 3) if g["neg"] else None
        m["negatives_technique_context_rate"] = (round(statistics.mean(g["neg_tech"]), 4)
                                                 if g.get("neg_tech") else None)
        bad = [u for u in g["unsup"] if u]
        m["unsupported_auth_rate"] = round(len(bad) / len(g["unsup"]), 4)
        m["unsupported_auth_examples"] = bad[:5]
        lat = sorted(g["lat"])
        m["latency_ms_p50"] = round(statistics.median(lat), 3)
        m["latency_ms_p95"] = round(lat[int(0.95 * (len(lat) - 1))], 3)
        report[key] = m
    return report


def build_index(variant: str):
    from soar import hybrid_rag as hr
    if variant == "baseline":
        # Corpus TRƯỚC RAG-OPT-01: playbook WAF + tri thức tuyển chọn + chunk Chroma (không governed release).
        from soar.knowledge_taxonomy import CURATED_KNOWLEDGE_BASE
        chunks = hr.load_waf_playbook_chunks()
        for k in CURATED_KNOWLEDGE_BASE:
            chunks.append(hr.CorpusChunk(chunk_id=k.chunk_id, doc_id=k.document_id, title=k.title,
                                         text=f"{k.title}\n{k.content}", knowledge_class="curated_knowledge",
                                         provenance={"chunk_id": k.chunk_id, "doc_id": k.document_id}))
        chunks += hr.load_chroma_chunks()
        return hr.BM25Index(chunks)
    return hr.build_knowledge_index(include_governed=False)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", choices=("baseline", "current"), default="current")
    ap.add_argument("--out")
    ap.add_argument("--sweep", action="store_true", help="quét ngưỡng BM25 trên partition tune (không báo cáo test)")
    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")
    index = build_index(args.variant)
    if args.sweep:
        from soar import hybrid_rag as hr
        rows = []
        for lo in (0.5, 1.0, 1.5, 2.5, 4.0):
            for hi in (3.0, 6.0, 9.0, 12.0, 99.0):
                hr.LEXICAL_MIN_SCORE, hr.LEXICAL_MIN_SCORE_UNCLASSIFIED = lo, hi
                for blind in (False, True):
                    rep = evaluate(index, label_blind=blind)
                    for key, m in rep.items():
                        if key.endswith(":tune"):
                            rows.append({"min": lo, "min_unclassified": hi, "label_blind": blind, "set": key,
                                         **{k: m[k] for k in ("ctx_hit@1", "ctx_hit@5", "ctx_precision@5",
                                                              "negatives_mean_chunks", "unsupported_auth_rate")}})
        print(json.dumps(rows, ensure_ascii=False))
        return 0
    result = {"variant": args.variant, "corpus_chunks": len(index.chunks),
              "normal": evaluate(index, label_blind=False, variant=args.variant),
              "label_blind": evaluate(index, label_blind=True, variant=args.variant)}
    text = json.dumps(result, ensure_ascii=False, indent=1)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
