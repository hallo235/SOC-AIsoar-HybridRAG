"""
scripts/evaluate_rag_holdout_4n32.py — Mission 4N.32: đánh giá truy xuất Hybrid RAG OFFLINE, tách theo partition.

Phạm vi đo (trung thực):
  * Chỉ đo TẦNG TRUY XUẤT (classify + log/BM25/static mapping + fuse), chế độ offline:
    allow_live_graph=False, allow_semantic=False -> KHÔNG gọi Gemini, KHÔNG gọi Neo4j Aura.
    Kết quả này KHÔNG phải chất lượng của AI Analyst (Gemini) và không phải chất lượng khi bật Neo4j live.
  * Dataset: data/evaluation/independent_dataset_v1.jsonl (checksum được kiểm tra với dataset_manifest.json).
  * Chỉ số chính được báo cáo trên partition `holdout`; dev/val/adversarial báo cáo riêng để so sánh.

Định nghĩa (danh sách xếp hạng = kỹ thuật MITRE theo thứ tự evidence.final_score, khử trùng lặp):
  Recall@K      : |expected ∩ top-K| / |expected|            (mẫu có expected_mitre_techniques)
  Precision@K   : |expected ∩ top-K| / |top-K|               (top-K rỗng -> 0)
  MRR           : 1 / hạng của kỹ thuật đúng đầu tiên (0 nếu không có)
  Family match  : như trên nhưng so khớp theo kỹ thuật cha (T1003.001 ~ T1003)
  False attribution rate : tỉ lệ mẫu BENIGN / INSUFFICIENT_EVIDENCE mà retriever vẫn gán >=1 kỹ thuật MITRE
  Abstention    : tỉ lệ mẫu INSUFFICIENT_EVIDENCE mà retriever trả trạng thái không-đủ-ngữ-cảnh (không phải OK)

Cách chạy:
  python scripts/evaluate_rag_holdout_4n32.py --out docs/engineering/mission_4n32/evidence/09_rag_holdout_eval.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
import time
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DATASET = ROOT / "data" / "evaluation" / "independent_dataset_v1.jsonl"
MANIFEST = ROOT / "data" / "evaluation" / "dataset_manifest.json"
K_VALUES = (1, 3, 5)


_MITRE_KEYS = {"mitre", "mitre_id", "mitre_ids", "mitre_technique", "mitre_techniques", "technique_id", "technique_ids", "techniques"}


def strip_mitre_labels(obj):
    """Chế độ label-blind: xóa mọi trường MITRE do SIEM gắn sẵn (vd. Wazuh rule.mitre.id) để không đo "lặp lại nhãn"."""
    if isinstance(obj, dict):
        return {k: strip_mitre_labels(v) for k, v in obj.items() if str(k).lower() not in _MITRE_KEYS}
    if isinstance(obj, list):
        return [strip_mitre_labels(v) for v in obj]
    return obj


def _family(tid: str) -> str:
    return str(tid).split(".")[0].upper()


def _ranked_techniques(result) -> List[str]:
    ranked: List[str] = []
    for ev in result.evidence:  # evidence đã được sắp theo final_score giảm dần trong fuse_evidence
        for tid in ev.entities.get("mitre", []):
            tid = str(tid).upper()
            if tid not in ranked:
                ranked.append(tid)
    return ranked


def _metrics(expected: List[str], ranked: List[str], *, family: bool) -> Dict[str, float]:
    norm = _family if family else (lambda t: str(t).upper())
    exp = {norm(t) for t in expected}
    ranked_n: List[str] = []
    for t in ranked:
        if norm(t) not in ranked_n:
            ranked_n.append(norm(t))
    out: Dict[str, float] = {}
    for k in K_VALUES:
        top = ranked_n[:k]
        hit = len(exp & set(top))
        out[f"recall@{k}"] = hit / len(exp) if exp else 0.0
        out[f"precision@{k}"] = hit / len(top) if top else 0.0
    rr = 0.0
    for i, t in enumerate(ranked_n, start=1):
        if t in exp:
            rr = 1.0 / i
            break
    out["mrr"] = rr
    return out


def evaluate(label_blind: bool = False) -> Dict:
    raw = DATASET.read_bytes()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    checksum = hashlib.sha256(raw).hexdigest()
    if checksum != manifest.get("sha256_checksum"):
        raise SystemExit(f"Dataset checksum mismatch: {checksum} != manifest {manifest.get('sha256_checksum')}")

    from soar.hybrid_rag import HybridRAGRetriever

    retriever = HybridRAGRetriever()
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    per_partition: Dict[str, Dict] = {}
    for part in sorted({r["partition"] for r in rows}):
        samples = [r for r in rows if r["partition"] == part]
        exact, fam, lat = [], [], []
        fa_den = fa_num = ab_den = ab_num = 0
        statuses: Dict[str, int] = {}
        for s in samples:
            t0 = time.perf_counter()
            alert = strip_mitre_labels(s["alert"]) if label_blind else s["alert"]
            res = retriever.retrieve(alert, allow_live_graph=False, allow_semantic=False)
            lat.append((time.perf_counter() - t0) * 1000.0)
            statuses[res.status] = statuses.get(res.status, 0) + 1
            ranked = _ranked_techniques(res)
            label = str(s.get("label") or s.get("ground_truth_classification")).upper()
            expected = s.get("expected_mitre_techniques") or []
            if expected:
                exact.append(_metrics(expected, ranked, family=False))
                fam.append(_metrics(expected, ranked, family=True))
            if label in ("BENIGN", "INSUFFICIENT_EVIDENCE"):
                fa_den += 1
                fa_num += bool(ranked)
            if label == "INSUFFICIENT_EVIDENCE":
                ab_den += 1
                ab_num += str(res.status).upper() != "OK"

        def _avg(items: List[Dict[str, float]]) -> Dict[str, float]:
            if not items:
                return {}
            return {k: round(statistics.mean(i[k] for i in items), 4) for k in items[0]}

        per_partition[part] = {
            "samples": len(samples),
            "samples_with_expected_mitre": len(exact),
            "exact_technique": _avg(exact),
            "technique_family": _avg(fam),
            "false_attribution_rate": round(fa_num / fa_den, 4) if fa_den else None,
            "false_attribution_denominator": fa_den,
            "abstention_rate_on_insufficient": round(ab_num / ab_den, 4) if ab_den else None,
            "abstention_denominator": ab_den,
            "retrieval_status_counts": statuses,
            "latency_ms": {
                "p50": round(statistics.median(lat), 3),
                "p95": round(sorted(lat)[max(0, int(len(lat) * 0.95) - 1)], 3),
                "max": round(max(lat), 3),
            },
        }
    return {
        "mission": "4N.32",
        "scope": "OFFLINE retrieval only (allow_live_graph=False, allow_semantic=False); no Gemini, no Neo4j",
        "mode": "label_blind (SIEM-provided MITRE fields removed)" if label_blind else "as_received (alert keeps SIEM-provided MITRE fields, e.g. Wazuh rule.mitre.id)",
        "dataset": str(DATASET.relative_to(ROOT)).replace("\\", "/"),
        "dataset_sha256": checksum,
        "dataset_checksum_verified": True,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "python": sys.version.split()[0],
        "partitions": per_partition,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--label-blind", action="store_true", help="xóa trường MITRE của SIEM trước khi truy xuất")
    args = ap.parse_args()
    report = evaluate(label_blind=args.label_blind)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
