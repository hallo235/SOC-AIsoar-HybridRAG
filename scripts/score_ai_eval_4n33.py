"""
scripts/score_ai_eval_4n33.py — Mission 4N.33: chấm điểm kết quả Gemini thật (inference_results.jsonl).

KHÔNG gọi API. Đọc kết quả + dataset (ground truth CHỈ được dùng ở bước chấm, không bao giờ ở bước inference).

Định nghĩa (ghi rõ để tái lập):
- Dự đoán dương (positive) = verdict ∈ {TRUE_POSITIVE, CONFIRMED_INCIDENT, SUSPICIOUS}  (SUSPICIOUS => cần điều tra/escalate)
- Dự đoán âm (negative)    = verdict ∈ {BENIGN, FALSE_POSITIVE}
- Abstain                  = verdict INSUFFICIENT_EVIDENCE hoặc status INSUFFICIENT_EVIDENCE (backend ngưỡng 0.50)
- Lỗi LLM                  = llm_succeeded False (đếm riêng, không tính là abstain)
- Precision/Recall/F1/FPR/FNR tính trên dự đoán đã cam kết; thêm biến thể "abstain tính là sai".
- Brier: p(malicious) = confidence nếu positive, 1-confidence nếu negative, 0.5 nếu abstain.
- ECE: 5 bin trên dự đoán đã cam kết (accuracy của verdict so với nhãn).
- Grounding: statements có >=1 evidence_ref hợp lệ / tổng statements; unsupported ref rate = ref bị loại / tổng ref.
- MITRE unsupported rate = ID LLM đề xuất bị backend loại (không có trong alert/evidence) / tổng ID đề xuất.
- Playbook domain correctness: alert endpoint -> EDR-* hoặc rỗng; alert web -> WAF-* hoặc rỗng.
- Expected playbook (chỉ cho alert dương theo nhãn) suy ra từ trigger technique trong playbooks/endpoint/manifest.yaml
  — là ước lượng có quy tắc, KHÔNG phải ground truth độc lập.
- Ba góc nhìn nhãn: original (nhãn bộ dữ liệu), reviewed (áp quy tắc gán nhãn đã công bố), excluding_disputed.

    python scripts/score_ai_eval_4n33.py --results <dir>/inference_results.jsonl --out <dir>/scores.json
"""

from __future__ import annotations

import argparse
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
POS = {"TRUE_POSITIVE", "CONFIRMED_INCIDENT", "SUSPICIOUS"}
NEG = {"BENIGN", "FALSE_POSITIVE"}
# Giá công bố (USD / 1M token) — nguồn: ai.google.dev (xem PERFORMANCE_RELIABILITY_REPORT.md). None = chưa xác minh.
PRICING = {
    "models/gemini-3.5-flash": {"input": 1.50, "output": 7.50, "basis": "API báo model thực chạy gemini-3.6-flash; giá 3.6 Flash chính thức",
                                "output_upper_bound": 9.00},
    "models/gemini-3.5-flash-lite": {"input": 0.30, "output": 2.50, "basis": "trang pricing chính thức"},
}
TECH_TO_EDR = [("T1110", "EDR-001"), ("T1136", "EDR-002"), ("T1098", "EDR-002"), ("T1531", "EDR-002"), ("T1484", "EDR-002"),
               ("T1003", "EDR-004"), ("T1059", "EDR-003"), ("T1027", "EDR-003"), ("T1105", "EDR-003"),
               ("T1087", "EDR-005"), ("T1033", "EDR-005"), ("T1069", "EDR-005")]


def pct(n: float, d: float) -> Optional[float]:
    return round(n / d, 4) if d else None


def quant(xs: List[Optional[float]], q: float) -> Optional[float]:
    vals = sorted(x for x in xs if x is not None)
    if not vals:
        return None
    k = min(len(vals) - 1, max(0, int(round(q * (len(vals) - 1)))))
    return round(vals[k], 1)


def expected_playbook(rec: Dict[str, Any]) -> Optional[str]:
    ids = [str(t) for t in rec.get("rule_mitre_ids") or []]
    for prefix, pb in TECH_TO_EDR:
        if any(i.split(".")[0] == prefix for i in ids):
            return pb
    return None


def outcome(r: Dict[str, Any]) -> str:
    if not r.get("llm_succeeded"):
        return "LLM_ERROR"
    v = str(r.get("verdict") or r.get("classification") or "").upper()
    if r.get("status") == "INSUFFICIENT_EVIDENCE" or v == "INSUFFICIENT_EVIDENCE":
        return "ABSTAIN"
    if v in POS:
        return "POS"
    if v in NEG:
        return "NEG"
    return "ABSTAIN"


def binary_metrics(pairs: List[tuple]) -> Dict[str, Any]:
    """pairs: (label 'TRUE_POSITIVE'|'BENIGN', outcome, confidence)"""
    tp = fp = tn = fn = ab_p = ab_n = err = 0
    brier, bins = [], defaultdict(lambda: [0, 0, 0.0])
    for lab, out, conf in pairs:
        y = 1 if lab == "TRUE_POSITIVE" else 0
        c = float(conf) if isinstance(conf, (int, float)) else 0.5
        if out == "LLM_ERROR":
            err += 1
            continue
        if out == "ABSTAIN":
            ab_p += y
            ab_n += 1 - y
            brier.append((0.5 - y) ** 2)
            continue
        pred = 1 if out == "POS" else 0
        tp += pred and y
        fp += pred and not y
        tn += (not pred) and (not y)
        fn += (not pred) and y
        p_mal = c if pred else 1 - c
        brier.append((p_mal - y) ** 2)
        b = min(4, int(c * 5))
        bins[b][0] += 1
        bins[b][1] += int(pred == y)
        bins[b][2] += c
    committed = tp + fp + tn + fn
    prec, rec = pct(tp, tp + fp), pct(tp, tp + fn)
    f1 = round(2 * prec * rec / (prec + rec), 4) if prec and rec else (0.0 if prec is not None and rec is not None else None)
    ece = round(sum(n / committed * abs(ok / n - cs / n) for n, ok, cs in bins.values()), 4) if committed else None
    total = committed + ab_p + ab_n
    # abstain tính là sai: abstain trên nhãn dương = FN, trên nhãn âm = FP
    tp2, fp2, fn2 = tp, fp + ab_n, fn + ab_p
    p2, r2 = pct(tp2, tp2 + fp2), pct(tp2, tp2 + fn2)
    return {
        "n_scored": total, "llm_errors": err,
        "confusion": {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "abstain_on_positive": ab_p, "abstain_on_negative": ab_n},
        "precision": prec, "recall": rec, "f1": f1,
        "false_positive_rate": pct(fp, fp + tn), "false_negative_rate": pct(fn, fn + tp),
        "accuracy_committed": pct(tp + tn, committed), "coverage": pct(committed, total), "abstention_rate": pct(ab_p + ab_n, total),
        "brier_score": round(statistics.mean(brier), 4) if brier else None, "ece_committed_5bin": ece,
        "abstain_counted_as_error": {"precision": p2, "recall": r2,
                                     "f1": round(2 * p2 * r2 / (p2 + r2), 4) if p2 and r2 else None},
    }


def score(results: List[Dict[str, Any]], dataset: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    groups: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
    for r in results:
        groups[(r["model_id"], r["prompt_version"])].append(r)
    out: Dict[str, Any] = {}
    for (model, pv), rs in sorted(groups.items()):
        key = f"{model}|prompt={pv}"
        block: Dict[str, Any] = {"n_results": len(rs)}
        labeled = [r for r in rs if dataset[r["alert_id"]]["ground_truth"] != "UNLABELED"]
        unlabeled = [r for r in rs if dataset[r["alert_id"]]["ground_truth"] == "UNLABELED"]

        def pairs(rr, view):
            ps = []
            for r in rr:
                d = dataset[r["alert_id"]]
                rv = d["ground_truth_review"]
                if view == "excluding_disputed" and rv["status"] == "DISPUTED":
                    continue
                lab = rv["reviewed_label"] if view == "reviewed" else d["ground_truth"]
                ps.append((lab, outcome(r), r.get("confidence")))
            return ps

        block["labeled"] = {v: binary_metrics(pairs(labeled, v)) for v in ("original", "reviewed", "excluding_disputed")}
        block["by_split"] = {}
        for sp in sorted({r["evaluation_split"] for r in labeled}):
            rr = [r for r in labeled if r["evaluation_split"] == sp]
            block["by_split"][sp] = {v: binary_metrics(pairs(rr, v)) for v in ("original", "reviewed")}
        block["by_scenario"] = {}
        for sc in sorted({str(dataset[r["alert_id"]].get("scenario")) for r in labeled}):
            rr = [r for r in labeled if str(dataset[r["alert_id"]].get("scenario")) == sc]
            block["by_scenario"][sc] = {"n": len(rr), "outcomes": dict(Counter(outcome(r) for r in rr)),
                                        "metrics_original": binary_metrics(pairs(rr, "original"))}
        block["by_severity"] = {}
        for sev in sorted({dataset[r["alert_id"]]["severity"] for r in labeled}):
            rr = [r for r in labeled if dataset[r["alert_id"]]["severity"] == sev]
            block["by_severity"][sev] = {"n": len(rr), "metrics_reviewed": binary_metrics(pairs(rr, "reviewed"))}
        block["unlabeled"] = {
            "n": len(unlabeled),
            "verdicts": dict(Counter(str(r.get("verdict") or r.get("classification")) for r in unlabeled)),
            "attack_types": {dataset[r["alert_id"]]["rule_description"][:60]: r.get("attack_type") for r in unlabeled},
            "playbooks": {dataset[r["alert_id"]]["rule_id"]: r.get("playbook_final") for r in unlabeled},
        }
        # Consistency across near-duplicates (cùng dedup_group)
        dg: Dict[str, List[str]] = defaultdict(list)
        for r in rs:
            dg[dataset[r["alert_id"]]["dedup_group"]].append(outcome(r))
        multi = {g: Counter(v) for g, v in dg.items() if len(v) > 1}
        block["near_duplicate_consistency"] = {g: {"n": sum(c.values()), "majority_share": round(c.most_common(1)[0][1] / sum(c.values()), 3),
                                                   "outcomes": dict(c)} for g, c in multi.items()}
        ok = [r for r in rs if r.get("llm_succeeded")]
        g = [r.get("grounding") or {} for r in ok]
        st, sg = sum(x.get("statements_total", 0) for x in g), sum(x.get("statements_grounded", 0) for x in g)
        rt, rd = sum(x.get("refs_total", 0) for x in g), sum(x.get("refs_dropped", 0) for x in g)
        mp, md = sum(x.get("mitre_proposed", 0) for x in g), sum(x.get("mitre_dropped", 0) for x in g)
        pbo = sum(x.get("playbook_dropped_or_overridden", 0) for x in g)
        dom_ok = dom_n = 0
        exp_ok = exp_n = 0
        rule_mitre_kept = rule_mitre_n = 0
        for r in ok:
            d = dataset[r["alert_id"]]
            pb = str(r.get("playbook_final") or "")
            endpoint = d["source_type"] in ("sysmon", "windows_security", "powershell")
            dom_n += 1
            dom_ok += int(pb == "" or (pb.startswith("EDR-") if endpoint else pb.startswith("WAF-")))
            exp = expected_playbook(d) if d["ground_truth_review"]["reviewed_label"] == "TRUE_POSITIVE" and endpoint else None
            if exp:
                exp_n += 1
                exp_ok += int(pb == exp)
            if d.get("rule_mitre_ids") and outcome(r) == "POS":
                rule_mitre_n += 1
                fams = {t.split(".")[0] for t in r.get("mitre_final") or []}
                rule_mitre_kept += int(any(t.split(".")[0] in fams for t in d["rule_mitre_ids"]))
        lat = [r.get("latency_ms") for r in ok]
        tin = [r.get("input_token_count") or 0 for r in ok]
        tout = [r.get("output_token_count") or 0 for r in ok]
        price = PRICING.get(model)
        cost = None
        if price:
            cost = {"basis": price["basis"], "total_usd": round(sum(tin) / 1e6 * price["input"] + sum(tout) / 1e6 * price["output"], 4),
                    "per_alert_usd": round((sum(tin) / 1e6 * price["input"] + sum(tout) / 1e6 * price["output"]) / max(1, len(ok)), 5)}
            if price.get("output_upper_bound"):
                cost["total_usd_upper_bound"] = round(sum(tin) / 1e6 * price["input"] + sum(tout) / 1e6 * price["output_upper_bound"], 4)
        block["quality"] = {
            "json_schema_validity_rate": pct(len(ok), len(rs)),
            "evidence_grounding_rate": pct(sg, st), "unsupported_evidence_ref_rate": pct(rd, rt),
            "mitre_unsupported_proposal_rate": pct(md, mp), "mitre_consistent_with_wazuh_rule_rate": pct(rule_mitre_kept, rule_mitre_n),
            "playbook_overridden_or_dropped": pbo, "playbook_domain_correct_rate": pct(dom_ok, dom_n),
            "playbook_expected_match_rate": pct(exp_ok, exp_n), "playbook_expected_n": exp_n,
            "executed_true_count": sum(1 for r in rs if r.get("executed")),
            "requires_human_review_false_count": sum(1 for r in ok if r.get("requires_human_review") is False),
        }
        block["cost_latency"] = {
            "latency_ms_p50": quant(lat, 0.5), "latency_ms_p95": quant(lat, 0.95), "latency_ms_max": quant(lat, 1.0),
            "input_tokens_mean": round(statistics.mean(tin), 1) if tin else None,
            "output_tokens_mean": round(statistics.mean(tout), 1) if tout else None,
            "reasoning_tokens_mean": round(statistics.mean([r.get("reasoning_tokens") or 0 for r in ok]), 1) if ok else None,
            "tokens_total": sum(tin) + sum(tout),
            "retries_total": sum(r.get("retry_count") or 0 for r in rs),
            "error_categories": dict(Counter(r.get("error_category") for r in rs if not r.get("llm_succeeded"))),
            "gemini_error_rate": pct(sum(1 for r in rs if not r.get("llm_succeeded")), len(rs)),
            "cost_estimate": cost or "UNKNOWN (giá model chưa xác minh)",
        }
        block["data_policy"] = {
            "secrets_redacted_total": sum(((r.get("data_policy") or {}).get("secrets_redacted_total") or 0) for r in rs),
            "pseudonymization_enabled": any((r.get("data_policy") or {}).get("pseudonymization_enabled") for r in rs),
        }
        out[key] = block
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, action="append", required=True)
    ap.add_argument("--dataset", type=Path, default=ROOT / "data" / "evaluation" / "real_alert_dataset_4n33.jsonl")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    ds = {json.loads(l)["alert_id"]: json.loads(l) for l in a.dataset.read_text(encoding="utf-8").splitlines() if l.strip()}
    res: List[Dict[str, Any]] = []
    for f in a.results:
        res += [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
    sc = score(res, ds)
    a.out.write_text(json.dumps(sc, ensure_ascii=False, indent=1), encoding="utf-8")
    for k, b in sc.items():
        m = b["labeled"]["reviewed"]
        print(k, "n=", b["n_results"], "| reviewed P/R/F1", m["precision"], m["recall"], m["f1"], "abst", m["abstention_rate"],
              "| orig F1", b["labeled"]["original"]["f1"], "| ground", b["quality"]["evidence_grounding_rate"],
              "| p50", b["cost_latency"]["latency_ms_p50"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
