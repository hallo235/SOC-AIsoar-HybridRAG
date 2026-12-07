"""
scripts/build_real_alert_dataset_4n33.py — Mission 4N.33 Phase 2: Real Alert Evaluation Dataset.

Nguồn (chỉ dữ liệu THẬT trong workspace — không sinh alert):
  A. data/replay/wazuh_demo_20261111/alerts.jsonl — 43 alert Wazuh v4.8.2 xuất từ lab (VM4 Windows 10 + Sysmon),
     nhãn ``ground_truth`` do người dựng lab gán TỰ ĐỘNG theo rule ID / IP / tài khoản mô phỏng (summary.md).
  B. datatest.zip:mau/samples/alerts/alerts-samples.jsonl — 8 alert WAF (ModSecurity CRS) từ lab giai đoạn 1;
     KHÔNG có nhãn theo từng alert -> ``UNLABELED``.

Không tự gán ground truth. Rà soát nhãn (label review) chỉ ÁP DỤNG LẠI quy tắc gán nhãn mà chính tác giả bộ dữ liệu
đã công bố ("events of the simulated account lab-backdoor", "simulate-windows-events.ps1") lên trường bằng chứng
(memberSid, parentCommandLine); nhãn gốc được giữ nguyên trong ``ground_truth`` và mọi báo cáo đưa ra cả hai.

Chia tập: nhóm theo rule.id + hợp nhất các alert có cùng command line (union-find) => biến thể gần giống nhau
không thể nằm ở cả development và blind holdout. Phân tầng theo nhãn, thứ tự tất định theo sha256.

    python scripts/build_real_alert_dataset_4n33.py --out data/evaluation/real_alert_dataset_4n33.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
LAB_FILE = ROOT / "data" / "replay" / "wazuh_demo_20261111" / "alerts.jsonl"
WAF_ZIP = ROOT / "datatest.zip"
WAF_MEMBER = "mau/samples/alerts/alerts-samples.jsonl"
SIM_ACCOUNT_SID = "S-1-5-21-783284734-3586135026-3528922356-1003"  # SID của lab-backdoor (trong chính alert 100202)
SPLIT_SALT = "mission-4n33-split-v1"

EVENT_KEYS = ("image", "parentImage", "commandLine", "parentCommandLine", "targetFilename", "targetUserName",
              "subjectUserName", "memberSid", "targetSid", "ipAddress", "logonType", "workstationName", "originalFileName")


def _sev(level: Any) -> str:
    try:
        lvl = int(level)
    except (TypeError, ValueError):
        return "UNKNOWN"
    return "CRITICAL" if lvl >= 12 else "HIGH" if lvl >= 8 else "MEDIUM" if lvl >= 4 else "LOW"


def _source_type(raw: Dict[str, Any]) -> str:
    win = ((raw.get("data") or {}).get("win") or {}).get("system") or {}
    prov = str(win.get("providerName") or "")
    if "Sysmon" in prov:
        return "sysmon"
    if "PowerShell" in prov:
        return "powershell"
    if win:
        return "windows_security"
    if (raw.get("data") or {}).get("modsec_id") or "modsec" in json.dumps(raw.get("rule", {})).lower():
        return "waf_modsecurity"
    return "wazuh"


def _review(raw: Dict[str, Any], label: Optional[str]) -> Dict[str, Any]:
    """Áp lại quy tắc gán nhãn đã công bố của bộ dữ liệu lên trường bằng chứng."""
    ed = ((raw.get("data") or {}).get("win") or {}).get("eventdata") or {}
    parent_cmd = str(ed.get("parentCommandLine") or "")
    if label == "BENIGN" and ed.get("memberSid") == SIM_ACCOUNT_SID:
        return {"status": "DISPUTED", "reviewed_label": "TRUE_POSITIVE",
                "reason": "memberSid là SID của tài khoản mô phỏng lab-backdoor; summary.md quy định "
                          "'events of the simulated account lab-backdoor' = true_positive."}
    if label == "BENIGN" and "simulate-windows-events.ps1" in parent_cmd:
        return {"status": "DISPUTED", "reviewed_label": "TRUE_POSITIVE",
                "reason": "parentCommandLine là simulate-windows-events.ps1 (kịch bản post_exploitation_simulation); "
                          "cùng lệnh EncodedCommand với alert 100210 được gán true_positive."}
    return {"status": "CONSISTENT" if label else "NOT_APPLICABLE", "reviewed_label": label, "reason": ""}


def _record(raw: Dict[str, Any], *, source_file: str, ground_truth: Optional[str], gt_source: str, gt_conf: str,
            scenario: Optional[str], provenance: str) -> Dict[str, Any]:
    raw = dict(raw)
    raw.pop("ground_truth", None)  # KHÔNG để nhãn lọt vào dữ liệu inference
    rule = raw.get("rule") or {}
    data = raw.get("data") or {}
    ed = (data.get("win") or {}).get("eventdata") or {}
    agent = raw.get("agent") or {}
    review = _review(raw, ground_truth)
    event_fields = {k: ed.get(k) for k in EVENT_KEYS if ed.get(k)}
    for k in ("srcip", "url", "modsec_id", "modsec_msg", "modsec_action", "id"):
        if data.get(k):
            event_fields[f"data.{k}"] = data.get(k)
    return {
        "alert_id": str(raw.get("id")),
        "source": "wazuh",
        "source_file": source_file,
        "source_type": _source_type(raw),
        "provenance_tier": provenance,
        "timestamp": raw.get("timestamp"),
        "rule_id": str(rule.get("id")),
        "rule_description": rule.get("description"),
        "rule_level": rule.get("level"),
        "severity": _sev(rule.get("level")),
        "rule_mitre_ids": ((rule.get("mitre") or {}).get("id") or []),
        "agent_id": agent.get("id"),
        "host": agent.get("name"),
        "source_ip": ed.get("ipAddress") or data.get("srcip"),
        "destination_ip": agent.get("ip"),
        "process": ed.get("image"),
        "user": ed.get("targetUserName") or ed.get("user") or ed.get("subjectUserName"),
        "event_fields": event_fields,
        "available_evidence": sorted(k for k in ("rule.mitre", "data.win.eventdata", "data.modsec_id", "full_log",
                                                 "previous_output", "data.url")
                                     if (k == "rule.mitre" and rule.get("mitre")) or (k == "data.win.eventdata" and ed)
                                     or (k == "data.modsec_id" and data.get("modsec_id")) or (k == "full_log" and raw.get("full_log"))
                                     or (k == "previous_output" and raw.get("previous_output")) or (k == "data.url" and data.get("url"))),
        "ground_truth": ground_truth or "UNLABELED",
        "ground_truth_source": gt_source,
        "ground_truth_confidence": gt_conf,
        "ground_truth_review": review,
        "scenario": scenario,
        "raw_alert": raw,
    }


class _UF:
    def __init__(self) -> None:
        self.p: Dict[str, str] = {}

    def find(self, x: str) -> str:
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: str, b: str) -> None:
        self.p[self.find(a)] = self.find(b)


def _assign_splits(records: List[Dict[str, Any]]) -> None:
    uf = _UF()
    by_cmd: Dict[str, str] = {}
    for r in records:
        key = f"lab:rule:{r['rule_id']}"  # tiền tố nguồn: rule ID của lab WAF trùng số với lab Windows
        uf.find(key)
        cmd = str(r["event_fields"].get("commandLine") or "")
        pcmd = str(r["event_fields"].get("parentCommandLine") or "")
        # Lệnh của tiến trình con == command line của alert khác => cùng một hành vi (vd. 92057 / 100210)
        for c in (cmd, pcmd):
            norm = " ".join(c.replace('"', "").lower().split())
            if "encodedcommand" in norm or "-enc " in norm:
                tail = norm.split("encodedcommand")[-1].strip()[:40]
                if tail in by_cmd:
                    uf.union(key, by_cmd[tail])
                else:
                    by_cmd[tail] = key
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        groups[uf.find(f"lab:rule:{r['rule_id']}")].append(r)
    by_label: Dict[str, List[str]] = defaultdict(list)
    for g, members in groups.items():
        majority = Counter(m["ground_truth"] for m in members).most_common(1)[0][0]
        by_label[majority].append(g)
    for label, gids in by_label.items():
        gids.sort(key=lambda g: hashlib.sha256(f"{SPLIT_SALT}:{g}".encode()).hexdigest())
        n = len(gids)
        n_hold = max(1, round(n * 0.4))
        n_val = max(1, round(n * 0.2)) if n - n_hold > 1 else 0
        for i, g in enumerate(gids):
            split = "blind_holdout" if i < n_hold else ("validation" if i < n_hold + n_val else "development")
            for m in groups[g]:
                m["evaluation_split"] = split
                m["dedup_group"] = g


def build() -> Dict[str, Any]:
    lab: List[Dict[str, Any]] = []
    for line in LAB_FILE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        gt = raw.get("ground_truth") or {}
        label = {"true_positive": "TRUE_POSITIVE", "benign": "BENIGN"}.get(gt.get("label"), "UNLABELED")
        lab.append(_record(raw, source_file=str(LAB_FILE.relative_to(ROOT)).replace("\\", "/"), ground_truth=label,
                           gt_source="lab operator automatic labelling by rule ID / source IP / simulated account (summary.md)",
                           gt_conf="MEDIUM", scenario=gt.get("scenario"), provenance="PUBLIC_DEMONSTRATION_DATASET"))
    _assign_splits(lab)
    waf: List[Dict[str, Any]] = []
    if WAF_ZIP.exists():
        with zipfile.ZipFile(WAF_ZIP) as z:
            for line in z.read(WAF_MEMBER).decode("utf-8").splitlines():
                if line.strip():
                    rec = _record(json.loads(line), source_file=f"datatest.zip:{WAF_MEMBER}", ground_truth=None,
                                  gt_source="none (README: lab attacker 192.168.100.10 -> WAF; no per-alert labels)",
                                  gt_conf="NONE", scenario="waf_lab_phase1", provenance="PUBLIC_DEMONSTRATION_DATASET")
                    rec["evaluation_split"] = "unlabeled_eval"
                    rec["dedup_group"] = f"waf:rule:{rec['rule_id']}"
                    waf.append(rec)
    return {"records": lab + waf}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "evaluation" / "real_alert_dataset_4n33.jsonl")
    a = ap.parse_args()
    recs = build()["records"]
    ids = [r["alert_id"] for r in recs]
    assert len(ids) == len(set(ids)), "alert_id trùng"
    a.out.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in recs) + "\n"
    a.out.write_text(body, encoding="utf-8")
    # Kiểm tra rò rỉ: một dedup_group chỉ thuộc đúng một split
    grp_split: Dict[str, set] = defaultdict(set)
    for r in recs:
        grp_split[r["dedup_group"]].add(r["evaluation_split"])
    leaks = {g: sorted(s) for g, s in grp_split.items() if len(s) > 1}
    manifest = {
        "dataset": "real_alert_dataset_4n33",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "total": len(recs),
        "by_split": dict(Counter(r["evaluation_split"] for r in recs)),
        "by_split_and_label": {f"{s}|{l}": c for (s, l), c in Counter((r["evaluation_split"], r["ground_truth"]) for r in recs).items()},
        "by_source_type": dict(Counter(r["source_type"] for r in recs)),
        "label_review": dict(Counter(r["ground_truth_review"]["status"] for r in recs)),
        "disputed_alerts": [{"alert_id": r["alert_id"], "rule_id": r["rule_id"], "original": r["ground_truth"],
                             "reviewed": r["ground_truth_review"]["reviewed_label"], "reason": r["ground_truth_review"]["reason"]}
                            for r in recs if r["ground_truth_review"]["status"] == "DISPUTED"],
        "groups": {g: sorted(s)[0] for g, s in grp_split.items()},
        "group_leakage_across_splits": leaks,
        "ground_truth_in_raw_alert": any("ground_truth" in r["raw_alert"] for r in recs),
    }
    a.out.with_suffix(".manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("total", "by_split", "by_split_and_label", "label_review", "group_leakage_across_splits",
                                               "ground_truth_in_raw_alert")}, ensure_ascii=False))
    return 0 if not leaks else 2


if __name__ == "__main__":
    raise SystemExit(main())
