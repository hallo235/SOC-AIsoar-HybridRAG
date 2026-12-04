"""
scripts/evaluate_ai_analyst_live_4n33.py — Mission 4N.33 Phase 3–5: đánh giá AI Analyst bằng Gemini THẬT
trên alert THẬT, với tri thức THẬT truy xuất từ Neo4j (READ) + ChromaDB (bản sao) + BM25.

Luồng (đúng pipeline production, dùng lại chính các hàm của dự án):
  Real Alert -> normalize_wazuh_alert -> HybridRAGRetriever.retrieve(live graph READ, semantic) ->
  hybrid_to_context_evidence (evidence assembly) -> AIAnalyst.analyze (Gemini) -> _build_result (structured validation,
  lọc evidence_refs/MITRE/playbook) -> lưu kết quả + metadata.

An toàn & chi phí:
- Nhãn ground truth KHÔNG BAO GIỜ được đưa vào alert/prompt (bị loại khi dựng dataset; kiểm tra lại ở đây).
- Neo4j: session READ; KHÔNG chạy orchestrator (tránh ghi OSG). ChromaDB: CHROMA_DB_DIR trỏ tới BẢN SAO.
- Ngân sách: --max-requests (trần cứng số lượt generate), --concurrency, retry có backoff (SOAR_GEMINI_MAX_RETRIES),
  cache kết quả theo (alert_id, prompt_version, model) — chạy lại không gọi lại Gemini trừ khi --force.
- Không in/ghi API key.

    python scripts/evaluate_ai_analyst_live_4n33.py --splits development,validation --prompt-versions 3.0.0 \
        --model models/gemini-3.5-flash --max-requests 30 --chroma-dir <copy> --out-dir artifacts/mission_4n33/ai_eval
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env", override=False)

RETRIEVAL_VERSION_FILES = ("soar/hybrid_rag.py", "soar/knowledge_retriever.py", "soar/attack_classifier.py", "graph_rag.py")


def _sha_files(paths) -> str:
    h = hashlib.sha256()
    for p in paths:
        h.update((ROOT / p).read_bytes())
    return h.hexdigest()[:12]


class Budget:
    def __init__(self, max_requests: int) -> None:
        self.max = max_requests
        self.used = 0
        self.lock = threading.Lock()

    def take(self) -> bool:
        with self.lock:
            if self.used >= self.max:
                return False
            self.used += 1
            return True


def load_dataset(path: Path, splits: List[str], limit_per_split: Optional[int]) -> List[Dict[str, Any]]:
    rows = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    out: List[Dict[str, Any]] = []
    for sp in splits:
        sel = [r for r in rows if r["evaluation_split"] == sp]
        out.extend(sel[:limit_per_split] if limit_per_split else sel)
    for r in out:
        assert "ground_truth" not in r["raw_alert"], "ground truth leaked into raw alert"
    return out


def retrieve_snapshot(rec: Dict[str, Any], cache_dir: Path, *, allow_semantic: bool) -> Dict[str, Any]:
    """Truy xuất 1 lần / alert và lưu snapshot -> mọi biến thể prompt dùng CÙNG knowledge snapshot."""
    from soar.hybrid_rag import HybridRAGRetriever
    from soar.ingestion import normalize_wazuh_alert
    from soar.orchestrator import hybrid_to_context_evidence

    f = cache_dir / f"{rec['alert_id']}.json"
    if f.exists():
        return json.loads(f.read_text(encoding="utf-8"))
    alert = normalize_wazuh_alert(dict(rec["raw_alert"]), source="wazuh", is_mock=False)
    t0 = time.perf_counter()
    res = HybridRAGRetriever().retrieve(alert, allow_live_graph=True, allow_semantic=allow_semantic)
    ms = round((time.perf_counter() - t0) * 1000, 1)
    ctx_ev = [e.to_dict() for e in hybrid_to_context_evidence(res)]
    snap = {
        "alert_id": rec["alert_id"],
        "retrieval_ms": ms,
        "hybrid_status": res.status,
        "status_reasons": res.status_reasons,
        "retrievers": [r.to_dict() for r in res.retrievers],
        "classification": res.classification,
        "supported_mitre_ids": res.supported_mitre_ids,
        "flagged_prompt_injection": res.flagged_prompt_injection,
        "evidence": ctx_ev,
        "hybrid_evidence": [e.to_dict() for e in res.evidence],
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
    }
    f.write_text(json.dumps(snap, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    return snap


def run_one(rec: Dict[str, Any], snap: Dict[str, Any], prompt_version: str, model: str, *, timeout_s: float) -> Dict[str, Any]:
    from langchain_google_genai import ChatGoogleGenerativeAI

    from soar.ai_analyst import AIAnalyst
    from soar.context_engine import ContextEvidence, ContextResult
    from soar.ingestion import normalize_wazuh_alert

    alert = normalize_wazuh_alert(dict(rec["raw_alert"]), source="wazuh", is_mock=False)
    ctx = ContextResult(status=snap["hybrid_status"], trace_id=alert.trace_id, correlation_id=alert.correlation_id,
                        evidence=[ContextEvidence(**{k: v for k, v in e.items() if k in ContextEvidence.__dataclass_fields__})
                                  for e in snap["evidence"]])
    if snap.get("flagged_prompt_injection"):
        setattr(ctx, "flagged_prompt_injection", snap["flagged_prompt_injection"])
    client = ChatGoogleGenerativeAI(model=model, temperature=0.2, google_api_key=os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"),
                                    max_retries=0, timeout=timeout_s, response_mime_type="application/json")
    analyst = AIAnalyst(client=client, model=model, enable_live=True)
    analyst.prompt_version = prompt_version
    started = datetime.now(timezone.utc).isoformat()
    res = analyst.analyze(alert, ctx)
    d = res.to_dict() if hasattr(res, "to_dict") else dict(vars(res))
    md = d.get("model_metadata") or {}
    ext = d.get("ai_extensions") or {}
    return {
        "alert_id": rec["alert_id"],
        "request_id": md.get("request_id"),
        "provider": "gemini",
        "model_id": model,
        "model_reported_by_api": md.get("model_reported_by_api"),
        "prompt_version": md.get("prompt_version") or prompt_version,
        "prompt_sha256": md.get("prompt_sha256"),
        "prompt_chars": md.get("prompt_chars"),
        "evidence_ids_in_prompt": md.get("evidence_ids_in_prompt"),
        "data_policy": md.get("data_policy"),
        "started_at": started,
        "input_token_count": md.get("input_tokens"),
        "output_token_count": md.get("output_tokens"),
        "reasoning_tokens": md.get("reasoning_tokens"),
        "total_tokens": md.get("total_tokens"),
        "latency_ms": md.get("llm_latency_ms"),
        "retry_count": md.get("retry_count"),
        "llm_succeeded": md.get("llm_succeeded"),
        "error_category": md.get("error_category") or md.get("llm_error_kind"),
        "status": d.get("status"),
        "verdict": ext.get("verdict") if md.get("llm_succeeded") else None,
        "classification": d.get("classification"),
        "confidence": d.get("confidence"),
        "abstained": (d.get("status") == "INSUFFICIENT_EVIDENCE") or (ext.get("verdict") == "INSUFFICIENT_EVIDENCE"),
        "attack_type": d.get("attack_type"),
        "severity": d.get("severity"),
        "mitre_final": d.get("mitre_techniques"),
        "mitre_proposed": ext.get("proposed_mitre_techniques"),
        "playbook_final": d.get("playbook_id"),
        "playbook_proposed": ext.get("proposed_playbook_id"),
        "grounding": ext.get("grounding"),
        "requires_human_review": d.get("requires_human_review"),
        "executed": d.get("executed"),
        "recommendations": d.get("recommendations"),
        "analyst_summary_vi": ext.get("analyst_summary_vi"),
        "investigation_steps": ext.get("investigation_steps"),
        "alternative_hypotheses": ext.get("alternative_hypotheses"),
        "evidence_against": ext.get("evidence_against"),
        "missing_information": d.get("missing_information"),
        "risk_assessment": ext.get("risk_assessment"),
        "observations": d.get("observations"),
        "inferences": d.get("inferences"),
        "limitations": d.get("limitations"),
        "errors": d.get("errors"),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", type=Path, default=ROOT / "data" / "evaluation" / "real_alert_dataset_4n33.jsonl")
    ap.add_argument("--splits", default="development")
    ap.add_argument("--limit-per-split", type=int)
    ap.add_argument("--alert-ids", default="", help="danh sách alert_id cách nhau dấu phẩy (pilot)")
    ap.add_argument("--prompt-versions", default="3.0.0")
    ap.add_argument("--model", default=os.getenv("GEMINI_EVAL_MODEL") or __import__("soar.gemini_models", fromlist=["resolve"]).resolve("investigation"))
    ap.add_argument("--max-requests", type=int, required=True, help="trần cứng số lượt generateContent")
    ap.add_argument("--concurrency", type=int, default=2)
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--no-semantic", action="store_true", help="không gọi Gemini embedding (BM25 thay thế)")
    ap.add_argument("--chroma-dir", type=Path, required=True, help="BẢN SAO chroma_db (không dùng bản thật)")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--retry-failed", action="store_true", help="chạy lại các kết quả lỗi LLM (vd. 429) khi quota đã hồi")
    ap.add_argument("--stop-after-rate-limits", type=int, default=3, help="dừng gửi request sau N lỗi 429 liên tiếp")
    a = ap.parse_args()

    if a.chroma_dir.resolve() == (ROOT / "chroma_db").resolve():
        print("Từ chối: --chroma-dir phải là bản sao, không phải chroma_db thật.")
        return 2
    os.environ["CHROMA_DB_DIR"] = str(a.chroma_dir)
    os.environ.setdefault("SOAR_GEMINI_MAX_RETRIES", "2")
    os.environ.setdefault("SOAR_GEMINI_RETRY_BASE_SECONDS", "3")
    import soar.hybrid_rag as hr
    hr.CHROMA_SQLITE = a.chroma_dir / "chroma.sqlite3"  # BM25 corpus cũng đọc từ bản sao
    import graph_rag
    graph_rag.DB_DIR = str(a.chroma_dir)

    a.out_dir.mkdir(parents=True, exist_ok=True)
    snap_dir = a.out_dir / "retrieval_snapshots"
    snap_dir.mkdir(exist_ok=True)
    results_file = a.out_dir / "inference_results.jsonl"
    done: Dict[tuple, Dict[str, Any]] = {}
    if results_file.exists():
        for line in results_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                if a.retry_failed and not r.get("llm_succeeded"):
                    continue
                done[(r["alert_id"], r["prompt_version"], r["model_id"])] = r

    recs = load_dataset(a.dataset, [s.strip() for s in a.splits.split(",") if s.strip()], a.limit_per_split)
    if a.alert_ids:
        wanted = {x.strip() for x in a.alert_ids.split(",")}
        recs = [r for r in recs if r["alert_id"] in wanted]

    run_meta = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "model": a.model, "prompt_versions": a.prompt_versions, "splits": a.splits, "alerts": len(recs),
        "retrieval_version": _sha_files(RETRIEVAL_VERSION_FILES),
        "knowledge_snapshot": {
            "chroma_sqlite_sha256": hashlib.sha256((a.chroma_dir / "chroma.sqlite3").read_bytes()).hexdigest()[:16],
            "neo4j": "see evidence/05_knowledge_audit.json (218 nodes / 322 relationships at audit time)",
        },
        "max_requests": a.max_requests, "concurrency": a.concurrency,
        "retries": os.environ.get("SOAR_GEMINI_MAX_RETRIES"),
        "semantic_retrieval": not a.no_semantic,
    }

    # 1. Retrieval (tuần tự, cache)
    snaps: Dict[str, Dict[str, Any]] = {}
    emb_calls = 0
    for r in recs:
        existed = (snap_dir / f"{r['alert_id']}.json").exists()
        snaps[r["alert_id"]] = retrieve_snapshot(r, snap_dir, allow_semantic=not a.no_semantic)
        if not existed and not a.no_semantic and r and snaps[r["alert_id"]]["retrievers"][1].get("method") == "semantic_embedding":
            emb_calls += 1
    run_meta["embedding_requests_this_run"] = emb_calls

    # 2. Inference
    budget = Budget(a.max_requests)
    jobs = []
    for pv in [p.strip() for p in a.prompt_versions.split(",") if p.strip()]:
        for r in recs:
            key = (r["alert_id"], pv, a.model)
            if key in done and not a.force:
                continue
            jobs.append((r, pv))
    skipped_budget = 0
    new_results: List[Dict[str, Any]] = []
    lock = threading.Lock()

    consecutive_429 = [0]

    def _work(r, pv):
        if consecutive_429[0] >= a.stop_after_rate_limits:
            return None  # quota cạn: dừng sớm, không đốt request
        if not budget.take():
            return None
        out = run_one(r, snaps[r["alert_id"]], pv, a.model, timeout_s=a.timeout)
        with lock:
            consecutive_429[0] = consecutive_429[0] + 1 if out.get("error_category") == "rate_limit" else 0
        out["evaluation_split"] = r["evaluation_split"]
        out["retrieval_version"] = run_meta["retrieval_version"]
        out["knowledge_snapshot"] = run_meta["knowledge_snapshot"]
        with lock:
            with results_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(out, ensure_ascii=False, default=str) + "\n")
        return out

    with ThreadPoolExecutor(max_workers=max(1, min(4, a.concurrency))) as ex:
        futs = [ex.submit(_work, r, pv) for r, pv in jobs]
        for f in as_completed(futs):
            o = f.result()
            if o is None:
                skipped_budget += 1
            else:
                new_results.append(o)
                print(f"{o['alert_id']:>22} pv={o['prompt_version']} ok={o['llm_succeeded']} verdict={o['verdict']} "
                      f"conf={o['confidence']} lat={o['latency_ms']} in={o['input_token_count']} out={o['output_token_count']} "
                      f"err={o['error_category']}", flush=True)

    run_meta.update({
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "generate_requests_used": budget.used,
        "jobs_skipped_by_budget": skipped_budget,
        "jobs_skipped_cached": len([1 for pv in a.prompt_versions.split(",") for r in recs if (r["alert_id"], pv.strip(), a.model) in done]) if not a.force else 0,
        "new_results": len(new_results),
        "llm_failures": sum(1 for o in new_results if not o["llm_succeeded"]),
    })
    with (a.out_dir / "runs.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(run_meta, ensure_ascii=False) + "\n")
    print(json.dumps({k: run_meta[k] for k in ("generate_requests_used", "jobs_skipped_by_budget", "new_results", "llm_failures",
                                               "embedding_requests_this_run")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
