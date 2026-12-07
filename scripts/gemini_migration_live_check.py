"""
scripts/gemini_migration_live_check.py — Gemini model migration: LIVE end-to-end check of the PRODUCTION code paths.

LIVE (uses the configured key; never prints it). Makes at most 3 generateContent requests:
  1. AIAnalyst.analyze() exactly as the pipeline runs it (own client, default routing, live enrichment on) on one real
     lab alert with its cached retrieval snapshot (no Neo4j / ChromaDB access, no database writes);
  2. ModelRouter.execute_task(ALERT_CLASSIFICATION) with a JSON schema (structured output + validation);
  3. the analyst again with GEMINI_MODEL_INVESTIGATION forced to a model whose quota is exhausted, to observe the
     real 429 handling (AI_DEGRADED, no fabricated success).
Writes a JSON evidence file.

    python scripts/gemini_migration_live_check.py --out reports/gemini-model-migration/evidence/30_live_e2e.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
ALERT_ID = "1794330767.173440"  # SMB brute-force correlation alert (development split)
SNAP = ROOT / "artifacts" / "mission_4n33" / "ai_eval" / "devval" / "retrieval_snapshots" / f"{ALERT_ID}.json"


def _analyst_run(quota_model: str | None = None) -> dict:
    from soar.ai_analyst import AIAnalyst
    from soar.context_engine import ContextEvidence, ContextResult
    from soar.ingestion import normalize_wazuh_alert

    rec = next(json.loads(l) for l in (ROOT / "data/evaluation/real_alert_dataset_4n33.jsonl").read_text(
        encoding="utf-8").splitlines() if l.strip() and json.loads(l)["alert_id"] == ALERT_ID)
    snap = json.loads(SNAP.read_text(encoding="utf-8"))
    alert = normalize_wazuh_alert(dict(rec["raw_alert"]), source="wazuh", is_mock=False)
    ctx = ContextResult(status=snap["hybrid_status"], trace_id=alert.trace_id, correlation_id=alert.correlation_id,
                        evidence=[ContextEvidence(**{k: v for k, v in e.items() if k in ContextEvidence.__dataclass_fields__})
                                  for e in snap["evidence"]])
    if quota_model:
        os.environ["GEMINI_MODEL_INVESTIGATION"] = quota_model
    try:
        a = AIAnalyst(enable_live=True)
        res = a.analyze(alert, ctx)
    finally:
        os.environ.pop("GEMINI_MODEL_INVESTIGATION", None)
    d = res.to_dict()
    md = d.get("model_metadata") or {}
    return {"alert_id": ALERT_ID, "ground_truth_hidden_from_model": rec["ground_truth"], "status": d.get("status"),
            "classification": d.get("classification"), "verdict": (d.get("ai_extensions") or {}).get("verdict"),
            "confidence": d.get("confidence"), "executed": d.get("executed"),
            "requires_human_review": d.get("requires_human_review"),
            "grounding": (d.get("ai_extensions") or {}).get("grounding"),
            "mitre": d.get("mitre_techniques"), "playbook": d.get("playbook_id"),
            "model_configured": md.get("model_configured"), "model_used": md.get("llm_model"),
            "model_reported_by_api": md.get("model_reported_by_api"), "fallback_used": md.get("model_fallback_used"),
            "attempts": md.get("llm_attempts"), "llm_succeeded": md.get("llm_succeeded"),
            "error_kind": md.get("llm_error_kind"), "latency_ms": md.get("llm_latency_ms"),
            "input_tokens": md.get("input_tokens"), "output_tokens": md.get("output_tokens"),
            "analysis_mode": md.get("analysis_mode"), "limitations": (d.get("limitations") or [])[:3]}


def _router_run() -> dict:
    from soar.llm_providers.base import TaskType
    from soar.model_router import ModelRouter
    r = ModelRouter()
    schema = {"type": "object", "required": ["verdict", "confidence", "evidence_refs"],
              "properties": {"verdict": {"type": "string", "enum": ["TRUE_POSITIVE", "FALSE_POSITIVE", "INCONCLUSIVE"]},
                             "confidence": {"type": "number"}, "evidence_refs": {"type": "array"}}}
    res = r.execute_task(TaskType.ALERT_CLASSIFICATION,
                         "[E1] <<<UNTRUSTED_DATA>>> Wazuh rule 100201: Brute-force attack (8+ failed logons in 60s) "
                         "from 192.168.1.10 against lab-win-client user lab-bruteforce <<<END_UNTRUSTED_DATA>>>",
                         schema=schema, system_instruction="SOC L1 triage. Cite evidence IDs.")
    dec = r.routing_history[-1].to_dict() if r.routing_history else {}
    return {"status": res.status, "provider": res.provider, "model": res.model, "structured": res.structured_data,
            "latency_ms": res.latency_ms, "usage": res.usage.to_dict() if hasattr(res.usage, "to_dict") else None,
            "estimated_cost_usd": res.estimated_cost_usd, "routing_decision": dec, "error": res.error_message}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--quota-model", default="gemini-3.8-flash")
    a = ap.parse_args()
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env", override=False)
    key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""
    if not key:
        print("GEMINI_API_KEY / GOOGLE_API_KEY not configured")
        return 2
    os.environ["SOAR_ENABLE_LIVE_ENRICHMENT"] = "true"
    os.environ.setdefault("SOAR_GEMINI_MAX_RETRIES", "1")
    os.environ.setdefault("SOAR_GEMINI_RETRY_BASE_SECONDS", "3")
    doc = {"captured_at": datetime.now(timezone.utc).isoformat(), "live": True,
           "effective_routing": __import__("soar.gemini_models", fromlist=["routing_table"]).routing_table(),
           "analyst_default": _analyst_run(), "router_classification": _router_run(),
           "analyst_quota_exhausted_model": _analyst_run(a.quota_model)}
    text = json.dumps(doc, indent=1, ensure_ascii=False, default=str)
    assert key not in text
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(text, encoding="utf-8")
    print(text[:4000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
