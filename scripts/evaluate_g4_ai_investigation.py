"""
G-4 measured evaluation (ADR-56): deterministic baseline vs Gemini + Hybrid RAG on labelled synthetic scenarios.

    python scripts/evaluate_g4_ai_investigation.py                 # deterministic only (no network)
    python scripts/evaluate_g4_ai_investigation.py --live-gemini   # + real Gemini calls (synthetic data only)

Isolation: IAM/usage DB → a temporary SQLite file, no PostgreSQL, no Neo4j, no ChromaDB files, no recommendation
store. With --live-gemini the API key comes from the environment/.env and is never printed. Results:
reports/evaluation/g4/g4_<timestamp>.json and .md.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _isolate(live: bool) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="g4_eval_ephemeral_"))
    os.environ.update({
        "IAM_DATABASE_URL": f"sqlite:///{(tmp / 'g4_eval_ephemeral_iam.db').as_posix()}",
        "SOAR_RECOMMENDATION_DB": str(tmp / "g4_eval_ephemeral_rec.db"), "CHROMA_DB_DIR": str(tmp / "no-chroma"),
        "NEO4J_URI": "", "NEO4J_PASSWORD": "", "NEO4J_USERNAME": "", "NEO4J_USER": "",
        "POSTGRES_HOST": "", "POSTGRES_PORT": "", "POSTGRES_DB": "", "POSTGRES_USER": "", "POSTGRES_PASSWORD": "",
        "SOAR_LLM_PSEUDONYMIZE_USERS": "true", "PYTHONIOENCODING": "utf-8",
    })
    if not live:
        os.environ.update({"GOOGLE_API_KEY": "", "GEMINI_API_KEY": ""})
    return tmp


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live-gemini", action="store_true", help="also run the live Gemini system (real API calls)")
    ap.add_argument("--out", default=str(ROOT / "reports" / "evaluation" / "g4"))
    args = ap.parse_args()
    _isolate(args.live_gemini)
    sys.path.insert(0, str(ROOT))
    from soar.ai_analyst import AIAnalyst
    from soar.evaluation.g4 import evaluate, markdown

    results = [evaluate("deterministic", AIAnalyst(enable_live=False))]
    if args.live_gemini:
        analyst = AIAnalyst(enable_live=True)
        if getattr(analyst, "client", None) is None:
            print("Gemini client not available (no API key) — live system NOT_TESTED", file=sys.stderr)
        else:
            results.append(evaluate("gemini", analyst))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"generated_at": stamp, "scenarios": "soar/evaluation/g4.py SCENARIOS (synthetic, labelled)",
            "isolation": "temp SQLite IAM/usage DB; static graph mapping; fixed corpus; no Neo4j/Chroma/PostgreSQL"}
    (out / f"g4_{stamp}.json").write_text(json.dumps({"meta": meta, "results": results}, ensure_ascii=False, indent=2,
                                                     default=str), encoding="utf-8")
    md = f"# G-4 evaluation {stamp}\n\n{meta['isolation']}\n\n" + markdown(results)
    (out / f"g4_{stamp}.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
