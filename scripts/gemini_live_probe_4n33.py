"""
scripts/gemini_live_probe_4n33.py — Mission 4N.33 Phase 1.

Kiểm chứng Gemini API THẬT bằng request nhỏ, không chứa dữ liệu nhạy cảm:
  1. Probe hợp lệ qua chính ``GeminiProvider`` của dự án (đúng đường code production).
  2. (tùy chọn --invalid-key-check) 1 request với khóa giả để xác minh phân loại lỗi ``auth``.

Không bao giờ in/ghi API key. Kết quả ghi JSON vào --out.
Yêu cầu: GOOGLE_API_KEY/GEMINI_API_KEY có trong môi trường hoặc .env.

    python scripts/gemini_live_probe_4n33.py --out docs/engineering/mission_4n33/evidence/gemini_live_probe.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env", override=False)

from soar.ai_analyst import classify_llm_error  # noqa: E402
from soar.llm_providers.gemini_provider import GeminiProvider  # noqa: E402

PROBE_PROMPT = 'Return exactly this JSON object and nothing else: {"probe": "ok", "sum": 2+3 evaluated as integer}'


def _key_fingerprint_safe() -> dict:
    key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""
    source = "GEMINI_API_KEY" if os.getenv("GEMINI_API_KEY") else ("GOOGLE_API_KEY" if os.getenv("GOOGLE_API_KEY") else None)
    # Chỉ ghi biến nào được dùng và việc có/không có khóa — KHÔNG ghi tiền tố/hậu tố/độ dài.
    return {"env_var_used": source, "key_present": bool(key)}


def probe(model: str) -> dict:
    prov = GeminiProvider(default_model=model)
    started = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()
    try:
        res = prov.generate(PROBE_PROMPT, model=model, temperature=0.0)
        raw_meta = getattr(res.raw_response, "response_metadata", {}) or {}
        return {
            "status": "SUCCESS",
            "started_at": started,
            "requested_model": model,
            "provider": res.provider,
            "model_canonical": res.model,
            "model_reported_by_api": raw_meta.get("model_name") or raw_meta.get("model"),
            "finish_reason": raw_meta.get("finish_reason"),
            "latency_ms": res.latency_ms,
            "usage": res.usage.to_dict() if hasattr(res.usage, "to_dict") else vars(res.usage),
            "estimated_cost_usd": res.estimated_cost_usd,
            "response_text": res.content[:300],
        }
    except Exception as exc:  # pragma: no cover - live path
        return {
            "status": "FAILED",
            "started_at": started,
            "requested_model": model,
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            "error_category": classify_llm_error(exc),
            "error_type": type(exc).__name__,
            # Thông điệp lỗi của SDK có thể chứa URL; không chứa khóa. Cắt ngắn để an toàn.
            "error_message": str(exc)[:300],
        }


def invalid_key_probe(model: str) -> dict:
    prov = GeminiProvider(api_key="INVALID-KEY-4N33-PROBE-000000000000", default_model=model)
    t0 = time.perf_counter()
    try:
        prov.generate("ping", model=model)
        return {"status": "UNEXPECTED_SUCCESS"}
    except Exception as exc:
        return {
            "status": "EXPECTED_FAILURE",
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            "error_category": classify_llm_error(exc),
            "error_type": type(exc).__name__,
            "error_message": str(exc)[:200],
        }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=__import__("soar.gemini_models", fromlist=["resolve"]).resolve("investigation"))
    ap.add_argument("--also-model", action="append", default=[], help="probe thêm model khác (tối đa 2)")
    ap.add_argument("--invalid-key-check", action="store_true")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    report = {
        "mission": "4N.33",
        "kind": "LIVE_GEMINI_PROBE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": {"os": platform.platform(), "python": platform.python_version()},
        "credential": _key_fingerprint_safe(),
        "probes": [],
    }
    if not report["credential"]["key_present"]:
        report["probes"].append({"status": "NOT_RUN", "reason": "Không có GEMINI_API_KEY/GOOGLE_API_KEY"})
    else:
        for m in [args.model] + args.also_model[:2]:
            report["probes"].append(probe(m))
        if args.invalid_key_check:
            report["invalid_key_check"] = invalid_key_probe(args.model)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(json.dumps({"probes": [{k: p.get(k) for k in ("status", "model_canonical", "model_reported_by_api", "latency_ms", "error_category")} for p in report["probes"]],
                      "invalid_key_check": (report.get("invalid_key_check") or {}).get("error_category")}, ensure_ascii=False))
    return 0 if all(p.get("status") == "SUCCESS" for p in report["probes"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
