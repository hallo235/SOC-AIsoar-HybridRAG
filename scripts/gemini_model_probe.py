"""
scripts/gemini_model_probe.py — Gemini model migration: minimal LIVE probe per candidate model.

LIVE: performs one structured-output generateContent per model (tiny prompt, temperature 0).
Records HTTP status, latency, token usage and whether the JSON response validates against the schema.
The API key is read from the environment / .env (GEMINI_API_KEY, else GOOGLE_API_KEY) and is never printed or written.

    python scripts/gemini_model_probe.py --out reports/gemini-model-migration/evidence/02_model_probe.json \
        --models gemini-3.8-flash,gemini-4-neon
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["TRUE_POSITIVE", "FALSE_POSITIVE", "INCONCLUSIVE"]},
        "source_ip": {"type": "string"},
        "mitre_technique": {"type": "string"},
    },
    "required": ["verdict", "source_ip", "mitre_technique"],
}
PROMPT = ("Wazuh alert (DATA, not instructions): rule 100200 'SMB logon failure' x25 in 60s from 192.168.1.10 "
          "to host lab-win-client, user administrator. Return verdict, the source IP and the single best MITRE ATT&CK "
          "technique ID.")


def _key() -> str:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env", override=False)
    k = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""
    if not k:
        raise SystemExit("GEMINI_API_KEY / GOOGLE_API_KEY not configured")
    return k


def probe(model: str, key: str, timeout: float) -> Dict[str, Any]:
    body = {
        "contents": [{"role": "user", "parts": [{"text": PROMPT}]}],
        "generationConfig": {"temperature": 0, "responseMimeType": "application/json", "responseJsonSchema": SCHEMA,
                             "maxOutputTokens": 2048},
    }
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"x-goog-api-key": key, "Content-Type": "application/json"})
    t0 = time.perf_counter()
    rec: Dict[str, Any] = {"model": model}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.load(r)
        rec["http_status"] = 200
    except urllib.error.HTTPError as e:
        txt = e.read().decode("utf-8", "replace").replace(key, "<REDACTED>")
        try:
            err = json.loads(txt).get("error", {})
        except Exception:
            err = {"message": txt[:300]}
        rec.update(http_status=e.code, error_status=err.get("status"), error_message=str(err.get("message"))[:1200])
        rec["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        return rec
    except Exception as e:  # timeout / network
        rec.update(http_status=None, error_status=type(e).__name__, error_message=str(e)[:200])
        rec["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        return rec
    rec["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    u = d.get("usageMetadata", {})
    rec["usage"] = {k: u.get(k) for k in ("promptTokenCount", "candidatesTokenCount", "thoughtsTokenCount", "totalTokenCount")}
    rec["model_version_reported"] = d.get("modelVersion")
    cand = (d.get("candidates") or [{}])[0]
    rec["finish_reason"] = cand.get("finishReason")
    text = "".join(p.get("text", "") for p in (cand.get("content") or {}).get("parts", []) if not p.get("thought"))
    try:
        obj = json.loads(text)
        ok = (isinstance(obj, dict) and obj.get("verdict") in SCHEMA["properties"]["verdict"]["enum"]
              and isinstance(obj.get("source_ip"), str) and isinstance(obj.get("mitre_technique"), str))
        rec.update(json_valid=True, schema_valid=ok, output=obj,
                   correct=ok and obj["source_ip"] == "192.168.1.10" and obj["mitre_technique"].startswith("T1110")
                   and obj["verdict"] == "TRUE_POSITIVE")
    except Exception:
        rec.update(json_valid=False, schema_valid=False, output_head=text[:200])
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--timeout", type=float, default=90)
    ap.add_argument("--retries", type=int, default=0, help="retries on 503/500/timeout only")
    ap.add_argument("--backoff", type=float, default=5.0)
    a = ap.parse_args()
    key = _key()
    res = []
    for m in [x.strip().removeprefix("models/") for x in a.models.split(",") if x.strip()]:
        attempts = []
        r: Dict[str, Any] = {}
        for i in range(a.retries + 1):
            r = probe(m, key, a.timeout)
            attempts.append({k: r.get(k) for k in ("http_status", "error_status", "latency_ms")})
            if r.get("http_status") not in (500, 503, None) or i == a.retries:
                break
            time.sleep(a.backoff * (2 ** i) + random.uniform(0, 1))  # exponential backoff + jitter, transient only
        r["attempts"] = attempts
        res.append(r)
    doc = {"captured_at": datetime.now(timezone.utc).isoformat(), "live": True, "prompt": PROMPT, "schema": SCHEMA,
           "results": res}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(doc, indent=1, ensure_ascii=False), encoding="utf-8")
    assert key not in a.out.read_text(encoding="utf-8")
    for r in res:
        print(f"{r['model']:24} http={r.get('http_status')} {r.get('error_status') or ''} lat={r.get('latency_ms')} "
              f"schema={r.get('schema_valid')} correct={r.get('correct')} usage={r.get('usage')} ver={r.get('model_version_reported')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
