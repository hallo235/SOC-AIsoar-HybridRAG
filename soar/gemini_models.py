"""
soar/gemini_models.py — the ONE place where Gemini model IDs for operational workloads are decided.

Gemini model migration (2026-11-26). Business logic must ask this module for a model instead of hard-coding IDs.

Resolution order for a workload (first non-empty wins):
  1. workload variable, e.g. GEMINI_MODEL_INVESTIGATION
  2. tier variable (backward compatible with Mission 4N.33): GEMINI_MODEL_FAST / GEMINI_MODEL_MEDIUM / GEMINI_MODEL_HIGH
  3. legacy GEMINI_MODEL — only for the investigation workload (it always meant "the AI Analyst model")
  4. the benchmarked default in DEFAULT_WORKLOAD_MODELS

Every value is canonicalised to "models/<id>" and must be a bare Gemini model ID (Gemini-only invariant). A value that
names a model Google has retired or removed for new keys (LEGACY_MODEL_SUCCESSORS) is IGNORED with a warning, so the
next source / the benchmarked default applies instead of failing every request with HTTP 404.

Evidence for the defaults: reports/gemini-model-migration/MODEL_SELECTION.md and MODEL_BENCHMARK.md.
"""
from __future__ import annotations

import logging
import os
import re
from enum import Enum
from typing import Dict, Optional, Tuple

logger = logging.getLogger("soar.gemini_models")


class Workload(str, Enum):
    INVESTIGATION = "investigation"        # SOC AI Analyst + multi-step / correlation / root-cause reasoning
    CLASSIFICATION = "classification"      # alert / severity classification, simple triage
    EXTRACTION = "extraction"              # IOC extraction, normalisation assist, JSON/schema extraction
    SUMMARIZATION = "summarization"        # short case / evidence summaries
    CYPHER = "cypher"                      # Graph RAG Cypher generation (always passed through cypher_guard)


# Defaults = strongest model VERIFIED with this project's key in the live benchmark of 2026-11-26, among models with
# Google's "Stable" badge. gemini-3.8-flash is the stronger model on paper but could not be verified: every request
# returned 503 "high demand" or 429 (free-tier quota: 20 requests), so it is NOT a default. Enable it, once billing is
# on and a live check passes, with GEMINI_MODEL_INVESTIGATION=gemini-3.8-flash (see MODEL_SELECTION.md).
STABLE_FLASH = "models/gemini-3.8-flash"
STABLE_FLASH_PREV = "models/gemini-3.6-flash"
STABLE_FLASH_LITE = "models/gemini-3.5-flash-lite"
STABLE_FLASH_LITE_PREV = "models/gemini-3.1-flash-lite"

DEFAULT_WORKLOAD_MODELS: Dict[Workload, str] = {
    Workload.INVESTIGATION: STABLE_FLASH_LITE,
    Workload.CLASSIFICATION: STABLE_FLASH_LITE,
    Workload.EXTRACTION: STABLE_FLASH_LITE,
    Workload.SUMMARIZATION: STABLE_FLASH_LITE,
    Workload.CYPHER: STABLE_FLASH_LITE,
}

# One verified Gemini fallback per primary model. Used ONLY for transient unavailability (HTTP 503 / timeout) or
# model removal (HTTP 404) - never for 429 quota exhaustion (that is AI_DEGRADED, the durable queue retries later)
# and never to another provider. On 2026-11-26 the Flash models (3.8/3.6) returned 503 "high demand" repeatedly for
# this key while both Flash-Lite models answered, so every chain ends on a Flash-Lite model that was verified live.
# Disable with GEMINI_FALLBACK_ENABLED=false or override per workload with GEMINI_FALLBACK_MODEL_<WORKLOAD>.
DEFAULT_FALLBACKS: Dict[str, str] = {
    STABLE_FLASH: STABLE_FLASH_LITE,
    STABLE_FLASH_PREV: STABLE_FLASH_LITE,
    STABLE_FLASH_LITE: STABLE_FLASH_LITE_PREV,
    STABLE_FLASH_LITE_PREV: STABLE_FLASH_LITE,
}

WORKLOAD_ENV: Dict[Workload, str] = {w: f"GEMINI_MODEL_{w.name}" for w in Workload}
WORKLOAD_TIER: Dict[Workload, str] = {
    Workload.INVESTIGATION: "high",
    Workload.CLASSIFICATION: "fast",
    Workload.EXTRACTION: "fast",
    Workload.SUMMARIZATION: "fast",
    Workload.CYPHER: "medium",
}
TIER_ENV = {"fast": "GEMINI_MODEL_FAST", "medium": "GEMINI_MODEL_MEDIUM", "high": "GEMINI_MODEL_HIGH"}

# Retired / unavailable IDs -> successor named by Google (deprecations page and the HTTP 404 bodies returned to this
# project's key on 2026-11-26, evidence/02_model_probe.json). Informational: a retired ID found in configuration is
# ignored (the workload default applies) and this successor is only quoted in the warning.
LEGACY_MODEL_SUCCESSORS: Dict[str, str] = {
    "models/gemini-2.5-flash": "models/gemini-3.8-flash",       # 404 "no longer available to new users"; off 2026-12-01
    "models/gemini-2.5-pro": "models/gemini-3.8-flash",         # 404; shutdown 2026-12-01
    "models/gemini-2.5-flash-lite": "models/gemini-3.5-flash-lite",  # 404 for new users
    "models/gemini-3.5-flash": "models/gemini-3.6-flash",       # removed from AI Studio; API auto-routes to 3.6-flash
    "models/gemini-3.7-flash": "models/gemini-3.8-flash",       # removed from AI Studio; API auto-routes to 3.8-flash
    "models/gemini-3-flash-preview": "models/gemini-3.8-flash",
    "models/gemini-2.0-flash": "models/gemini-3.8-flash",
    "models/gemini-2.0-flash-lite": "models/gemini-3.5-flash-lite",
    "models/gemini-1.5-flash": "models/gemini-3.8-flash",
    "models/gemini-1.5-flash-8b": "models/gemini-3.5-flash-lite",
    "models/gemini-1.5-pro": "models/gemini-3.8-flash",
    "models/gemini-1.0-pro": "models/gemini-3.8-flash",
    "models/gemini-pro": "models/gemini-3.8-flash",
}
LEGACY_MODEL_REPLACEMENTS = LEGACY_MODEL_SUCCESSORS  # backward-compatible name


_WARNED: set = set()


def canonical(model_id: str) -> str:
    m = str(model_id or "").strip()
    return m if m.startswith("models/") else f"models/{m}"


def _accept(value: str, source: str) -> Optional[str]:
    v = (value or "").strip()
    if not v:
        return None
    if "gemini" not in v.lower() or re.search(r"[\s#\"']", v):
        logger.warning("Ignoring %s=%r: only a bare Gemini model ID is permitted.", source, v)
        return None
    c = canonical(v)
    if c in LEGACY_MODEL_SUCCESSORS:
        if (source, c) not in _WARNED:
            _WARNED.add((source, c))
            logger.warning("%s names retired/unavailable model %s (Google successor: %s); ignored, the configured "
                           "default applies. Update the configuration.", source, c, LEGACY_MODEL_SUCCESSORS[c])
        return None
    return c


def resolve(workload: Workload | str) -> str:
    """Model for a workload (see module docstring for precedence)."""
    w = Workload(workload)
    candidates = [(os.getenv(WORKLOAD_ENV[w], ""), WORKLOAD_ENV[w]),
                  (os.getenv(TIER_ENV[WORKLOAD_TIER[w]], ""), TIER_ENV[WORKLOAD_TIER[w]])]
    if w == Workload.INVESTIGATION:
        candidates.append((os.getenv("GEMINI_MODEL", ""), "GEMINI_MODEL"))
    for value, src in candidates:
        got = _accept(value, src)
        if got:
            return got
    return DEFAULT_WORKLOAD_MODELS[w]


def resolve_model_id(model_id: Optional[str], *, default_workload: Workload | str = Workload.INVESTIGATION) -> str:
    """Canonicalise an explicitly requested model (e.g. from config/UI) with legacy replacement; empty -> workload."""
    got = _accept(model_id or "", "requested model")
    return got or resolve(default_workload)


def fallback_for(model_id: str, workload: Workload | str | None = None) -> Optional[str]:
    """Verified same-provider fallback for transient/404 failures, or None when disabled/unknown."""
    if os.getenv("GEMINI_FALLBACK_ENABLED", "true").strip().lower() in {"0", "false", "no", "off"}:
        return None
    if workload is not None:
        override = _accept(os.getenv(f"GEMINI_FALLBACK_MODEL_{Workload(workload).name}", ""), "fallback override")
        if override:
            return override if override != canonical(model_id) else None
    fb = DEFAULT_FALLBACKS.get(canonical(model_id))
    return fb if fb and fb != canonical(model_id) else None


def routing_table() -> Dict[str, Dict[str, Optional[str]]]:
    """Effective routing (for health endpoints / docs). Contains model IDs only — never secrets."""
    out = {}
    for w in Workload:
        m = resolve(w)
        out[w.value] = {"model": m, "fallback": fallback_for(m, w), "env": WORKLOAD_ENV[w]}
    return out


def investigation_model_and_fallback() -> Tuple[str, Optional[str]]:
    m = resolve(Workload.INVESTIGATION)
    return m, fallback_for(m, Workload.INVESTIGATION)
