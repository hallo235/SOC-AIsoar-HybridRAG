"""
soar/prompts package
Reusable, token-optimized prompt architecture with shared security policies.
"""

from .templates import (
    PROMPT_VERSION,
    SHARED_SYSTEM_POLICY,
    INVESTIGATION_JSON_SCHEMA,
    FAST_TRIAGE_JSON_SCHEMA,
    build_compact_investigation_prompt,
    build_fast_triage_prompt,
)

__all__ = [
    "PROMPT_VERSION",
    "SHARED_SYSTEM_POLICY",
    "INVESTIGATION_JSON_SCHEMA",
    "FAST_TRIAGE_JSON_SCHEMA",
    "build_compact_investigation_prompt",
    "build_fast_triage_prompt",
]
