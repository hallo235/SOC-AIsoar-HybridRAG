"""SOAR event pipeline.

The public names below are loaded lazily (PEP 562). Importing the package used to import the whole pipeline (Gemini
SDK, LangChain, graph RAG, ~2.3 s), so every `python -m soar …` command — even `--help` — paid that cost before doing
anything. `from soar import SOAROrchestrator` and `soar.SOAROrchestrator` still work exactly as before.
"""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS = {
    "AuditRecord": ".schemas",
    "NormalizedAlert": ".schemas",
    "WorkflowEvent": ".schemas",
    "AuditTrail": ".audit",
    "WorkflowStateMachine": ".workflow",
    "ingest_wazuh_alert": ".ingestion",
    "ingest_wazuh_file": ".ingestion",
    "normalize_wazuh_alert": ".ingestion",
    "ContextEngine": ".context_engine",
    "ContextEvidence": ".context_engine",
    "ContextResult": ".context_engine",
    "enrich_context": ".context_engine",
    "AnalystResult": ".analyst_schemas",
    "AIAnalyst": ".ai_analyst",
    "analyze_alert": ".ai_analyst",
    "RuleDecision": ".rule_engine",
    "RuleEngine": ".rule_engine",
    "SOC1CaseManager": ".case_management",
    "SOC1CaseResult": ".case_management",
    "ApprovalRecord": ".approval_store",
    "ApprovalStore": ".approval_store",
    "OrchestrationResult": ".orchestrator",
    "SOAROrchestrator": ".orchestrator",
}
# Deprecated aliases
_ALIASES = {"TheHiveConnector": "SOC1CaseManager", "TheHiveResult": "SOC1CaseResult"}

__all__ = sorted([*_EXPORTS, *_ALIASES])


def __getattr__(name: str) -> Any:
    target = _ALIASES.get(name, name)
    module = _EXPORTS.get(target)
    if module is None:
        raise AttributeError(f"module 'soar' has no attribute {name!r}")
    value = getattr(importlib.import_module(module, __name__), target)
    globals()[name] = value
    return value


def __dir__() -> list:
    return sorted(set(globals()) | set(__all__))
