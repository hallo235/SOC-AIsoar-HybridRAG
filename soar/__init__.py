"""SOAR event pipeline.

The public names below are loaded lazily (PEP 562). Importing the package used to import the whole pipeline (Gemini
SDK, LangChain, graph RAG, ~2.3 s), so every `python -m soar …` command — even `--help` — paid that cost before doing
anything. `from soar import SOAROrchestrator` and `soar.SOAROrchestrator` still work exactly as before.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # static view only; at runtime the names below come from __getattr__
    from .ai_analyst import AIAnalyst, analyze_alert
    from .analyst_schemas import AnalystResult
    from .approval_store import ApprovalRecord, ApprovalStore
    from .audit import AuditTrail
    from .case_management import SOC1CaseManager, SOC1CaseResult
    from .context_engine import ContextEngine, ContextEvidence, ContextResult, enrich_context
    from .ingestion import ingest_wazuh_alert, ingest_wazuh_file, normalize_wazuh_alert
    from .orchestrator import OrchestrationResult, SOAROrchestrator
    from .rule_engine import RuleDecision, RuleEngine
    from .schemas import AuditRecord, NormalizedAlert, WorkflowEvent
    from .workflow import WorkflowStateMachine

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
__all__ = [  # literal so IDEs/type checkers see the public names; must list exactly the keys of _EXPORTS
    "AIAnalyst", "AnalystResult", "ApprovalRecord", "ApprovalStore", "AuditRecord", "AuditTrail", "ContextEngine",
    "ContextEvidence", "ContextResult", "NormalizedAlert", "OrchestrationResult", "RuleDecision", "RuleEngine",
    "SOAROrchestrator", "SOC1CaseManager", "SOC1CaseResult", "WorkflowEvent", "WorkflowStateMachine", "analyze_alert",
    "enrich_context", "ingest_wazuh_alert", "ingest_wazuh_file", "normalize_wazuh_alert",
]


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module 'soar' has no attribute {name!r}")
    value = getattr(importlib.import_module(module, __name__), name)
    globals()[name] = value
    return value


def __dir__() -> list:
    return sorted(set(globals()) | set(__all__))
