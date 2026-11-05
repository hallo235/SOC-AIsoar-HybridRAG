"""SOAR event pipeline."""

from .schemas import AuditRecord, NormalizedAlert, WorkflowEvent
from .audit import AuditTrail
from .workflow import WorkflowStateMachine
from .ingestion import ingest_wazuh_alert, ingest_wazuh_file, normalize_wazuh_alert
from .context_engine import ContextEngine, ContextEvidence, ContextResult, enrich_context
from .analyst_schemas import AnalystResult
from .ai_analyst import AIAnalyst, analyze_alert
from .rule_engine import RuleDecision, RuleEngine
from .case_management import SOC1CaseManager, SOC1CaseResult
from .approval_store import ApprovalRecord, ApprovalStore
from .orchestrator import OrchestrationResult, SOAROrchestrator

# Deprecated aliases
TheHiveConnector = SOC1CaseManager
TheHiveResult = SOC1CaseResult

__all__ = [
    "AIAnalyst",
    "AnalystResult",
    "ApprovalRecord",
    "ApprovalStore",
    "AuditRecord",
    "AuditTrail",
    "ContextEngine",
    "ContextEvidence",
    "ContextResult",
    "NormalizedAlert",
    "OrchestrationResult",
    "RuleDecision",
    "RuleEngine",
    "SOC1CaseManager",
    "SOC1CaseResult",
    "SOAROrchestrator",
    "TheHiveConnector",
    "TheHiveResult",
    "WorkflowEvent",
    "WorkflowStateMachine",
    "analyze_alert",
    "enrich_context",
    "ingest_wazuh_alert",
    "ingest_wazuh_file",
    "normalize_wazuh_alert",
]
