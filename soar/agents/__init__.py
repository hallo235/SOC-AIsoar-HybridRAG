"""Agent Core of SOC-AIsoar-HybridRAG (ADR-48): four role agents on one shared, governed runtime."""

from soar.agents.profiles import PROFILES, entitled_profiles, resolve_profile
from soar.agents.runtime import AgentAccessError, AgentRuntime, Identity

__all__ = ["PROFILES", "AgentAccessError", "AgentRuntime", "Identity", "entitled_profiles", "resolve_profile"]
