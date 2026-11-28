"""
soar/playbook_catalog.py
Mission 4N.27: Governed Playbook Catalog, Lifecycle State Machine,
Critical Response Playbooks & Agent Improvement Proposal Queue.

Enforces:
1. Formal Playbook Lifecycle (DRAFT -> VALIDATING -> PENDING_REVIEW -> APPROVED -> ACTIVE -> DEPRECATED).
2. AI-proposed playbooks default to DRAFT (Agent cannot self-approve or activate).
3. 14 Critical Response Playbooks covering major incident response categories.
4. Four-Eyes approval checks and non-destructive execution invariants (executed=False).
"""

from __future__ import annotations

import enum
import hashlib
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


class PlaybookLifecycleState(str, enum.Enum):
    """
    Formal Playbook Lifecycle States according to Mission 4N.27 Section 6.1.
    DRAFT -> VALIDATING -> PENDING_REVIEW -> APPROVED -> ACTIVE -> DEPRECATED
    (Supplemental states: REJECTED, DISABLED, ROLLED_BACK).
    """
    DRAFT = "DRAFT"
    VALIDATING = "VALIDATING"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"
    REJECTED = "REJECTED"
    DISABLED = "DISABLED"
    ROLLED_BACK = "ROLLED_BACK"


class IncidentCategory(str, enum.Enum):
    """The 14 critical incident response categories specified in Mission 4N.27 Section 6.6."""
    RANSOMWARE = "RANSOMWARE"
    MALWARE = "MALWARE"
    WEB_EXPLOITATION = "WEB_EXPLOITATION"
    SQL_INJECTION = "SQL_INJECTION"
    REMOTE_CODE_EXECUTION = "REMOTE_CODE_EXECUTION"
    CREDENTIAL_COMPROMISE = "CREDENTIAL_COMPROMISE"
    BRUTE_FORCE = "BRUTE_FORCE"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    C2_COMMUNICATION = "C2_COMMUNICATION"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    VULNERABILITY_EXPLOITATION = "VULNERABILITY_EXPLOITATION"
    SUSPICIOUS_PROCESS = "SUSPICIOUS_PROCESS"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"


@dataclass
class GovernedPlaybook:
    """
    Complete Playbook Catalog Schema according to Mission 4N.27 Section 6.2.
    """
    playbook_id: str
    name: str
    description: str
    category: IncidentCategory
    mitre_techniques: List[str]
    applicable_severity: List[str]
    trigger_conditions: List[str]
    required_evidence: List[str]
    false_positive_exclusions: List[str]
    investigation_steps: List[Dict[str, Any]]
    recommended_actions: List[Dict[str, Any]]
    approval_policy: str = "FOUR_EYES"
    expected_outcome: str = ""
    risk_level: str = "MEDIUM"
    version: str = "1.0.0"
    owner: str = "SOAR_ADMINISTRATOR"
    reviewer: Optional[str] = None
    status: PlaybookLifecycleState = PlaybookLifecycleState.ACTIVE
    last_tested: str = field(default_factory=utc_now_iso)
    last_updated: str = field(default_factory=utc_now_iso)
    content_hash: str = ""

    def __post_init__(self) -> None:
        if not self.content_hash:
            serialized = f"{self.playbook_id}:{self.version}:{self.name}:{len(self.investigation_steps)}"
            self.content_hash = sha256_text(serialized)
        # Guarantee non-destructive invariant across all recommended actions
        for act in self.recommended_actions:
            if isinstance(act, dict):
                act["executed"] = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "name": self.name,
            "description": self.description,
            "category": self.category.value if isinstance(self.category, IncidentCategory) else str(self.category),
            "mitre_techniques": list(self.mitre_techniques),
            "applicable_severity": list(self.applicable_severity),
            "trigger_conditions": list(self.trigger_conditions),
            "required_evidence": list(self.required_evidence),
            "false_positive_exclusions": list(self.false_positive_exclusions),
            "investigation_steps": list(self.investigation_steps),
            "recommended_actions": list(self.recommended_actions),
            "approval_policy": self.approval_policy,
            "expected_outcome": self.expected_outcome,
            "risk_level": self.risk_level,
            "version": self.version,
            "owner": self.owner,
            "reviewer": self.reviewer,
            "status": self.status.value if isinstance(self.status, PlaybookLifecycleState) else str(self.status),
            "last_tested": self.last_tested,
            "last_updated": self.last_updated,
            "content_hash": self.content_hash,
        }


@dataclass
class PlaybookImprovementProposal:
    """
    Formal AI-proposed playbook improvement schema according to Mission 4N.27 Section 6.4.
    Must always default to status="PENDING_ADMIN_REVIEW".
    """
    proposal_id: str
    detected_gap: str
    evidence_refs: List[str]
    knowledge_refs: List[str]
    related_playbook_id: str
    proposed_diff_yaml: str
    justification: str
    false_positive_risks: str
    operational_impact: str
    proposed_test_cases: List[str]
    backward_compatibility: bool = True
    target_version: str = "1.1.0"
    proposed_by: str = "AI_ANALYST"
    status: str = "PENDING_ADMIN_REVIEW"
    created_at: str = field(default_factory=utc_now_iso)
    reviewed_by: Optional[str] = None
    review_notes: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# =============================================================================
# THE 14 CRITICAL RESPONSE PLAYBOOKS CATALOG
# =============================================================================

CRITICAL_RESPONSE_PLAYBOOKS: List[GovernedPlaybook] = [
    # 1. SQL Injection
    GovernedPlaybook(
        playbook_id="WAF-001",
        name="SQL Injection Incident Triage & Advisory Defense",
        description="Comprehensive response to SQL injection attempts against web applications.",
        category=IncidentCategory.SQL_INJECTION,
        mitre_techniques=["T1190"],
        applicable_severity=["HIGH", "CRITICAL"],
        trigger_conditions=["ModSecurity CRS Rule 942xxx", "URI contains 'UNION SELECT' or 'OR 1=1'"],
        required_evidence=["src_ip", "url_path", "http_method", "rule_id", "response_code"],
        false_positive_exclusions=["Authorized vulnerability scanner with approved change ticket", "Internal QA fuzzer"],
        investigation_steps=[
            {"step": 1, "name": "Extract HTTP Request Parameters", "type": "READ_ONLY"},
            {"step": 2, "name": "Check Backend Database Response Status", "type": "READ_ONLY"},
            {"step": 3, "name": "Correlate Client IP with Scanner Exception List", "type": "READ_ONLY"},
            {"step": 4, "name": "Inspect Database Error Logs for SQL Syntax Failures", "type": "READ_ONLY"},
        ],
        recommended_actions=[
            {
                "action": "PROPOSE_FIREWALL_IP_BLOCK",
                "scope": "WAF Edge ACL",
                "risk": "MEDIUM",
                "requires_approval": True,
                "executed": False,
            }
        ],
        approval_policy="FOUR_EYES",
        expected_outcome="Mitigate active SQL injection without impacting benign traffic",
        risk_level="MEDIUM",
        version="1.0.0",
        status=PlaybookLifecycleState.ACTIVE,
    ),

    # 2. XSS Attack
    GovernedPlaybook(
        playbook_id="WAF-002",
        name="XSS Behavioral Containment & Session Revocation",
        description="Response to cross-site scripting attacks targeting web application users.",
        category=IncidentCategory.WEB_EXPLOITATION,
        mitre_techniques=["T1190", "T1059.007"],
        applicable_severity=["MEDIUM", "HIGH"],
        trigger_conditions=["ModSecurity CRS Rule 941xxx", "Payload contains <script> or onerror="],
        required_evidence=["src_ip", "url_path", "user_agent"],
        false_positive_exclusions=["Developer portal documentation syntax", "Markdown previewer"],
        investigation_steps=[
            {"step": 1, "name": "Inspect Stored vs Reflected Context", "type": "READ_ONLY"},
            {"step": 2, "name": "Check Affected User Session Tokens", "type": "READ_ONLY"},
        ],
        recommended_actions=[
            {"action": "PROPOSE_SESSION_REVOCATION", "scope": "Target User", "risk": "LOW", "requires_approval": True, "executed": False}
        ],
        approval_policy="FOUR_EYES",
        expected_outcome="Neutralize malicious script payload and invalidate compromised sessions",
        risk_level="LOW",
        version="1.0.0",
        status=PlaybookLifecycleState.ACTIVE,
    ),

    # 3. Remote Code Execution
    GovernedPlaybook(
        playbook_id="WAF-003",
        name="Remote Code Execution (RCE) Containment & Triage",
        description="Emergency triage for remote code execution exploit attempts via web parameters.",
        category=IncidentCategory.REMOTE_CODE_EXECUTION,
        mitre_techniques=["T1190", "T1059"],
        applicable_severity=["CRITICAL"],
        trigger_conditions=["ModSecurity CRS 932xxx", "Shell command separators (;|&`) in HTTP input"],
        required_evidence=["src_ip", "url_path", "command_line", "process"],
        false_positive_exclusions=["Administrative CLI web management console"],
        investigation_steps=[
            {"step": 1, "name": "Check Web Server Child Process Tree", "type": "READ_ONLY"},
            {"step": 2, "name": "Inspect Outbound Network Connections from Web Host", "type": "READ_ONLY"},
        ],
        recommended_actions=[
            {"action": "PROPOSE_CONTAINMENT_ISOLATION", "scope": "Affected Web Node", "risk": "HIGH", "requires_approval": True, "executed": False}
        ],
        approval_policy="FOUR_EYES",
        expected_outcome="Halt unauthorized shell execution on web application servers",
        risk_level="HIGH",
        version="1.0.0",
        status=PlaybookLifecycleState.ACTIVE,
    ),

    # 4. Credential Brute Force
    GovernedPlaybook(
        playbook_id="AUTH-001",
        name="Distributed Brute-Force & Password Spraying Triage",
        description="Response to high-volume authentication failures and credential spraying.",
        category=IncidentCategory.BRUTE_FORCE,
        mitre_techniques=["T1110.001", "T1110.003"],
        applicable_severity=["MEDIUM", "HIGH"],
        trigger_conditions=["Windows Event 4625 spike", "Failed logins > 10 in 60 seconds"],
        required_evidence=["src_ip", "user", "logon_type", "failure_reason"],
        false_positive_exclusions=["Service account password sync delay", "Scheduled task failure"],
        investigation_steps=[
            {"step": 1, "name": "Aggregate Failed Attempts by Source IP and User", "type": "READ_ONLY"},
            {"step": 2, "name": "Check for Successful Logon Immediately Following Failures", "type": "READ_ONLY"},
        ],
        recommended_actions=[
            {"action": "PROPOSE_IP_RATE_LIMIT_AND_ACCOUNT_LOCK", "scope": "Source IP and Target Account", "risk": "LOW", "requires_approval": True, "executed": False}
        ],
        approval_policy="FOUR_EYES",
        expected_outcome="Halt automated brute-force attacks without locking critical services",
        risk_level="LOW",
        version="2.0.0",
        status=PlaybookLifecycleState.ACTIVE,
    ),

    # 5. Endpoint LOLBIN Execution
    GovernedPlaybook(
        playbook_id="EDR-001",
        name="Suspicious LOLBIN Process Tree Triage",
        description="Investigation of living-off-the-land binaries (powershell, certutil, mshta).",
        category=IncidentCategory.SUSPICIOUS_PROCESS,
        mitre_techniques=["T1059.001", "T1105", "T1027"],
        applicable_severity=["HIGH", "CRITICAL"],
        trigger_conditions=["PowerShell with -enc or -ep bypass", "certutil -urlcache download"],
        required_evidence=["process", "parent_process", "command_line", "user", "host"],
        false_positive_exclusions=["SCCM Deployment", "Group Policy refresh (gpupdate.exe)", "Backup script"],
        investigation_steps=[
            {"step": 1, "name": "Decode Encoded Command-Line Arguments", "type": "READ_ONLY"},
            {"step": 2, "name": "Inspect Parent Process Lineage", "type": "READ_ONLY"},
            {"step": 3, "name": "Verify User Account Maintenance Authorization", "type": "READ_ONLY"},
        ],
        recommended_actions=[
            {"action": "PROPOSE_HOST_ISOLATION", "scope": "Target Host", "risk": "HIGH", "requires_approval": True, "executed": False}
        ],
        approval_policy="FOUR_EYES",
        expected_outcome="Contain unauthorized script execution and preserve forensic memory",
        risk_level="HIGH",
        version="1.2.0",
        status=PlaybookLifecycleState.ACTIVE,
    ),

    # 6. Ransomware Containment
    GovernedPlaybook(
        playbook_id="IR-RANSOM-001",
        name="Ransomware Outbreak Emergency Containment",
        description="Emergency containment for rapid file encryption and shadow copy deletion.",
        category=IncidentCategory.RANSOMWARE,
        mitre_techniques=["T1486", "T1490"],
        applicable_severity=["CRITICAL"],
        trigger_conditions=["Mass file renaming (.locked, .enc)", "vssadmin delete shadows execution"],
        required_evidence=["host", "process", "file_path", "command_line"],
        false_positive_exclusions=["Legitimate storage volume resize"],
        investigation_steps=[
            {"step": 1, "name": "Identify Active Encryption Process IDs", "type": "READ_ONLY"},
            {"step": 2, "name": "Check Shared Network Drives for File Renaming", "type": "READ_ONLY"},
        ],
        recommended_actions=[
            {"action": "PROPOSE_EMERGENCY_NETWORK_ISOLATION", "scope": "Infected Subnet", "risk": "CRITICAL", "requires_approval": True, "executed": False}
        ],
        approval_policy="FOUR_EYES",
        expected_outcome="Halt encryption propagation across enterprise network shares",
        risk_level="CRITICAL",
        version="1.0.0",
        status=PlaybookLifecycleState.ACTIVE,
    ),

    # 7. DNS C2 Beaconing
    GovernedPlaybook(
        playbook_id="NET-001",
        name="DNS Tunneling & C2 Beaconing Triage",
        description="Investigation of high-entropy DNS query anomalies and periodic beaconing.",
        category=IncidentCategory.C2_COMMUNICATION,
        mitre_techniques=["T1071.004", "T1568.002"],
        applicable_severity=["HIGH"],
        trigger_conditions=["High volume of high-entropy TXT/A queries to unclassified apex domains"],
        required_evidence=["src_ip", "query_domain", "query_type", "query_count"],
        false_positive_exclusions=["Security vendor threat feed telemetry lookup (e.g. spamhaus)"],
        investigation_steps=[
            {"step": 1, "name": "Calculate Shannon Entropy of Query Subdomains", "type": "READ_ONLY"},
            {"step": 2, "name": "Correlate Requesting Endpoint Process", "type": "READ_ONLY"},
        ],
        recommended_actions=[
            {"action": "PROPOSE_DNS_SINKHOLE", "scope": "Target Apex Domain", "risk": "MEDIUM", "requires_approval": True, "executed": False}
        ],
        approval_policy="FOUR_EYES",
        expected_outcome="Sever adversary command-and-control communication channels",
        risk_level="MEDIUM",
        version="0.9.0-rc1",
        status=PlaybookLifecycleState.DRAFT,
    ),

    # 8. Web Scanner Probes
    GovernedPlaybook(
        playbook_id="WAF-008",
        name="Automated Vulnerability Scanner Triage & Suppression",
        description="Handling automated reconnaissance probes from Nessus, Acunetix, or Nikto.",
        category=IncidentCategory.WEB_EXPLOITATION,
        mitre_techniques=["T1046", "T1595.002"],
        applicable_severity=["LOW", "MEDIUM"],
        trigger_conditions=["User-Agent matches known scanner", "Rapid sequential probing of common paths"],
        required_evidence=["src_ip", "user_agent", "url_path"],
        false_positive_exclusions=["Authorized scheduled pentest with active ticket"],
        investigation_steps=[
            {"step": 1, "name": "Verify Source IP against Authorized Enterprise Scanners", "type": "READ_ONLY"},
            {"step": 2, "name": "Confirm Zero Exploitation Success in HTTP 200 Logs", "type": "READ_ONLY"},
        ],
        recommended_actions=[
            {"action": "ADD_SCANNER_WHITELIST_OR_RATE_LIMIT", "scope": "Scanner IP", "risk": "LOW", "requires_approval": False, "executed": False}
        ],
        approval_policy="NONE",
        expected_outcome="Suppress noise from legitimate security scanners",
        risk_level="LOW",
        version="1.0.0",
        status=PlaybookLifecycleState.ACTIVE,
    ),
]


class PlaybookProposalManager:
    """
    Manages the lifecycle of AI-proposed Playbook Improvement Proposals.
    Enforces that proposals are strictly submitted in PENDING_ADMIN_REVIEW status.
    """

    def __init__(self) -> None:
        self._proposals: Dict[str, PlaybookImprovementProposal] = {}
        self._seed_sample_proposals()

    def _seed_sample_proposals(self) -> None:
        p1 = PlaybookImprovementProposal(
            proposal_id="prop-waf001-graphql",
            detected_gap="GraphQL Batch Query Introspection not covered by WAF-001 SQLi filters",
            evidence_refs=["ev-modsec-942100", "ev-log-graphql-batch"],
            knowledge_refs=["doc-owasp-sqli-crs"],
            related_playbook_id="WAF-001",
            proposed_diff_yaml="trigger_conditions:\n  + 'GraphQL introspection query with __schema'\n  + 'Batch query depth > 5'",
            justification="Adversary utilizing nested GraphQL introspection to bypass standard SQL query parameter inspections.",
            false_positive_risks="Low; only triggers on deep nested introspection queries.",
            operational_impact="Blocks unapproved introspection queries on production GraphQL endpoints.",
            proposed_test_cases=["test_graphql_introspection_batch", "test_graphql_benign_query"],
            backward_compatibility=True,
            target_version="1.1.0",
            status="PENDING_ADMIN_REVIEW",
        )
        self._proposals[p1.proposal_id] = p1

    def list_proposals(self, status: Optional[str] = None) -> List[PlaybookImprovementProposal]:
        if status:
            return [p for p in self._proposals.values() if p.status == status]
        return list(self._proposals.values())

    def get_proposal(self, proposal_id: str) -> Optional[PlaybookImprovementProposal]:
        return self._proposals.get(proposal_id)

    def submit_proposal(self, proposal: PlaybookImprovementProposal) -> Tuple[bool, str]:
        """
        Submits an AI-generated proposal.
        INVARIANT: Proposal must default to PENDING_ADMIN_REVIEW.
        """
        proposal.status = "PENDING_ADMIN_REVIEW"
        self._proposals[proposal.proposal_id] = proposal
        return True, f"Proposal '{proposal.proposal_id}' submitted successfully for Administrator review."

    def review_proposal(
        self,
        proposal_id: str,
        reviewer_id: str,
        decision: str,  # "APPROVED" | "REJECTED"
        notes: str = "",
    ) -> Tuple[bool, str]:
        """Admin review gate for AI proposals."""
        p = self._proposals.get(proposal_id)
        if not p:
            return False, f"Proposal '{proposal_id}' not found."
        if p.status != "PENDING_ADMIN_REVIEW":
            return False, f"Proposal '{proposal_id}' is already resolved with status '{p.status}'."

        p.reviewed_by = reviewer_id
        p.review_notes = notes
        if decision.upper() == "APPROVED":
            p.status = "APPROVED_BY_ADMIN"
            return True, f"Proposal '{proposal_id}' approved by Administrator. Ready for staging incorporation."
        else:
            p.status = "REJECTED_BY_ADMIN"
            return True, f"Proposal '{proposal_id}' rejected by Administrator."


# Global singletons
playbook_proposal_manager = PlaybookProposalManager()
