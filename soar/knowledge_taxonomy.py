"""
soar/knowledge_taxonomy.py
Mission 4N.27: Comprehensive 15-Domain Security Knowledge Taxonomy,
Knowledge Document Lifecycle & Structured Metadata Model.

Defines:
1. 15 Security Knowledge Domains (MITRE ATT&CK, Threat Intel, Vulnerabilities, etc.).
2. Knowledge Document Lifecycle State Machine (DISCOVERED -> ACTIVE -> DEPRECATED).
3. Trust Levels and Provenance Governance.
4. Curated Multi-Domain Knowledge Base Chunks with SHA-256 integrity and entity mappings.
5. Hard-Negative Evaluation Scenarios.
"""

from __future__ import annotations

import enum
import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


class KnowledgeDomain(str, enum.Enum):
    """The 15 canonical security knowledge domains according to Mission 4N.27 Section 4.1."""
    ATTACK_TECHNIQUES = "ATTACK_TECHNIQUES"
    THREAT_INTELLIGENCE = "THREAT_INTELLIGENCE"
    VULNERABILITIES = "VULNERABILITIES"
    EXPLOITATION = "EXPLOITATION"
    WEB_SECURITY = "WEB_SECURITY"
    NETWORK_SECURITY = "NETWORK_SECURITY"
    ENDPOINT_SECURITY = "ENDPOINT_SECURITY"
    IDENTITY_SECURITY = "IDENTITY_SECURITY"
    CLOUD_SECURITY = "CLOUD_SECURITY"
    DETECTION_ENGINEERING = "DETECTION_ENGINEERING"
    INCIDENT_RESPONSE = "INCIDENT_RESPONSE"
    DEFENSIVE_CONTROLS = "DEFENSIVE_CONTROLS"
    SOC_OPERATIONS = "SOC_OPERATIONS"
    FALSE_POSITIVE_KNOWLEDGE = "FALSE_POSITIVE_KNOWLEDGE"
    PLAYBOOK_KNOWLEDGE = "PLAYBOOK_KNOWLEDGE"


class KnowledgeLifecycleStatus(str, enum.Enum):
    """
    Formal 7-stage lifecycle status for security knowledge documents:
    DISCOVERED -> INGESTED -> VALIDATED -> REVIEWED -> APPROVED -> ACTIVE -> DEPRECATED
    (Terminal failure states: REJECTED, QUARANTINED).
    """
    DISCOVERED = "DISCOVERED"
    INGESTED = "INGESTED"
    VALIDATED = "VALIDATED"
    REVIEWED = "REVIEWED"
    APPROVED = "APPROVED"
    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"
    REJECTED = "REJECTED"
    QUARANTINED = "QUARANTINED"


class TrustLevel(str, enum.Enum):
    """Provenance trust levels for security knowledge sources."""
    TIER_1_CANONICAL = "TIER_1_CANONICAL"          # MITRE ATT&CK, NIST, CISA KEV, NVD
    TIER_2_AUTHORITATIVE = "TIER_2_AUTHORITATIVE"  # SigmaHQ, OWASP, Vendor Official Docs
    TIER_3_COMMUNITY = "TIER_3_COMMUNITY"          # Atomic Red Team, Curated GitHub
    TIER_4_INTERNAL = "TIER_4_INTERNAL"            # Organization custom baselines & SOPs
    TIER_5_UNVERIFIED = "TIER_5_UNVERIFIED"        # Raw unverified feeds, community forum


@dataclass
class KnowledgeChunk:
    """
    Granular semantic chunk with complete metadata according to Mission 4N.27 Section 4.2.
    """
    document_id: str
    chunk_id: str
    knowledge_domain: KnowledgeDomain
    title: str
    content: str
    source_name: str
    source_url: str = ""
    source_version: str = "1.0"
    published_at: str = ""
    updated_at: str = ""
    ingested_at: str = field(default_factory=utc_now_iso)
    content_hash: str = ""
    license: str = "CC-BY-4.0"
    trust_level: TrustLevel = TrustLevel.TIER_1_CANONICAL
    confidence: float = 0.95
    language: str = "en"
    technique_ids: List[str] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    related_playbook_ids: List[str] = field(default_factory=list)
    review_status: str = "APPROVED"
    knowledge_status: KnowledgeLifecycleStatus = KnowledgeLifecycleStatus.ACTIVE
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.content_hash and self.content:
            self.content_hash = sha256_text(self.content)
        if not self.published_at:
            self.published_at = utc_now_iso()
        if not self.updated_at:
            self.updated_at = self.published_at

    def to_dict(self) -> Dict[str, Any]:
        return {
            "document_id": self.document_id,
            "chunk_id": self.chunk_id,
            "knowledge_domain": self.knowledge_domain.value if isinstance(self.knowledge_domain, KnowledgeDomain) else str(self.knowledge_domain),
            "title": self.title,
            "content": self.content,
            "source_name": self.source_name,
            "source_url": self.source_url,
            "source_version": self.source_version,
            "published_at": self.published_at,
            "updated_at": self.updated_at,
            "ingested_at": self.ingested_at,
            "content_hash": self.content_hash,
            "license": self.license,
            "trust_level": self.trust_level.value if isinstance(self.trust_level, TrustLevel) else str(self.trust_level),
            "confidence": round(float(self.confidence), 4),
            "language": self.language,
            "technique_ids": list(self.technique_ids),
            "cve_ids": list(self.cve_ids),
            "related_playbook_ids": list(self.related_playbook_ids),
            "review_status": self.review_status,
            "knowledge_status": self.knowledge_status.value if isinstance(self.knowledge_status, KnowledgeLifecycleStatus) else str(self.knowledge_status),
            "metadata": dict(self.metadata),
        }


# =============================================================================
# CURATED 15-DOMAIN SECURITY KNOWLEDGE BASE (OFFLINE CANONICAL REPOSITORY)
# =============================================================================

CURATED_KNOWLEDGE_BASE: List[KnowledgeChunk] = [
    # 1. ATTACK_TECHNIQUES (MITRE ATT&CK)
    KnowledgeChunk(
        document_id="doc-mitre-t1190",
        chunk_id="chunk-mitre-t1190-01",
        knowledge_domain=KnowledgeDomain.ATTACK_TECHNIQUES,
        title="MITRE ATT&CK T1190: Exploit Public-Facing Application",
        content=(
            "Adversaries may attempt to take advantage of a weakness in an Internet-facing computer or program "
            "using software, system, or service bugs, glitches, or vulnerabilities. Techniques include SQL injection, "
            "server-side template injection (SSTI), command injection, and deserialization flaws in web applications."
        ),
        source_name="MITRE ATT&CK Enterprise v14.1",
        source_url="https://attack.mitre.org/techniques/T1190/",
        source_version="v14.1",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=["T1190"],
        related_playbook_ids=["PB-WEB-SQLI", "WAF-001", "WAF-003"],
    ),
    KnowledgeChunk(
        document_id="doc-mitre-t1059",
        chunk_id="chunk-mitre-t1059-01",
        knowledge_domain=KnowledgeDomain.ATTACK_TECHNIQUES,
        title="MITRE ATT&CK T1059.001: Command and Scripting Interpreter: PowerShell",
        content=(
            "Adversaries may abuse PowerShell commands and scripts for execution. PowerShell is an interactive "
            "command-line interface and scripting environment included in the Windows operating system. "
            "Common adversary flags include -EncodedCommand (-enc), -ExecutionPolicy Bypass (-ep bypass), -NoProfile (-nop), "
            "and download cradles utilizing IEX (New-Object Net.WebClient).DownloadString."
        ),
        source_name="MITRE ATT&CK Enterprise v14.1",
        source_url="https://attack.mitre.org/techniques/T1059/001/",
        source_version="v14.1",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=["T1059.001", "T1059"],
        related_playbook_ids=["EDR-001"],
    ),
    KnowledgeChunk(
        document_id="doc-mitre-t1003",
        chunk_id="chunk-mitre-t1003-01",
        knowledge_domain=KnowledgeDomain.ATTACK_TECHNIQUES,
        title="MITRE ATT&CK T1003.001: OS Credential Dumping: LSASS Memory",
        content=(
            "Adversaries may attempt to extract credential material and password hashes from the Local Security "
            "Authority Subsystem Service (LSASS) process memory. Tools include Mimikatz (sekurlsa::logonpasswords), "
            "comsvcs.dll MiniDump exports via rundll32, procdump.exe, and Task Manager memory dump creation."
        ),
        source_name="MITRE ATT&CK Enterprise v14.1",
        source_url="https://attack.mitre.org/techniques/T1003/001/",
        source_version="v14.1",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=["T1003.001", "T1003"],
        related_playbook_ids=["EDR-001"],
    ),

    # 2. THREAT_INTELLIGENCE
    KnowledgeChunk(
        document_id="doc-ti-fin7",
        chunk_id="chunk-ti-fin7-01",
        knowledge_domain=KnowledgeDomain.THREAT_INTELLIGENCE,
        title="Threat Actor Profile: FIN7 (Carbanak Group)",
        content=(
            "FIN7 is a financially motivated threat group that targets the restaurant, hospitality, and retail sectors. "
            "They extensively use weaponized Office documents with VBA macros, PowerShell download cradles, and heavily "
            "obfuscated JScript loaders. Commonly known for Carbanak malware, SQL injection reconnaissance, and Cobalt Strike beacons."
        ),
        source_name="CISA Cybersecurity Advisory AA22-040A",
        source_url="https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-040a",
        source_version="2024.1",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=["T1059.001", "T1566.001"],
        related_playbook_ids=["EDR-001"],
    ),

    # 3. VULNERABILITIES (CVE / CVSS)
    KnowledgeChunk(
        document_id="doc-cve-2021-44228",
        chunk_id="chunk-cve-log4shell-01",
        knowledge_domain=KnowledgeDomain.VULNERABILITIES,
        title="CVE-2021-44228: Apache Log4j2 JNDI Remote Code Execution (Log4Shell)",
        content=(
            "Apache Log4j2 versions 2.0-beta9 to 2.14.1 JNDI features do not protect against attacker controlled LDAP "
            "and other JNDI related endpoints. An attacker who can control log messages or log message parameters can "
            "execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled. CVSS v3.1: 10.0 (CRITICAL)."
        ),
        source_name="NVD CVE Database",
        source_url="https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        source_version="NVD-2024",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        cve_ids=["CVE-2021-44228"],
        technique_ids=["T1190"],
        related_playbook_ids=["PB-WEB-CMDI", "WAF-003"],
    ),

    # 4. EXPLOITATION (Web Flaws & Proof of Concepts)
    KnowledgeChunk(
        document_id="doc-exp-sqli",
        chunk_id="chunk-exp-sqli-01",
        knowledge_domain=KnowledgeDomain.EXPLOITATION,
        title="Exploitation Mechanics: UNION-Based SQL Injection",
        content=(
            "In UNION-based SQL injection, an adversary appends the results from an injected query to the original query "
            "using the UNION operator. Successful exploitation requires determining the number of columns returned by the original query "
            "(via ORDER BY n) and determining column data types compatible with string extraction (e.g. UNION SELECT null, version(), null)."
        ),
        source_name="OWASP Testing Guide v4.2",
        source_url="https://owasp.org/www-project-web-security-testing-guide/",
        source_version="v4.2",
        trust_level=TrustLevel.TIER_2_AUTHORITATIVE,
        technique_ids=["T1190"],
        related_playbook_ids=["PB-WEB-SQLI", "WAF-001"],
    ),

    # 5. WEB_SECURITY (OWASP / CRS)
    KnowledgeChunk(
        document_id="doc-owasp-sqli-crs",
        chunk_id="chunk-owasp-sqli-crs-01",
        knowledge_domain=KnowledgeDomain.WEB_SECURITY,
        title="OWASP CRS Rule Family 942: SQL Injection Protection",
        content=(
            "OWASP ModSecurity Core Rule Set (CRS) 942xxx rules detect SQL injection patterns in request headers, "
            "cookies, query parameters, and POST bodies. Rule 942100 detects SQL keywords sequence; 942200 detects "
            "SQL comment evasion (-- and /*); 942300 detects conditional tautologies (' OR 1=1)."
        ),
        source_name="OWASP ModSecurity Core Rule Set v3.3",
        source_url="https://coreruleset.org/docs/",
        source_version="v3.3.4",
        trust_level=TrustLevel.TIER_2_AUTHORITATIVE,
        technique_ids=["T1190"],
        related_playbook_ids=["PB-WEB-SQLI", "WAF-001"],
    ),

    # 6. NETWORK_SECURITY
    KnowledgeChunk(
        document_id="doc-net-dns-c2",
        chunk_id="chunk-net-dns-c2-01",
        knowledge_domain=KnowledgeDomain.NETWORK_SECURITY,
        title="Network Security: DNS Tunneling and Domain Generation Algorithms (DGA)",
        content=(
            "Adversaries abuse DNS queries to exfiltrate data or maintain C2 channels via encoded subdomains "
            "(e.g. Base64 or Hex encoded labels queried to an authoritative nameserver under attacker control). "
            "Key detection indicators include high entropy in domain labels, unusually high volume of TXT queries, "
            "and long label lengths (> 50 bytes)."
        ),
        source_name="SANS Institute Network Security Guidance",
        source_url="https://www.sans.org/white-papers/34125/",
        source_version="2023.2",
        trust_level=TrustLevel.TIER_2_AUTHORITATIVE,
        technique_ids=["T1071.004", "T1568.002"],
        related_playbook_ids=["NET-001"],
    ),

    # 7. ENDPOINT_SECURITY
    KnowledgeChunk(
        document_id="doc-end-sysmon-proc",
        chunk_id="chunk-end-sysmon-proc-01",
        knowledge_domain=KnowledgeDomain.ENDPOINT_SECURITY,
        title="Endpoint Behavior: Windows Sysmon Event ID 1 (Process Creation)",
        content=(
            "Sysmon Event ID 1 logs process creation events with full command-line arguments, parent process name, "
            "parent command line, user logon ID, and cryptographic process image hashes (SHA256, MD5). "
            "Crucial for detecting LOLBIN process ancestry (e.g. cmd.exe spawned by w3wp.exe or sqlservr.exe)."
        ),
        source_name="Microsoft Learn: Sysmon Documentation",
        source_url="https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon",
        source_version="v14.0",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=["T1059", "T1190"],
        related_playbook_ids=["EDR-001"],
    ),

    # 8. IDENTITY_SECURITY
    KnowledgeChunk(
        document_id="doc-id-win-logon-fail",
        chunk_id="chunk-id-win-logon-fail-01",
        knowledge_domain=KnowledgeDomain.IDENTITY_SECURITY,
        title="Identity Security: Windows Security Event 4625 (Logon Failure)",
        content=(
            "Event ID 4625 documents an account logon failure. Crucial sub-status codes: 0xC000006A (incorrect password), "
            "0xC0000064 (user name does not exist), 0xC0000234 (user account currently locked out). "
            "A high frequency of 4625 with 0xC000006A against a single account indicates brute force; "
            "against multiple accounts with single attempts per account indicates password spraying."
        ),
        source_name="Microsoft Security Event Reference Guide",
        source_url="https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625",
        source_version="2024.1",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=["T1110.001", "T1110.003"],
        related_playbook_ids=["AUTH-001"],
    ),

    # 9. CLOUD_SECURITY
    KnowledgeChunk(
        document_id="doc-cloud-iam-privesc",
        chunk_id="chunk-cloud-iam-privesc-01",
        knowledge_domain=KnowledgeDomain.CLOUD_SECURITY,
        title="Cloud Security: IAM Misconfiguration & Privilege Escalation",
        content=(
            "Adversaries leverage overly permissive IAM roles (e.g. iam:PassRole, sts:AssumeRole) in cloud environments "
            "to escalate privileges from low-privilege service principals to administrative control. Mitigation requires "
            "least privilege policy boundaries, temporary credentials with short TTL, and CloudTrail anomaly monitoring."
        ),
        source_name="CISA Cloud Security Technical Reference Architecture",
        source_url="https://www.cisa.gov/cloud-security-technical-reference-architecture",
        source_version="v2.0",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=["T1078.004", "T1098"],
        related_playbook_ids=["AUTH-001"],
    ),

    # 10. DETECTION_ENGINEERING (Sigma Rules)
    KnowledgeChunk(
        document_id="doc-sigma-mimikatz",
        chunk_id="chunk-sigma-mimikatz-01",
        knowledge_domain=KnowledgeDomain.DETECTION_ENGINEERING,
        title="Sigma Detection: Mimikatz Command Line and LSASS Access",
        content=(
            "title: Mimikatz CommandLine Flags\n"
            "status: test\n"
            "description: Detects explicit Mimikatz command-line arguments including sekurlsa, lsadump, kerberos::ptt, and privilege::debug.\n"
            "detection:\n"
            "  selection:\n"
            "    CommandLine|contains:\n"
            "      - 'sekurlsa'\n"
            "      - 'lsadump'\n"
            "      - 'privilege::debug'\n"
            "  condition: selection\n"
            "level: critical"
        ),
        source_name="SigmaHQ Community Rules Repository",
        source_url="https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mimikatz_command_line.yml",
        source_version="2024.2",
        trust_level=TrustLevel.TIER_2_AUTHORITATIVE,
        technique_ids=["T1003.001"],
        related_playbook_ids=["EDR-001"],
    ),

    # 11. INCIDENT_RESPONSE (NIST SP 800-61)
    KnowledgeChunk(
        document_id="doc-nist-sp800-61",
        chunk_id="chunk-nist-sp800-61-01",
        knowledge_domain=KnowledgeDomain.INCIDENT_RESPONSE,
        title="NIST SP 800-61 Rev. 2: Computer Security Incident Handling Guide",
        content=(
            "The incident handling lifecycle consists of four major phases: 1. Preparation; 2. Detection and Analysis; "
            "3. Containment, Eradication, and Recovery; 4. Post-Incident Activity. Containment strategies must balance "
            "delaying attacker progress against the risk of disrupting legitimate critical business processes."
        ),
        source_name="NIST Special Publication 800-61 Rev 2",
        source_url="https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final",
        source_version="Rev 2",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=[],
        related_playbook_ids=["PB-WEB-SQLI", "EDR-001"],
    ),

    # 12. DEFENSIVE_CONTROLS (MITRE D3FEND)
    KnowledgeChunk(
        document_id="doc-d3fend-network-isolation",
        chunk_id="chunk-d3fend-network-isolation-01",
        knowledge_domain=KnowledgeDomain.DEFENSIVE_CONTROLS,
        title="MITRE D3FEND: D3-NI Network Traffic Isolation",
        content=(
            "Network Traffic Isolation is a defensive countermeasure that restricts network communication paths "
            "between infected systems and internal assets or external networks. Implemented via dynamic firewall access "
            "control lists (ACLs), host software firewalls, or quarantine VLAN redirection to halt lateral movement."
        ),
        source_name="MITRE D3FEND Matrix v0.10.0",
        source_url="https://d3fend.mitre.org/technique/d3f:NetworkTrafficIsolation/",
        source_version="v0.10.0",
        trust_level=TrustLevel.TIER_1_CANONICAL,
        technique_ids=["T1021", "T1071"],
        related_playbook_ids=["EDR-001", "NET-001"],
    ),

    # 13. SOC_OPERATIONS
    KnowledgeChunk(
        document_id="doc-soc-l1-sop",
        chunk_id="chunk-soc-l1-sop-01",
        knowledge_domain=KnowledgeDomain.SOC_OPERATIONS,
        title="SOC SOP: Standard Operating Procedure for L1 Triage & Escalation",
        content=(
            "SOC L1 Analysts are authorized exclusively to execute read-only investigation playbooks, inspect alert logs, "
            "correlate asset inventory, and verify change management tickets. Under no circumstances may an L1 Analyst "
            "approve or trigger host isolation or firewall block actions. Alerts with Critical severity or confirmed "
            "credential dumping must be immediately escalated to Senior SOC Analyst (L2) with structured evidence rationale."
        ),
        source_name="Enterprise SOC Governance SOP v3.1",
        source_url="internal://soc-sop/l1-triage",
        source_version="v3.1",
        trust_level=TrustLevel.TIER_4_INTERNAL,
        technique_ids=[],
        related_playbook_ids=["EDR-001", "AUTH-001"],
    ),

    # 14. FALSE_POSITIVE_KNOWLEDGE (Benign Patterns & Scanners)
    KnowledgeChunk(
        document_id="doc-fp-nessus-scanner",
        chunk_id="chunk-fp-nessus-scanner-01",
        knowledge_domain=KnowledgeDomain.FALSE_POSITIVE_KNOWLEDGE,
        title="False Positive Profile: Nessus / Qualys Vulnerability Scanner Baseline",
        content=(
            "Authorized vulnerability scanners routinely send SQL injection probes (' OR '1'='1), directory traversal "
            "patterns (../../etc/passwd), and common web fuzzing payloads. Indicators of authorized scanning: "
            "1. Source IP belongs to authorized scanner subnet (e.g. 10.0.100.0/24); "
            "2. User-Agent matches Nessus, Qualys, or Acunetix with authorized customer header; "
            "3. Active internal ticket approved in change management system (CHG-SCAN-*)."
        ),
        source_name="Enterprise False Positive Exception Catalog",
        source_url="internal://knowledge/fp-catalog/scanners",
        source_version="2024.3",
        trust_level=TrustLevel.TIER_4_INTERNAL,
        technique_ids=["T1190", "T1046"],
        related_playbook_ids=["WAF-001", "WAF-008"],
    ),
    KnowledgeChunk(
        document_id="doc-fp-admin-baseline",
        chunk_id="chunk-fp-admin-baseline-01",
        knowledge_domain=KnowledgeDomain.FALSE_POSITIVE_KNOWLEDGE,
        title="False Positive Profile: Windows Administrative Routine Tasks (gpupdate, defrag, sccm)",
        content=(
            "Windows administrative tasks frequently execute command interpreters in scheduled tasks or service accounts: "
            "1. 'gpupdate.exe /target:computer /force' executed by SYSTEM during Group Policy refresh; "
            "2. 'defrag.exe C: /U' scheduled monthly during maintenance; "
            "3. PowerShell commands querying asset inventory via Get-WmiObject or Get-Asset. "
            "These activities are BENIGN_ACTIVITY when executed by known administrative service accounts without external C2."
        ),
        source_name="Enterprise False Positive Exception Catalog",
        source_url="internal://knowledge/fp-catalog/admin-baseline",
        source_version="2024.3",
        trust_level=TrustLevel.TIER_4_INTERNAL,
        technique_ids=["T1059.001"],
        related_playbook_ids=["EDR-001"],
    ),

    # 15. PLAYBOOK_KNOWLEDGE
    KnowledgeChunk(
        document_id="doc-pb-waf-001",
        chunk_id="chunk-pb-waf-001-01",
        knowledge_domain=KnowledgeDomain.PLAYBOOK_KNOWLEDGE,
        title="Playbook Knowledge: WAF-001 SQL Injection Incident Triage & Advisory Defense",
        content=(
            "WAF-001 defines response procedures for web application SQL injection attacks: "
            "Step 1: Extract client IP, URI, payload, and ModSecurity rule ID (942xxx); "
            "Step 2: Inspect backend HTTP response code (403 Forbidden vs 200 OK with DB error); "
            "Step 3: Correlate source IP against authorized scanner exception list; "
            "Step 4: Propose advisory temporary IP block at WAF (requires Four-Eyes approval, executed: false)."
        ),
        source_name="SOAR Playbook Repository",
        source_url="internal://playbooks/waf-001",
        source_version="v1.0.0",
        trust_level=TrustLevel.TIER_2_AUTHORITATIVE,
        technique_ids=["T1190"],
        related_playbook_ids=["WAF-001", "PB-WEB-SQLI"],
    ),
]


class KnowledgeCatalog:
    """
    Searchable catalog and lifecycle management service for the 15-domain knowledge base.
    """

    def __init__(self, chunks: Optional[List[KnowledgeChunk]] = None) -> None:
        self._chunks: List[KnowledgeChunk] = list(chunks or CURATED_KNOWLEDGE_BASE)
        self._by_chunk_id: Dict[str, KnowledgeChunk] = {c.chunk_id: c for c in self._chunks}
        self._by_domain: Dict[KnowledgeDomain, List[KnowledgeChunk]] = {}
        for c in self._chunks:
            self._by_domain.setdefault(c.knowledge_domain, []).append(c)

    def get_by_id(self, chunk_id: str) -> Optional[KnowledgeChunk]:
        return self._by_chunk_id.get(chunk_id)

    def list_domains(self) -> List[Dict[str, Any]]:
        """Returns statistics across all 15 knowledge domains."""
        summary = []
        for domain in KnowledgeDomain:
            chunks = self._by_domain.get(domain, [])
            active_count = sum(1 for c in chunks if c.knowledge_status == KnowledgeLifecycleStatus.ACTIVE)
            summary.append({
                "domain": domain.value,
                "total_documents": len(chunks),
                "active_documents": active_count,
                "sample_sources": list(dict.fromkeys(c.source_name for c in chunks))[:3],
            })
        return summary

    def search_by_entity(
        self,
        technique_id: Optional[str] = None,
        cve_id: Optional[str] = None,
        playbook_id: Optional[str] = None,
        domain: Optional[KnowledgeDomain] = None,
    ) -> List[KnowledgeChunk]:
        """Finds knowledge chunks by explicit MITRE, CVE, or Playbook linkage."""
        matches: List[KnowledgeChunk] = []
        for c in self._chunks:
            if c.knowledge_status != KnowledgeLifecycleStatus.ACTIVE:
                continue
            if domain and c.knowledge_domain != domain:
                continue
            if technique_id and any(t.lower() == technique_id.lower() or t.split(".")[0].lower() == technique_id.split(".")[0].lower() for t in c.technique_ids):
                matches.append(c)
                continue
            if cve_id and any(cve.lower() == cve_id.lower() for cve in c.cve_ids):
                matches.append(c)
                continue
            if playbook_id and any(p.lower() == playbook_id.lower() for p in c.related_playbook_ids):
                matches.append(c)
                continue
        return matches

    def check_hard_negative(self, query: str, candidate_chunk: KnowledgeChunk) -> Tuple[bool, str]:
        """
        Hard-negative validation: checks if a candidate chunk matches keywords but is in the WRONG context.
        E.g., administrative script 'Get-Asset' matching 'PowerShell' vs attack cradle.
        """
        q_lower = query.lower()
        title_lower = candidate_chunk.title.lower()

        # Hard Negative Case 1: Administrative maintenance script vs Mimikatz/Exploit
        if ("gpupdate" in q_lower or "defrag" in q_lower or "get-asset" in q_lower) and any("t1003" in t.lower() for t in candidate_chunk.technique_ids):
            return True, "Hard Negative: Query is routine Windows maintenance, but chunk is credential dumping."

        # Hard Negative Case 2: Authorized scanner probe vs zero-day RCE
        if "nessus" in q_lower and candidate_chunk.knowledge_domain == KnowledgeDomain.EXPLOITATION:
            return True, "Hard Negative: Query is authorized vulnerability scan, but chunk describes active manual exploit."

        return False, ""


# Global singleton instance
knowledge_catalog = KnowledgeCatalog()
