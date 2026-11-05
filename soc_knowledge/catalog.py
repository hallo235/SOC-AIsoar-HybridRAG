from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse


BASE_DIR = Path(__file__).resolve().parent.parent
KNOWLEDGE_ROOT = BASE_DIR / "data" / "knowledge_sources"
MAX_CATALOG_FILES = 200

SOURCE_SPECS: Dict[str, Dict[str, Any]] = {
    "mitre_attack_enterprise": {
        "name": "MITRE ATT&CK Enterprise",
        "format": "STIX 2.1 bundle JSON",
        "official_url": "https://github.com/mitre-attack/attack-stix-data/tree/master/enterprise-attack",
        "allowed_source_hosts": ["github.com", "raw.githubusercontent.com"],
        "example_versioned_file": "enterprise-attack-19.2.json",
        "license_id": "MITRE-ATTACK-TERMS",
        "license_note": "MITRE license permits research, development and commercial use with required copyright/license attribution; review current terms before redistribution.",
        "entity_types": ["Technique", "AttackTactic", "Malware", "Tool", "ThreatGroup", "Campaign", "Mitigation"],
        "relationship_types": ["USES_TECHNIQUE", "MITIGATES", "SUBTECHNIQUE_OF", "HAS_TACTIC", "SOURCED_FROM"],
    },
    "sigma_rules": {
        "name": "SigmaHQ detection rules",
        "format": "Sigma YAML rule files",
        "official_url": "https://github.com/SigmaHQ/sigma/tree/master/rules",
        "allowed_source_hosts": ["github.com", "raw.githubusercontent.com"],
        "example_versioned_file": "explicit commit-pinned checkout required",
        "license_id": "DRL-1.1",
        "license_note": "SigmaHQ detection rules use Detection Rule License 1.1; preserve per-rule author attribution and inspect any rule-specific license metadata.",
        "entity_types": ["DetectionRule"],
        "relationship_types": ["DETECTS", "SOURCED_FROM"],
    },
    "nvd_cve_2": {
        "name": "NIST National Vulnerability Database CVE API",
        "format": "NVD CVE API 2.0 JSON response",
        "official_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "allowed_source_hosts": ["services.nvd.nist.gov", "nvd.nist.gov"],
        "example_versioned_file": "explicit bounded date-range/page response required",
        "license_id": "NIST-NVD-TERMS",
        "license_note": "Follow NVD Terms of Use, rate limits and requested prominent attribution: This product uses the NVD API but is not endorsed or certified by the NVD.",
        "entity_types": ["Vulnerability"],
        "relationship_types": ["SOURCED_FROM"],
    },
    "cisa_kev": {
        "name": "CISA Known Exploited Vulnerabilities catalog",
        "format": "CISA KEV JSON catalog",
        "official_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "allowed_source_hosts": ["www.cisa.gov", "cisa.gov", "github.com", "raw.githubusercontent.com"],
        "example_versioned_file": "known_exploited_vulnerabilities.json from cisagov/kev-data",
        "license_id": "CC0-1.0",
        "license_note": "CISA KEV data mirror states CC0 1.0; third-party links included in catalog retain their own terms.",
        "entity_types": ["Vulnerability"],
        "relationship_types": ["SOURCED_FROM"],
    },
}


def _is_within(path: Path, root: Path) -> bool:
    resolved = path.resolve()
    base = root.resolve()
    return resolved == base or base in resolved.parents


def source_catalog() -> Dict[str, Any]:
    local_files: List[Dict[str, Any]] = []
    if KNOWLEDGE_ROOT.exists():
        for current, dirnames, filenames in os.walk(KNOWLEDGE_ROOT):
            current_path = Path(current)
            depth = len(current_path.relative_to(KNOWLEDGE_ROOT).parts)
            dirnames[:] = [name for name in dirnames if not name.startswith(".") and depth < 5]
            for filename in filenames:
                path = current_path / filename
                if path.name.endswith(".provenance.json") or path.suffix.lower() not in {".json", ".yaml", ".yml"}:
                    continue
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                local_files.append({
                    "path": path.relative_to(BASE_DIR).as_posix(),
                    "size_bytes": size,
                    "format": path.suffix.lower().lstrip("."),
                })
                if len(local_files) >= MAX_CATALOG_FILES:
                    break
            if len(local_files) >= MAX_CATALOG_FILES:
                break
    return {
        "sources": [
            {"source_id": source_id, **spec}
            for source_id, spec in SOURCE_SPECS.items()
        ],
        "local_root": KNOWLEDGE_ROOT.relative_to(BASE_DIR).as_posix(),
        "local_root_exists": KNOWLEDGE_ROOT.exists(),
        "local_files": local_files,
        "truncated": len(local_files) >= MAX_CATALOG_FILES,
        "network_downloads_enabled": False,
        "automatic_dataset_ingestion": False,
    }


def resolve_knowledge_path(source_id: str, value: str) -> Path:
    if source_id not in SOURCE_SPECS:
        raise ValueError("Unknown registered knowledge source")
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = BASE_DIR / candidate
    resolved = candidate.resolve()
    if not _is_within(resolved, KNOWLEDGE_ROOT):
        raise ValueError("Knowledge source path must be inside data/knowledge_sources")
    if not resolved.exists():
        raise FileNotFoundError("Selected knowledge source does not exist")
    if resolved.is_file():
        if resolved.suffix.lower() not in {".json", ".yaml", ".yml"}:
            raise ValueError("Only JSON or YAML structured knowledge exports are supported")
        return resolved
    if source_id != "sigma_rules":
        raise ValueError("Only an explicitly selected Sigma rule directory may be used as a directory source")
    return resolved