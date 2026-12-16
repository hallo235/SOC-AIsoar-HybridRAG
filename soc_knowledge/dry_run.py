from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from collections import Counter
from datetime import datetime
from urllib.parse import urlparse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, TypeGuard

import yaml

from .catalog import KNOWLEDGE_ROOT, SOURCE_SPECS, resolve_knowledge_path
from soar.typing_utils import list_or


MAX_JSON_BYTES = 128 * 1024 * 1024
MAX_SIGMA_DIRECTORY_BYTES = 32 * 1024 * 1024
MAX_SIGMA_FILES = 200
MAX_PREVIEW = 5
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
STIX_ID = re.compile(r"^[a-z0-9-]+--[0-9a-f-]{36}$", re.IGNORECASE)
ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _valid_stix_id(value: Any, expected_type: Any) -> TypeGuard[str]:
    if not isinstance(value, str) or not STIX_ID.fullmatch(value):
        return False
    object_type, separator, uuid_text = value.partition("--")
    if not separator or object_type != expected_type:
        return False
    try:
        return str(uuid.UUID(uuid_text)) == uuid_text.lower()
    except ValueError:
        return False


def _stable_run_id() -> str:
    return f"kb-dry-{uuid.uuid4().hex[:12]}"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _aggregate_sha256(paths: Sequence[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(bytes.fromhex(_sha256(path)))
    return digest.hexdigest()


def _load_manifest(path: Path, is_directory: bool) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    candidates = [path / "knowledge-source.provenance.json"] if is_directory else [path.with_name(path.name + ".provenance.json")]
    manifest_path = next((item for item in candidates if item.is_file()), None)
    if manifest_path is None:
        return None, "No sidecar provenance manifest found. Record source version, retrieval time, URL, license and digest before any write."
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, "Provenance manifest is unreadable JSON."
    if not isinstance(manifest, dict):
        return None, "Provenance manifest must be a JSON object."
    required = ("source_version", "retrieved_at", "source_url", "license_id", "sha256")
    missing = [field for field in required if not isinstance(manifest.get(field), str) or not manifest[field].strip()]
    if missing:
        return manifest, "Provenance manifest is missing: " + ", ".join(missing)
    try:
        datetime.strptime(manifest["retrieved_at"], UTC_FORMAT)
    except ValueError:
        return manifest, "retrieved_at must use UTC format YYYY-MM-DDTHH:MM:SSZ."
    return manifest, None


def _selected_files(path: Path, source_id: str) -> Tuple[List[Path], List[str]]:
    if path.is_file():
        size = path.stat().st_size
        if size > MAX_JSON_BYTES:
            raise ValueError(f"Selected file is larger than the {MAX_JSON_BYTES // (1024 * 1024)} MiB dry-run limit")
        return [path], []
    if source_id != "sigma_rules":
        raise ValueError("Only Sigma supports an explicitly selected directory")
    files: List[Path] = []
    errors: List[str] = []
    root = KNOWLEDGE_ROOT.resolve()
    for current, dirnames, filenames in os.walk(path):
        current_path = Path(current)
        dirnames[:] = [name for name in dirnames if not name.startswith(".")]
        for filename in filenames:
            item = current_path / filename
            if item.suffix.lower() not in {".yaml", ".yml"} or any(part.startswith(".") for part in item.parts):
                continue
            if not (item.resolve() == root or root in item.resolve().parents):
                errors.append(f"Rejected symlink/path outside knowledge root: {item.name}")
                continue
            files.append(item)
            if len(files) > MAX_SIGMA_FILES:
                errors.append(f"Sigma directory exceeds the {MAX_SIGMA_FILES}-file dry-run limit; remaining files were not enumerated")
                files = files[:MAX_SIGMA_FILES]
                return sorted(files), errors
    files.sort()
    size = sum(item.stat().st_size for item in files)
    if size > MAX_SIGMA_DIRECTORY_BYTES:
        raise ValueError(f"Selected Sigma directory is larger than the {MAX_SIGMA_DIRECTORY_BYTES // (1024 * 1024)} MiB dry-run limit")
    return files, errors


def _read_json(path: Path) -> Dict[str, Any]:
    if path.stat().st_size > MAX_JSON_BYTES:
        raise ValueError("JSON source exceeds the bounded dry-run size limit")
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("Structured JSON root must be an object")
    return value


def _add_entity(entities: Dict[Tuple[str, str], Dict[str, Any]], label: str, external_id: str, properties: Dict[str, Any]) -> bool:
    key = (label, external_id)
    if key in entities:
        return False
    entities[key] = properties
    return True


def _parse_attack(bundle: Dict[str, Any]) -> Dict[str, Any]:
    objects = bundle.get("objects")
    errors: List[str] = []
    if bundle.get("type") != "bundle" or bundle.get("spec_version") != "2.1" or not isinstance(objects, list):
        return {
            "entities": {}, "relationships": Counter(), "accepted": 0, "rejected": 1,
            "ignored": 0, "duplicates": 0,
            "errors": ["Expected STIX 2.1 bundle JSON with an objects array."],
            "preview": [], "embedded_version": bundle.get("spec_version"),
            "record_versions_observed": [], "unresolved_references": [],
            "accepted_counts": {}, "ignored_details": [], "duplicate_details": [], "rejected_details": [],
        }

    entities: Dict[Tuple[str, str], Dict[str, Any]] = {}
    rejected = 0
    ignored = 0
    duplicates = 0
    accepted_objects: Dict[str, Dict[str, Any]] = {}
    stix_to_graph: Dict[str, Tuple[str, str]] = {}
    tactic_shortnames: Dict[str, Tuple[str, str]] = {}
    relation_objects: List[Dict[str, Any]] = []
    accepted_counts: Counter[str] = Counter()
    ignored_details: List[Dict[str, Any]] = []
    duplicate_details: List[Dict[str, Any]] = []
    rejected_details: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    supported = {
        "attack-pattern": "Technique",
        "x-mitre-tactic": "AttackTactic",
        "malware": "Malware",
        "tool": "Tool",
        "intrusion-set": "ThreatGroup",
        "campaign": "Campaign",
        "course-of-action": "Mitigation",
    }
    observed_versions: set[str] = set()
    for item in objects:
        if not isinstance(item, dict):
            rejected += 1
            rejected_details.append({"external_id": None, "type": None, "reason": "Object entry is not a JSON object."})
            continue
        stix_type = item.get("type")
        if stix_type == "relationship":
            relation_objects.append(item)
            continue
        label = supported.get(stix_type or "")
        if label is None:
            ignored += 1
            ignored_details.append({"external_id": item.get("id"), "type": stix_type, "reason": "STIX object type is not mapped by this initial knowledge schema."})
            continue
        external_id = item.get("id")
        if not _valid_stix_id(external_id, stix_type):
            rejected += 1
            reason = f"Missing or invalid STIX id for {stix_type}."
            errors.append(reason)
            rejected_details.append({"external_id": external_id, "type": stix_type, "reason": reason})
            continue
        if item.get("revoked") is True or item.get("x_mitre_deprecated") is True:
            ignored += 1
            ignored_details.append({
                "external_id": external_id,
                "type": stix_type,
                "reason": "Revoked STIX object." if item.get("revoked") is True else "Deprecated STIX object.",
            })
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            rejected += 1
            reason = "Missing required name/title."
            errors.append(f"{reason} ({external_id})")
            rejected_details.append({"external_id": external_id, "type": stix_type, "reason": reason})
            continue
        props = {"name": name.strip(), "external_id": external_id, "stix_type": stix_type}
        if stix_type == "attack-pattern":
            attack_id = next((reference.get("external_id") for reference in item.get("external_references", []) if isinstance(reference, dict) and reference.get("source_name") == "mitre-attack" and reference.get("external_id")), None)
            if not isinstance(attack_id, str) or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", attack_id):
                rejected += 1
                reason = "ATT&CK technique is missing a valid mitre-attack external_reference id."
                errors.append(f"{reason} ({external_id})")
                rejected_details.append({"external_id": external_id, "type": stix_type, "reason": reason})
                continue
            props["id"] = attack_id
            props["title"] = name.strip()
            if item.get("x_mitre_version"):
                observed_versions.add(str(item["x_mitre_version"]))
        if stix_type == "x-mitre-tactic":
            shortname = item.get("x_mitre_shortname")
            if isinstance(shortname, str) and shortname:
                tactic_shortnames[shortname] = (label, external_id)
        if not _add_entity(entities, label, external_id, props):
            duplicates += 1
            duplicate_details.append({"external_id": external_id, "type": stix_type, "identity": f"{label}:{external_id}"})
            continue
        accepted_objects[external_id] = item
        stix_to_graph[external_id] = (label, external_id)
        accepted_counts[label] += 1

    edge_keys: set[Tuple[str, str, str]] = set()
    rels: Counter[str] = Counter()
    for object_id, item in accepted_objects.items():
        if item.get("type") != "attack-pattern":
            continue
        for phase in item.get("kill_chain_phases", []) if isinstance(item.get("kill_chain_phases"), list) else []:
            if not isinstance(phase, dict) or phase.get("kill_chain_name") != "mitre-attack":
                continue
            target = tactic_shortnames.get(str(phase.get("phase_name") or ""))
            if target:
                edge_keys.add(("HAS_TACTIC", object_id, target[1]))

    seen_relationship_ids: set[str] = set()
    for relationship in relation_objects:
        if relationship.get("revoked") is True or relationship.get("x_mitre_deprecated") is True:
            ignored += 1
            ignored_details.append({
                "external_id": relationship.get("id"),
                "type": "relationship",
                "reason": "Revoked STIX relationship." if relationship.get("revoked") is True else "Deprecated STIX relationship.",
            })
            continue
        relationship_id = relationship.get("id")
        source_ref = relationship.get("source_ref")
        target_ref = relationship.get("target_ref")
        if not _valid_stix_id(relationship_id, "relationship") or not isinstance(source_ref, str) or not isinstance(target_ref, str):
            rejected += 1
            reason = "Malformed STIX relationship id or endpoint reference."
            errors.append(reason)
            rejected_details.append({"external_id": relationship_id, "type": "relationship", "reason": reason})
            continue
        if relationship_id in seen_relationship_ids:
            duplicates += 1
            duplicate_details.append({"external_id": relationship_id, "type": "relationship", "identity": relationship_id})
            continue
        seen_relationship_ids.add(relationship_id)
        source = stix_to_graph.get(source_ref)
        target = stix_to_graph.get(target_ref)
        relation_type = relationship.get("relationship_type")
        mapping = None
        if relation_type == "uses" and source and source[0] in {"ThreatGroup", "Malware", "Tool", "Campaign"} and target and target[0] == "Technique":
            mapping = "USES_TECHNIQUE"
        elif relation_type == "mitigates" and source and source[0] == "Mitigation" and target and target[0] == "Technique":
            mapping = "MITIGATES"
        elif relation_type == "subtechnique-of" and source and target and source[0] == target[0] == "Technique":
            mapping = "SUBTECHNIQUE_OF"
        if mapping and source and target:
            edge_keys.add((mapping, source[1], target[1]))
        elif isinstance(source_ref, str) or isinstance(target_ref, str):
            if relation_type in {"uses", "mitigates", "subtechnique-of"} and (not source or not target):
                unresolved.append({
                    "relationship_id": relationship_id,
                    "relationship_type": relation_type,
                    "source_ref": source_ref,
                    "target_ref": target_ref,
                    "reason": "One or both endpoints are absent, deprecated, revoked, or not mapped in this snapshot.",
                })
                ignored += 1
                ignored_details.append({"external_id": relationship_id, "type": "relationship", "reason": "Relationship endpoint unresolved; no edge estimated."})
            else:
                ignored += 1
                ignored_details.append({"external_id": relationship_id, "type": "relationship", "reason": f"STIX relationship type or endpoint labels are not mapped: {relation_type}."})

    for relation_type, _source_ref, _target_ref in edge_keys:
        rels[relation_type] += 1

    for key, props in list(entities.items()):
        if key[0] == "Technique":
            for reference in accepted_objects[key[1]].get("external_references", []):
                if isinstance(reference, dict) and reference.get("source_name") == "mitre-attack" and reference.get("external_id"):
                    props["attack_id"] = str(reference["external_id"])
                    break
    preview = [{"label": label, "external_id": external_id, "name": props.get("name")} for (label, external_id), props in list(entities.items())[:MAX_PREVIEW]]
    return {
        "entities": entities,
        "relationships": rels,
        "accepted": len(entities),
        "rejected": rejected,
        "ignored": ignored,
        "duplicates": duplicates,
        "errors": errors,
        "preview": preview,
        "embedded_version": str(bundle.get("spec_version") or "unknown"),
        "record_versions_observed": sorted(observed_versions),
        "unresolved_references": unresolved,
        "accepted_counts": dict(sorted(accepted_counts.items())),
        "ignored_details": ignored_details,
        "duplicate_details": duplicate_details,
        "rejected_details": rejected_details,
    }


def _parse_sigma(files: Sequence[Path]) -> Dict[str, Any]:
    entities: Dict[Tuple[str, str], Dict[str, Any]] = {}
    errors: List[str] = []
    rejected = 0
    duplicates = 0
    unresolved: set[str] = set()
    for path in files:
        try:
            payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            rejected += 1
            errors.append(f"{path.name}: YAML parse failed ({type(exc).__name__}).")
            continue
        if not isinstance(payload, dict):
            rejected += 1
            errors.append(f"{path.name}: a Sigma rule must be a YAML object.")
            continue
        rule_id = payload.get("id")
        title = payload.get("title")
        if not isinstance(rule_id, str) or not rule_id.strip() or not isinstance(title, str) or not title.strip():
            rejected += 1
            errors.append(f"{path.name}: missing Sigma rule id or title; non-rule YAML fixtures are not imported.")
            continue
        if not isinstance(payload.get("logsource"), dict) or not isinstance(payload.get("detection"), dict):
            rejected += 1
            errors.append(f"{path.name}: Sigma rule requires logsource and detection objects.")
            continue
        external_id = rule_id.strip().lower()
        props = {
            "external_id": external_id,
            "name": title.strip(),
            "level": str(payload.get("level") or "unknown"),
            "status": str(payload.get("status") or "unknown"),
            "author": str(payload.get("author") or "unknown"),
            "license": str(payload.get("license") or "DRL-1.1 (source default; verify individual rule metadata)"),
            "logsource": payload["logsource"],
        }
        if not _add_entity(entities, "DetectionRule", external_id, props):
            duplicates += 1
            continue
        tags = list_or(payload.get("tags"))
        for tag in tags:
            match = ATTACK_TAG.fullmatch(str(tag))
            if match:
                unresolved.add(match.group(1).upper())
    preview = [{"label": label, "external_id": external_id, "name": props.get("name")} for (label, external_id), props in list(entities.items())[:MAX_PREVIEW]]
    return {"entities": entities, "relationships": Counter(), "accepted": len(entities), "rejected": rejected, "ignored": 0, "duplicates": duplicates, "errors": errors, "preview": preview, "embedded_version": None, "record_versions_observed": [], "unresolved_references": sorted(unresolved)}


def _parse_nvd(document: Dict[str, Any]) -> Dict[str, Any]:
    entries = document.get("vulnerabilities")
    if not isinstance(entries, list) or document.get("format") != "NVD_CVE" or document.get("version") != "2.0":
        return {"entities": {}, "relationships": Counter(), "accepted": 0, "rejected": 1, "ignored": 0, "duplicates": 0, "errors": ["Expected NVD CVE API 2.0 JSON response with format=NVD_CVE, version=2.0 and vulnerabilities array."], "preview": [], "embedded_version": str(document.get("version") or "unknown"), "record_versions_observed": [], "unresolved_references": []}
    entities: Dict[Tuple[str, str], Dict[str, Any]] = {}
    rejected = 0
    duplicates = 0
    errors: List[str] = []
    for wrapper in entries:
        cve = wrapper.get("cve") if isinstance(wrapper, dict) else None
        cve_id = cve.get("id") if isinstance(cve, dict) else None
        if not isinstance(cve, dict) or not isinstance(cve_id, str) or not CVE_ID.fullmatch(cve_id):
            rejected += 1
            errors.append("NVD record is missing a valid CVE id.")
            continue
        descriptions = list_or(cve.get("descriptions"))
        english = next((entry.get("value") for entry in descriptions if isinstance(entry, dict) and entry.get("lang") == "en" and isinstance(entry.get("value"), str)), "")
        props = {"external_id": cve_id.upper(), "name": cve_id.upper(), "description": str(english)[:2000], "published": cve.get("published"), "last_modified": cve.get("lastModified"), "source_type": "NVD"}
        if not _add_entity(entities, "Vulnerability", cve_id.upper(), props):
            duplicates += 1
    preview = [{"label": label, "external_id": external_id, "name": props.get("name")} for (label, external_id), props in list(entities.items())[:MAX_PREVIEW]]
    return {"entities": entities, "relationships": Counter(), "accepted": len(entities), "rejected": rejected, "ignored": 0, "duplicates": duplicates, "errors": errors, "preview": preview, "embedded_version": str(document.get("version") or "2.0"), "record_versions_observed": [], "unresolved_references": []}


def _parse_kev(document: Dict[str, Any]) -> Dict[str, Any]:
    entries = document.get("vulnerabilities")
    if not isinstance(entries, list) or not isinstance(document.get("catalogVersion"), str):
        return {"entities": {}, "relationships": Counter(), "accepted": 0, "rejected": 1, "ignored": 0, "duplicates": 0, "errors": ["Expected CISA KEV JSON catalog with catalogVersion and vulnerabilities array."], "preview": [], "embedded_version": None, "record_versions_observed": [], "unresolved_references": []}
    entities: Dict[Tuple[str, str], Dict[str, Any]] = {}
    rejected = 0
    duplicates = 0
    errors: List[str] = []
    for entry in entries:
        cve_id = entry.get("cveID") if isinstance(entry, dict) else None
        if not isinstance(cve_id, str) or not CVE_ID.fullmatch(cve_id):
            rejected += 1
            errors.append("KEV record is missing a valid cveID.")
            continue
        props = {
            "external_id": cve_id.upper(),
            "name": cve_id.upper(),
            "description": str(entry.get("shortDescription") or entry.get("vulnerabilityName") or "")[:2000],
            "vendor_project": entry.get("vendorProject"),
            "product": entry.get("product"),
            "date_added": entry.get("dateAdded"),
            "required_action": entry.get("requiredAction"),
            "due_date": entry.get("dueDate"),
            "known_ransomware_campaign_use": entry.get("knownRansomwareCampaignUse"),
            "source_type": "CISA_KEV",
        }
        if not _add_entity(entities, "Vulnerability", cve_id.upper(), props):
            duplicates += 1
    preview = [{"label": label, "external_id": external_id, "name": props.get("name")} for (label, external_id), props in list(entities.items())[:MAX_PREVIEW]]
    return {"entities": entities, "relationships": Counter(), "accepted": len(entities), "rejected": rejected, "ignored": 0, "duplicates": duplicates, "errors": errors, "preview": preview, "embedded_version": document.get("catalogVersion"), "record_versions_observed": [], "unresolved_references": []}


def _summarize(source_id: str, files: Sequence[Path], parse_result: Dict[str, Any], manifest: Optional[Dict[str, Any]], manifest_error: Optional[str], path: Path, scan_errors: Sequence[str]) -> Dict[str, Any]:
    spec = SOURCE_SPECS[source_id]
    total_bytes = sum(item.stat().st_size for item in files)
    source_digest = _aggregate_sha256(files) if len(files) > 1 else _sha256(files[0])
    provenance_errors = []
    if manifest_error:
        provenance_errors.append(manifest_error)
    if manifest:
        if str(manifest.get("source_version", "")).strip().lower() in {"latest", "current", "master", "main", "develop", "head"}:
            provenance_errors.append("source_version must be an immutable release, commit, date range or snapshot identifier, not a floating branch name.")
        if manifest.get("license_id") != spec["license_id"]:
            provenance_errors.append("Manifest license_id differs from registered source license; manual review required.")
        if len(files) == 1 and manifest.get("sha256", "").lower() != source_digest:
            provenance_errors.append("Manifest sha256 does not match selected file.")
        if len(files) > 1 and manifest.get("sha256", "").lower() != source_digest:
            provenance_errors.append("Manifest sha256 does not match selected directory aggregate digest.")
        parsed_url = urlparse(str(manifest.get("source_url", "")))
        if parsed_url.scheme != "https" or parsed_url.hostname not in spec["allowed_source_hosts"]:
            provenance_errors.append("Manifest source_url must use HTTPS on a registered official source host.")
    entities: Dict[Tuple[str, str], Dict[str, Any]] = parse_result["entities"]
    graph_nodes = Counter(label for label, _external_id in entities)
    graph_nodes["KnowledgeSource"] += 1 if entities else 0
    relationship_counts: Counter[str] = Counter(parse_result["relationships"])
    if entities:
        relationship_counts["SOURCED_FROM"] += len(entities)
    preview = parse_result["preview"]
    errors = list(scan_errors) + list(parse_result["errors"]) + provenance_errors
    status = "READY_FOR_REVIEW" if parse_result["accepted"] and not errors else "BLOCKED" if not parse_result["accepted"] or provenance_errors else "PARTIAL"
    relative_path = path.relative_to(KNOWLEDGE_ROOT.resolve()).as_posix()
    ignored_details = parse_result.get("ignored_details", [])
    ignored_by_reason = Counter(item["reason"] for item in ignored_details)
    return {
        "run_id": _stable_run_id(),
        "source_id": source_id,
        "source_name": spec["name"],
        "format": spec["format"],
        "selected_path": relative_path,
        "file_count": len(files),
        "total_bytes": total_bytes,
        "sha256": source_digest,
        "source_version": manifest.get("source_version") if manifest else None,
        "embedded_version": parse_result.get("embedded_version"),
        "record_versions_observed": parse_result.get("record_versions_observed", []),
        "retrieved_at": manifest.get("retrieved_at") if manifest else None,
        "source_url": manifest.get("source_url") if manifest else None,
        "license_id": spec["license_id"],
        "license_note": spec["license_note"],
        "provenance_status": "COMPLETE" if manifest and not provenance_errors else "INCOMPLETE",
        "status": status,
        "accepted_records": parse_result["accepted"],
        "accepted_entities_by_label": dict(sorted(parse_result.get("accepted_counts", {}).items())),
        "rejected_records": parse_result["rejected"],
        "ignored_records": parse_result.get("ignored", 0),
        "ignored_by_reason": dict(sorted(ignored_by_reason.items())),
        "ignored_details": ignored_details[:200],
        "duplicates_in_source": parse_result["duplicates"],
        "duplicate_details": parse_result.get("duplicate_details", [])[:200],
        "rejected_details": parse_result.get("rejected_details", [])[:200],
        "estimated_entities_by_label": dict(sorted(graph_nodes.items())),
        "estimated_entity_count": sum(graph_nodes.values()),
        "estimated_relationships_by_type": dict(sorted(relationship_counts.items())),
        "estimated_relationship_count": sum(relationship_counts.values()),
        "unresolved_external_references": parse_result["unresolved_references"][:100],
        "preview": preview,
        "errors": errors[:200],
        "rejected_file_count": len(scan_errors),
        "db_reads": 0,
        "db_writes": 0,
        "vector_writes": 0,
        "network_calls": 0,
        "gemini_calls": 0,
        "write_eligible": False,
        "write_gate": "Owner approval of exact database, selected source/version and scope is still required.",
    }


def run_knowledge_dry_run(source_id: str, source_path: str) -> Dict[str, Any]:
    if source_id not in SOURCE_SPECS:
        raise ValueError("Unknown registered knowledge source")
    path = resolve_knowledge_path(source_id, source_path)
    manifest, manifest_error = _load_manifest(path, path.is_dir())
    files, scan_errors = _selected_files(path, source_id)
    if not files:
        raise ValueError("No supported source files found at the selected path")
    if source_id == "sigma_rules":
        result = _parse_sigma(files)
    else:
        if len(files) != 1:
            raise ValueError("This source type requires one selected structured JSON file per dry-run")
        document = _read_json(files[0])
        if source_id == "mitre_attack_enterprise":
            result = _parse_attack(document)
        elif source_id == "nvd_cve_2":
            result = _parse_nvd(document)
        elif source_id == "cisa_kev":
            result = _parse_kev(document)
        else:
            raise ValueError("No parser is registered for selected source")
    if manifest is None and result.get("embedded_version"):
        manifest_error = manifest_error or "Embedded data version found, but retrieval timestamp, source URL and source digest manifest are still required."
    return _summarize(source_id, files, result, manifest, manifest_error, path, scan_errors)