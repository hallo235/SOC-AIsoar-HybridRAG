"""
soar/governance/playbook_registry.py — governed playbooks are the ones the pipeline uses (PB-GOV-01, 2026-11-29).

Before: the governance registry (soar_playbook_* tables) and the pipeline were disconnected. The pipeline always read
the YAML files under playbooks/; drafting, publishing, activating or disabling a playbook in the console was stored but
changed nothing, the registry started empty ("Active Playbooks: 0" while ten WAF playbooks were in use), and the
"test" step marked any content TEST_PASSED without looking at it.

Now:
  * sync_repository_playbooks(): the playbooks reviewed in git are imported into the registry (idempotent, on start).
    WAF playbooks (approved, advisory) are imported PUBLISHED + ENABLED; EDR playbooks (lifecycle DRAFT) as DRAFT.
    A changed file becomes a new DRAFT version — never auto-activated; a playbook an administrator disabled is never
    re-enabled by a sync.
  * governed_playbook(): what the pipeline asks before using a playbook — the ENABLED version's content, or the fact
    that it is disabled (then neither its steps nor its containment action are proposed), or UNGOVERNED (no registry
    entry: repository file, labelled as such).
  * validate_playbook_yaml(): the real test behind TEST_PASSED (structure, identity, steps, advisory-only).
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("soar.governance.registry")

ROOT = Path(__file__).resolve().parents[2]
WAF_DIR = ROOT / "playbooks" / "waf"
ENDPOINT_MANIFEST = ROOT / "playbooks" / "endpoint" / "manifest.yaml"
LAB_DIR = ROOT / "playbooks" / "lab"
REPOSITORY_ACTOR = "repository-sync"
_UNSAFE_TRUE_KEYS = {"executed", "auto_execute", "allow_auto_execution", "allow_auto_blocking", "auto_block",
                     "automatic_execution"}
_CACHE_TTL_S = 10.0
_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_cache_lock = threading.Lock()


# ----------------------------------------------------------------------------------------------------------------
# validation (the real "test" step)
# ----------------------------------------------------------------------------------------------------------------

def _unsafe_flags(node: Any, path: str = "") -> List[str]:
    found: List[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if str(k).lower() in _UNSAFE_TRUE_KEYS and v is True:
                found.append(p)
            if str(k).lower() == "mode" and isinstance(v, str) and v.strip().upper() not in ("ADVISORY", "ADVISORY_ONLY"):
                found.append(f"{p}={v}")
            found.extend(_unsafe_flags(v, p))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            found.extend(_unsafe_flags(v, f"{path}[{i}]"))
    return found


def validate_playbook_yaml(content_yaml: str, expected_id: Optional[str] = None) -> Tuple[bool, List[str], Dict[str, Any]]:
    """Return (ok, errors, parsed). A playbook must parse, name itself, have steps and stay advisory-only."""
    import yaml

    errors: List[str] = []
    try:
        spec = yaml.safe_load(content_yaml or "")
    except yaml.YAMLError as exc:
        return False, [f"YAML does not parse: {str(exc).splitlines()[0]}"], {}
    if not isinstance(spec, dict):
        return False, ["the playbook must be a YAML mapping"], {}
    pid = str(spec.get("playbook_id") or spec.get("id") or "").strip()
    if not pid:
        errors.append("missing playbook_id")
    elif expected_id and pid != expected_id:
        errors.append(f"playbook_id '{pid}' does not match '{expected_id}'")
    if not str(spec.get("name") or "").strip():
        errors.append("missing name")
    steps = spec.get("analysis_steps") or spec.get("investigation_steps") or spec.get("steps")
    if not isinstance(steps, list) or not steps:
        errors.append("no steps (analysis_steps / investigation_steps / steps must be a non-empty list)")
    unsafe = _unsafe_flags(spec)
    if unsafe:
        errors.append("not advisory-only (SOAR never executes actions): " + ", ".join(unsafe[:5]))
    return not errors, errors, spec


# ----------------------------------------------------------------------------------------------------------------
# repository import
# ----------------------------------------------------------------------------------------------------------------

def repository_playbooks() -> List[Dict[str, Any]]:
    """Playbooks reviewed in git: WAF files (approved) and EDR manifest entries (DRAFT)."""
    import yaml

    items: List[Dict[str, Any]] = []
    try:
        manifest = yaml.safe_load((WAF_DIR / "manifest.yaml").read_text(encoding="utf-8")) or {}
    except Exception as exc:
        logger.warning("WAF manifest unreadable: %s", type(exc).__name__)
        manifest = {}
    for pb in manifest.get("playbooks") or []:
        f = WAF_DIR / str(pb.get("file") or "")
        if not pb.get("id") or not f.is_file():
            continue
        items.append({"playbook_id": pb["id"], "name": pb.get("name") or pb["id"],
                      "description": f"Repository playbook playbooks/waf/{f.name}",
                      "content_yaml": f.read_text(encoding="utf-8"), "lifecycle": "APPROVED",
                      "classification": "RESTRICTED" if str(pb.get("severity")).upper() == "CRITICAL" else "STANDARD"})
    # LAB-01: playbooks for the infrastructure lab scenarios (network / Active Directory), approved in git.
    try:
        lab = yaml.safe_load((LAB_DIR / "manifest.yaml").read_text(encoding="utf-8")) or {}
    except Exception:
        lab = {}
    for pb in lab.get("playbooks") or []:
        f = LAB_DIR / str(pb.get("file") or "")
        if not pb.get("id") or not f.is_file():
            continue
        items.append({"playbook_id": pb["id"], "name": pb.get("name") or pb["id"],
                      "description": f"Repository playbook playbooks/lab/{f.name}",
                      "content_yaml": f.read_text(encoding="utf-8"),
                      "lifecycle": str(lab.get("lifecycle_state") or "DRAFT").upper(),
                      "classification": "RESTRICTED" if str(pb.get("severity")).upper() == "CRITICAL" else "STANDARD"})
    try:
        edr = yaml.safe_load(ENDPOINT_MANIFEST.read_text(encoding="utf-8")) or {}
    except Exception:
        edr = {}
    for pb in edr.get("playbooks") or []:
        if not isinstance(pb, dict) or not pb.get("id"):
            continue
        items.append({"playbook_id": pb["id"], "name": pb.get("name") or pb["id"],
                      "description": "Repository playbook playbooks/endpoint/manifest.yaml (DRAFT)",
                      "content_yaml": yaml.safe_dump(pb, allow_unicode=True, sort_keys=False),
                      "lifecycle": str(pb.get("lifecycle_state") or edr.get("lifecycle_state") or "DRAFT").upper(),
                      "classification": "RESTRICTED"})
    return items


def sync_repository_playbooks(db: Any) -> Dict[str, Any]:
    from soar.governance.playbook_service import PlaybookGovernanceService as PGS
    from soar.iam.audit_logger import IAMAuditLogger
    from soar.iam.models import PlaybookActivation, PlaybookDefinition, PlaybookVersion, utc_now

    report: Dict[str, Any] = {"imported": [], "new_revisions": [], "unchanged": 0, "invalid": []}
    for item in repository_playbooks():
        pid, content = item["playbook_id"], item["content_yaml"]
        c_hash = PGS.compute_hash(content)
        version = f"repo-{c_hash[:8]}"
        ok, errors, _ = validate_playbook_yaml(content, expected_id=pid)
        if not ok:
            report["invalid"].append({"playbook_id": pid, "errors": errors})
        defn = db.query(PlaybookDefinition).filter(PlaybookDefinition.playbook_id == pid).first()
        if defn is not None and db.query(PlaybookVersion).filter(
                PlaybookVersion.playbook_id == pid, PlaybookVersion.content_hash == c_hash).first():
            report["unchanged"] += 1
            continue
        approved = ok and item["lifecycle"] == "APPROVED"
        first_import = defn is None
        if first_import:
            defn = PlaybookDefinition(playbook_id=pid, name=item["name"], description=item["description"],
                                      current_version=version, status="DRAFT")
            db.add(defn)
            db.flush()
        ver = PlaybookVersion(
            playbook_id=pid, version=version, content_yaml=content, content_hash=c_hash,
            test_status="TEST_PASSED" if ok else "TEST_FAILED", security_classification=item["classification"],
            release_status="DRAFT", changelog=f"Imported from the git repository ({item['description']})")
        db.add(ver)
        if first_import and approved:
            ver.release_status, ver.published_at = "PUBLISHED", utc_now()
            db.add(PlaybookActivation(playbook_id=pid, version=version, status="ENABLED",
                                      scope={"environment": "all", "source": "repository"},
                                      reason="Imported from the reviewed git repository (advisory playbook)"))
            defn.status, defn.current_version = "ENABLED", version
            report["imported"].append(pid)
        elif first_import:
            report["imported"].append(pid)
        else:
            # A changed repository file is a new DRAFT version: an administrator decides whether to activate it.
            report["new_revisions"].append(f"{pid}:{version}")
        db.flush()
    if report["imported"] or report["new_revisions"]:
        IAMAuditLogger.log(db, action="PLAYBOOK_REPOSITORY_SYNC", resource_type="soar_playbook", result="SUCCESS",
                           actor_user_id=None, resource_id="repository",
                           metadata={k: v for k, v in report.items() if k != "unchanged"})
    invalidate_cache()
    return report


# ----------------------------------------------------------------------------------------------------------------
# what the pipeline asks
# ----------------------------------------------------------------------------------------------------------------

def invalidate_cache() -> None:
    with _cache_lock:
        _cache.clear()


def _lookup(playbook_id: str) -> Dict[str, Any]:
    from soar.iam.db import get_iam_db
    from soar.iam.models import PlaybookActivation, PlaybookDefinition, PlaybookVersion

    with get_iam_db() as db:
        defn = db.query(PlaybookDefinition).filter(PlaybookDefinition.playbook_id == playbook_id).first()
        if defn is None:
            return {"status": "UNGOVERNED", "playbook_id": playbook_id,
                    "note": "No registry entry: the repository file is used as-is."}
        act = (db.query(PlaybookActivation)
               .filter(PlaybookActivation.playbook_id == playbook_id, PlaybookActivation.status == "ENABLED")
               .order_by(PlaybookActivation.activated_at.desc()).first())
        if act is None:
            last = (db.query(PlaybookActivation).filter(PlaybookActivation.playbook_id == playbook_id)
                    .order_by(PlaybookActivation.activated_at.desc()).first())
            return {"status": defn.status if defn.status != "ENABLED" else "DISABLED", "playbook_id": playbook_id,
                    "reason": (last.reason if last else None) or "No enabled version.",
                    "disabled_at": last.disabled_at.isoformat() if last and last.disabled_at else None}
        ver = (db.query(PlaybookVersion)
               .filter(PlaybookVersion.playbook_id == playbook_id, PlaybookVersion.version == act.version).first())
        if ver is None:
            return {"status": "DISABLED", "playbook_id": playbook_id, "reason": "Enabled version is missing."}
        ok, errors, spec = validate_playbook_yaml(ver.content_yaml, expected_id=playbook_id)
        if not ok:
            return {"status": "INVALID", "playbook_id": playbook_id, "version": ver.version, "reason": "; ".join(errors)}
        return {"status": "ENABLED", "playbook_id": playbook_id, "version": ver.version,
                "content_hash": ver.content_hash, "activated_at": act.activated_at.isoformat() if act.activated_at else None,
                "spec": spec}


def governed_playbook(playbook_id: str) -> Dict[str, Any]:
    """Registry decision for one playbook (cached a few seconds; a registry outage never blocks triage)."""
    if not playbook_id:
        return {"status": "NONE"}
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(playbook_id)
        if hit and now - hit[0] < _CACHE_TTL_S:
            return hit[1]
    try:
        result = _lookup(playbook_id)
    except Exception as exc:  # registry unavailable: keep triaging with the repository file, say so
        logger.warning("playbook registry lookup failed for %s: %s", playbook_id, type(exc).__name__)
        result = {"status": "UNGOVERNED", "playbook_id": playbook_id, "note": "Registry unavailable."}
    with _cache_lock:
        _cache[playbook_id] = (now, result)
    return result


def is_usable(decision: Dict[str, Any]) -> bool:
    return decision.get("status") in ("ENABLED", "UNGOVERNED")
