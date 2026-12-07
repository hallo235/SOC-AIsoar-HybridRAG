"""
scripts/documentation/validate_gemini_catalog.py
Mission 4N.22: Automated Documentation Drift Detection Tooling.
Validates that Google Gemini model identifiers referenced in canonical docs match
official production catalog entries in soar/llm_providers/gemini_provider.py and that
decommissioned/deprecated models are not presented as active inference targets.
Exits with 0 on success, or 1 if unapproved/hallucinated model identifiers are detected.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

try:
    from soar.llm_providers.base import ModelLifecycleState
    from soar.llm_providers.gemini_provider import GEMINI_MODEL_CATALOG, MODEL_ALIASES
except Exception as e:
    print(f"Error importing GEMINI_MODEL_CATALOG: {e}")
    sys.exit(1)

CANONICAL_DOCS = [
    # Mission 4N.41 canonical documentation set (docs/decisions/ADR.md ADR-28)
    "CLAUDE.md",
    "AGENTS.md",
    "README.md",
    "docs/PROJECT.md",
    "docs/STATE.md",
    "docs/HANDOFF.md",
    "docs/TASKS.md",
    "docs/architecture/ARCHITECTURE.md",
    "docs/architecture/DATA_FLOW.md",
    "docs/operations/RUNBOOK.md",
    "docs/operations/DEPLOYMENT.md",
    "docs/integrations/WAZUH.md",
    "docs/security/SECURITY.md",
    "docs/decisions/ADR.md",
]

# Regex matching gemini model patterns
GEMINI_REGEX = re.compile(r"""(?:models/)?(gemini-[a-zA-Z0-9\.\-]+)""")


def main() -> int:
    print("=" * 70)
    print("DRIFT DETECTION: VALIDATING GEMINI MODEL CATALOG REFERENCES")
    print(f"Repository Root: {REPO_ROOT}")
    print("=" * 70)

    target_files: list[Path] = []
    for rel_path in CANONICAL_DOCS:
        p = REPO_ROOT / rel_path
        if p.exists():
            target_files.append(p)

    m22_dir = REPO_ROOT / "docs" / "engineering" / "mission_4n22"
    if m22_dir.exists():
        for p in m22_dir.glob("*.md"):
            target_files.append(p)

    valid_canonical_ids = set(GEMINI_MODEL_CATALOG.keys())
    valid_aliases = set(MODEL_ALIASES.keys())

    violations: list[tuple[str, str, str]] = []

    for doc_path in target_files:
        content = doc_path.read_text(encoding="utf-8")
        lines = content.splitlines()
        for line_idx, line in enumerate(lines, start=1):
            # If line explicitly talks about decommissioned/rejected/legacy/deprecated models, allow audit mention
            line_lower = line.lower()
            is_audit_context = any(word in line_lower for word in [
                "decommission", "shut_down", "shut down", "deprecated", "synthetic legacy",
                "rejected", "legacy", "audit", "remediation", "alias", "unverified", "obsolete",
                "historical", "mission_4n22", "prior mission", "former", "superseded"
            ]) or "mission_4n22" in str(doc_path).lower() or "historical" in str(doc_path).lower()

            for match in GEMINI_REGEX.finditer(line):
                raw_model = match.group(0)
                model_name = match.group(1)
                # 4N.41: real model IDs carry a version number; skip path fragments such as
                # reports/gemini-model-migration/ that only look like an identifier.
                if not re.search(r"\d", model_name) or line[max(0, match.start() - 1):match.start()] == "/":
                    continue
                canonical_id = f"models/{model_name}" if not raw_model.startswith("models/") else raw_model

                if canonical_id in GEMINI_MODEL_CATALOG:
                    state = GEMINI_MODEL_CATALOG[canonical_id].lifecycle_state
                    if state in (ModelLifecycleState.SHUT_DOWN, ModelLifecycleState.DEPRECATED) and not is_audit_context:
                        violations.append((
                            str(doc_path.relative_to(REPO_ROOT)),
                            f"Line {line_idx}: {raw_model}",
                            f"Model is {state.name} but mentioned without explicit rejection/decommission context"
                        ))
                elif model_name in MODEL_ALIASES:
                    resolved = MODEL_ALIASES[model_name]
                    state = GEMINI_MODEL_CATALOG[resolved].lifecycle_state
                    if state in (ModelLifecycleState.SHUT_DOWN, ModelLifecycleState.DEPRECATED) and not is_audit_context:
                        violations.append((
                            str(doc_path.relative_to(REPO_ROOT)),
                            f"Line {line_idx}: {raw_model}",
                            f"Alias resolves to {resolved} which is {state.name}"
                        ))
                else:
                    # Model not in catalog at all!
                    if not is_audit_context:
                        violations.append((
                            str(doc_path.relative_to(REPO_ROOT)),
                            f"Line {line_idx}: {raw_model}",
                            "Unknown / unapproved Gemini model identifier not in GEMINI_MODEL_CATALOG"
                        ))

    print(f"Canonical Documents Audited: {len(target_files)}")
    print(f"Registered Production Models: {len([m for m, cap in GEMINI_MODEL_CATALOG.items() if cap.lifecycle_state in (ModelLifecycleState.STABLE, ModelLifecycleState.PREVIEW)])}")

    if violations:
        print(f"\n[FAIL] Found {len(violations)} Gemini model governance violations:")
        for doc, loc, reason in violations:
            print(f"  - {doc} -> {loc}: {reason}")
        return 1
    else:
        print("[PASS] All Gemini model references in canonical docs comply with GEMINI_MODEL_CATALOG.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
