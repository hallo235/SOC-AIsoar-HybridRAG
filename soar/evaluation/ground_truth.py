"""
soar/evaluation/ground_truth.py
Ground-Truth Isolation and Sidecar Evaluation Module.
Enforces strict separation between Operational Security Telemetry and Evaluation Ground Truth.
Ground truth metadata MUST NEVER:
1. Enter AI prompts or model completions.
2. Enter Hybrid RAG vector/lexical/graph queries.
3. Influence rule evaluation or risk scoring.
4. Dictate playbook selection or automated actions.
5. Appear in analyst-facing operational evidence records.
"""

from __future__ import annotations

import copy
import json
import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("soar.evaluation.ground_truth")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class GroundTruthSidecar:
    """Evaluation-only sidecar holding ground-truth labels and scenario metadata."""
    alert_id: str
    label: str  # "true_positive" | "benign"
    scenario: str  # "smb_bruteforce" | "post_exploitation_simulation" | "background"
    reason: str
    dataset_id: str
    extracted_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GroundTruthSidecar":
        return cls(
            alert_id=str(data.get("alert_id") or ""),
            label=str(data.get("label") or "unknown").lower(),
            scenario=str(data.get("scenario") or "unknown").lower(),
            reason=str(data.get("reason") or ""),
            dataset_id=str(data.get("dataset_id") or "wazuh_demo"),
            extracted_at=str(data.get("extracted_at") or utc_now_iso()),
        )


def split_ground_truth(
    raw_alert: Dict[str, Any],
    dataset_id: str = "wazuh_demo_20261111",
) -> Tuple[Dict[str, Any], Optional[GroundTruthSidecar]]:
    """
    Splits an incoming dataset record into:
    1. Operational Alert: Completely stripped of 'ground_truth' metadata.
    2. Ground Truth Sidecar: Preserved exclusively for the evaluation harness.
    """
    if not isinstance(raw_alert, dict):
        raise TypeError("raw_alert must be a dictionary")

    # Deep-copy to avoid modifying the input caller object
    operational = copy.deepcopy(raw_alert)
    gt_data = operational.pop("ground_truth", None)

    # Secondary sweep: ensure no nested ground_truth keys exist in data or root
    if isinstance(operational.get("data"), dict) and "ground_truth" in operational["data"]:
        operational["data"].pop("ground_truth", None)
    if isinstance(operational.get("raw_event"), dict) and "ground_truth" in operational["raw_event"]:
        operational["raw_event"].pop("ground_truth", None)

    sidecar = None
    if isinstance(gt_data, dict):
        alert_id = str(operational.get("id") or operational.get("alert_id") or operational.get("event_id") or "")
        sidecar = GroundTruthSidecar(
            alert_id=alert_id,
            label=str(gt_data.get("label") or "unknown").lower(),
            scenario=str(gt_data.get("scenario") or "unknown").lower(),
            reason=str(gt_data.get("reason") or ""),
            dataset_id=dataset_id,
            extracted_at=utc_now_iso(),
        )

    return operational, sidecar


class GroundTruthRegistry:
    """
    Isolated in-memory & file-backed evaluation registry.
    Completely isolated from operational recommendation and case stores.
    """

    def __init__(self, storage_dir: Optional[Path | str] = None):
        self._sidecars: Dict[str, GroundTruthSidecar] = {}  # alert_id -> sidecar
        self._by_run: Dict[str, Dict[str, GroundTruthSidecar]] = {}  # run_id -> {alert_id: sidecar}
        self.storage_dir = Path(storage_dir) if storage_dir else None

    def register(self, sidecar: GroundTruthSidecar, run_id: Optional[str] = None) -> None:
        if not sidecar.alert_id:
            raise ValueError("GroundTruthSidecar must have a non-empty alert_id")
        self._sidecars[sidecar.alert_id] = sidecar
        if run_id:
            if run_id not in self._by_run:
                self._by_run[run_id] = {}
            self._by_run[run_id][sidecar.alert_id] = sidecar

    def get(self, alert_id: str) -> Optional[GroundTruthSidecar]:
        return self._sidecars.get(alert_id)

    def get_run(self, run_id: str) -> Dict[str, GroundTruthSidecar]:
        return dict(self._by_run.get(run_id, {}))

    def count(self) -> int:
        return len(self._sidecars)

    def clear(self) -> None:
        self._sidecars.clear()
        self._by_run.clear()


# Global isolated evaluation registry singleton
evaluation_ground_truth_registry = GroundTruthRegistry()


def assert_ground_truth_isolation(
    operational_dict: Dict[str, Any],
    context_str: str = "",
) -> None:
    """
    Asserts that no ground-truth leakage exists in an operational payload or prompt.
    Raises AssertionError if any violation is detected.
    """
    serialized = json.dumps(operational_dict, default=str)
    assert '"ground_truth"' not in serialized, f"Ground truth leaked into operational dictionary! {context_str}"
    if context_str:
        assert "ground_truth" not in context_str.lower(), "Ground truth term detected in operational context/prompt!"
