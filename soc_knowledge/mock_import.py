"""In-memory import contract tests; this module never connects to Neo4j."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Sequence, Tuple


class MockKnowledgeStore:
    def __init__(self) -> None:
        self.entities: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
        self.relationships: Dict[Tuple[str, str, str, str, str, str, str], Dict[str, Any]] = {}

    def apply_transaction(self, operations: Sequence[Dict[str, Any]]) -> Dict[str, int]:
        for operation in operations:
            if operation.get("kind") not in {"entity", "relationship"}:
                raise ValueError("Mock import operation kind must be entity or relationship")
            if not operation.get("source_id") or not operation.get("source_version") or not operation.get("external_id"):
                raise ValueError("Every mock operation requires source_id, source_version and external_id")
            if operation["kind"] == "entity" and not operation.get("label"):
                raise ValueError("Mock entity operation requires label")
            if operation["kind"] == "relationship" and not all(operation.get(key) for key in ("relationship_type", "source_label", "source_external_id", "target_label", "target_external_id")):
                raise ValueError("Mock relationship operation requires an explicit type and both endpoints")

        entities_created = 0
        relationships_created = 0
        for operation in operations:
            if operation["kind"] == "entity":
                key = (operation["source_id"], operation["source_version"], operation["label"], operation["external_id"])
                if key not in self.entities:
                    self.entities[key] = dict(operation.get("properties") or {})
                    entities_created += 1
            else:
                key = (
                    operation["source_id"], operation["source_version"], operation["relationship_type"],
                    operation["source_label"], operation["source_external_id"],
                    operation["target_label"], operation["target_external_id"],
                )
                if key not in self.relationships:
                    self.relationships[key] = {}
                    relationships_created += 1
        return {"entities_created": entities_created, "relationships_created": relationships_created}


class MockKnowledgeImportRunner:
    """Simulate atomic bounded batches and resume checkpoints using only memory."""

    def __init__(self, store: MockKnowledgeStore | None = None) -> None:
        self.store = store or MockKnowledgeStore()
        self.completed_batches: Dict[str, set[str]] = {}

    @staticmethod
    def _batch_id(operations: Sequence[Dict[str, Any]]) -> str:
        payload = json.dumps([item["operation_id"] for item in operations], separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def run(
        self,
        run_id: str,
        operations: Sequence[Dict[str, Any]],
        *,
        batch_size: int = 100,
        fail_before_batch_index: int | None = None,
    ) -> Dict[str, Any]:
        if not run_id.strip():
            raise ValueError("run_id is required")
        if batch_size < 1:
            raise ValueError("batch_size must be positive")
        if any(not isinstance(item.get("operation_id"), str) or not item["operation_id"] for item in operations):
            raise ValueError("Each operation requires a stable operation_id")
        checkpoint = self.completed_batches.setdefault(run_id, set())
        entities_created = 0
        relationships_created = 0
        batches_applied = 0
        batches_skipped = 0
        batches = [operations[index:index + batch_size] for index in range(0, len(operations), batch_size)]
        for batch_index, batch in enumerate(batches):
            batch_id = self._batch_id(batch)
            if batch_id in checkpoint:
                batches_skipped += 1
                continue
            if fail_before_batch_index == batch_index:
                return {
                    "run_id": run_id,
                    "status": "PARTIAL_RESUMABLE",
                    "next_batch_index": batch_index,
                    "batches_applied": batches_applied,
                    "batches_skipped": batches_skipped,
                    "entities_created": entities_created,
                    "relationships_created": relationships_created,
                    "checkpointed_batch_count": len(checkpoint),
                    "mock_only": True,
                }
            result = self.store.apply_transaction(batch)
            checkpoint.add(batch_id)
            batches_applied += 1
            entities_created += result["entities_created"]
            relationships_created += result["relationships_created"]
        return {
            "run_id": run_id,
            "status": "MOCK_COMPLETE",
            "next_batch_index": None,
            "batches_applied": batches_applied,
            "batches_skipped": batches_skipped,
            "entities_created": entities_created,
            "relationships_created": relationships_created,
            "checkpointed_batch_count": len(checkpoint),
            "mock_only": True,
        }