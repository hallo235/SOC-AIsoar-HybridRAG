import pytest

from soc_knowledge.mock_import import MockKnowledgeImportRunner, MockKnowledgeStore


def _operations():
    return [
        {"operation_id": "entity:T1059", "kind": "entity", "source_id": "attack-enterprise", "source_version": "v-fixture", "label": "Technique", "external_id": "T1059", "properties": {"title": "Synthetic technique"}},
        {"operation_id": "entity:TA0002", "kind": "entity", "source_id": "attack-enterprise", "source_version": "v-fixture", "label": "AttackTactic", "external_id": "TA0002", "properties": {"name": "Synthetic tactic"}},
        {"operation_id": "edge:T1059:TA0002", "kind": "relationship", "source_id": "attack-enterprise", "source_version": "v-fixture", "external_id": "T1059-TA0002", "relationship_type": "HAS_TACTIC", "source_label": "Technique", "source_external_id": "T1059", "target_label": "AttackTactic", "target_external_id": "TA0002"},
    ]


def test_mock_import_resumes_after_failed_batch_and_replays_idempotently():
    runner = MockKnowledgeImportRunner()
    operations = _operations()

    partial = runner.run("mock-run-1", operations, batch_size=2, fail_before_batch_index=1)
    assert partial["status"] == "PARTIAL_RESUMABLE"
    assert partial["checkpointed_batch_count"] == 1
    assert len(runner.store.entities) == 2
    assert len(runner.store.relationships) == 0

    resumed = runner.run("mock-run-1", operations, batch_size=2)
    assert resumed["status"] == "MOCK_COMPLETE"
    assert resumed["batches_skipped"] == 1
    assert resumed["entities_created"] == 0
    assert resumed["relationships_created"] == 1

    replay = runner.run("mock-run-1", operations, batch_size=2)
    assert replay["status"] == "MOCK_COMPLETE"
    assert replay["batches_skipped"] == 2
    assert replay["entities_created"] == replay["relationships_created"] == 0
    assert len(runner.store.entities) == 2
    assert len(runner.store.relationships) == 1
    assert replay["mock_only"] is True


def test_mock_batch_validation_fails_atomically():
    store = MockKnowledgeStore()
    operations = _operations()[:2] + [{"operation_id": "bad", "kind": "relationship", "source_id": "attack-enterprise", "source_version": "v-fixture", "external_id": "broken-edge"}]

    with pytest.raises(ValueError, match="requires an explicit type"):
        store.apply_transaction(operations)

    assert store.entities == {}
    assert store.relationships == {}


def test_mock_identity_is_version_scoped_for_immutable_snapshots():
    runner = MockKnowledgeImportRunner()
    v1 = _operations()[:1]
    v2 = [{**v1[0], "operation_id": "entity:T1059:v2", "source_version": "v-fixture-2", "properties": {"title": "Updated synthetic technique"}}]

    first = runner.run("source-v1", v1, batch_size=10)
    second = runner.run("source-v2", v2, batch_size=10)

    assert first["entities_created"] == second["entities_created"] == 1
    assert len(runner.store.entities) == 2