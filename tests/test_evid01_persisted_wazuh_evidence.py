"""EVID-01: the Wazuh health state survives an API restart (staging 2026-12-01 showed NO_EVIDENCE right after a patch
although hundreds of authenticated live alerts were stored)."""

from __future__ import annotations

import soar.integration_health as ih


def _wazuh(registry, now):
    out = ih.integration_health(registry=registry, now=now, tailscale_fn=lambda: {}, indexer_fn=lambda: {})
    return next(i for i in out["integrations"] if i["name"] == "wazuh")


def test_persisted_live_record_counts_after_restart(monkeypatch):
    monkeypatch.setenv("SOAR_HEALTH_PERSISTED_EVIDENCE", "true")
    monkeypatch.setattr(ih, "_persisted_evidence", {})
    now = 1_800_000_000.0
    fresh_registry = ih.IngressRegistry()  # a restarted API process: nothing accepted yet
    assert _wazuh(fresh_registry, now)["status"] == "NO_EVIDENCE"

    ih.register_persisted_evidence("wazuh", lambda: now - 60)
    w = _wazuh(fresh_registry, now)
    assert w["status"] == "RECEIVING" and w["evidence_source"] == "persisted_live_record"

    ih.register_persisted_evidence("wazuh", lambda: now - 7200)
    assert _wazuh(fresh_registry, now)["status"] == "STALE"


def test_lookup_failure_never_breaks_the_health_page(monkeypatch):
    monkeypatch.setenv("SOAR_HEALTH_PERSISTED_EVIDENCE", "true")
    monkeypatch.setattr(ih, "_persisted_evidence", {})

    def boom():
        raise RuntimeError("db down")
    ih.register_persisted_evidence("wazuh", boom)
    assert _wazuh(ih.IngressRegistry(), 1_800_000_000.0)["status"] == "NO_EVIDENCE"
