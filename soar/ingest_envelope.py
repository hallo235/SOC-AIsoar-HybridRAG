"""
Raw-ingest envelope for the durable queue (ADR-29).

The Wazuh webhook stores what it received inside an envelope in the existing `soar_ingest_queue.payload`
JSON column (no new table, no migration):

    {
      "_soar_envelope": "wazuh-raw/v1",
      "raw": <the received JSON object, never modified>,
      "raw_alert_key": "alert" | null,      # sender envelope {"source", "source_mode", "alert": {...}} vs bare alert
      "raw_body_sha256": "<sha256 of the exact request bytes>",
      "normalized": <NormalizedAlert dict from soar.ingestion.normalize_wazuh_alert, minus the raw copies> | null,
      "normalization_error": "<reason>" | null,
      "ingest": {"received_at", "source", "source_mode", "correlation_id"},
      "_ingest_provenance": {...}            # unchanged 4N.40 provenance record
    }

Every consumer goes through `raw_alert_of()` / `ingest_meta()`, which also accept the older plain payloads
(simulator, CLI replay, Indexer pull), so both formats coexist in one queue. Fingerprints are computed from
`raw_alert_of(payload)`, so wrapping an alert does not change its idempotency key.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

ENVELOPE_KEY = "_soar_envelope"
WAZUH_RAW_V1 = "wazuh-raw/v1"
# The normalized copy is stored without the two redacted duplicates of the raw alert; `raw` is the evidence.
_NORMALIZED_OMIT = ("original_source", "raw_event")


def is_envelope(payload: Any) -> bool:
    return (
        isinstance(payload, dict)
        and payload.get(ENVELOPE_KEY) == WAZUH_RAW_V1
        and isinstance(payload.get("raw"), dict)
    )


def build_wazuh_raw_envelope(
    received: Dict[str, Any],
    *,
    alert_key: Optional[str],
    body_sha256: str,
    normalized: Optional[Dict[str, Any]],
    normalization_error: Optional[str],
    provenance: Dict[str, Any],
    source: str,
    source_mode: str,
    correlation_id: Optional[str],
) -> Dict[str, Any]:
    return {
        ENVELOPE_KEY: WAZUH_RAW_V1,
        "raw": received,
        "raw_alert_key": alert_key,
        "raw_body_sha256": body_sha256,
        "normalized": (
            {k: v for k, v in normalized.items() if k not in _NORMALIZED_OMIT} if isinstance(normalized, dict) else None
        ),
        "normalization_error": normalization_error,
        "ingest": {
            "received_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "source": source,
            "source_mode": source_mode,
            "correlation_id": correlation_id,
        },
        "_ingest_provenance": provenance,
    }


def raw_alert_of(payload: Any) -> Any:
    """The alert object to normalize/fingerprint: the inner alert of an envelope, else the payload itself."""
    if not is_envelope(payload):
        return payload
    raw = payload["raw"]
    key = payload.get("raw_alert_key")
    if key:
        inner = raw.get(key)
        return inner if isinstance(inner, dict) else raw
    return raw


def ingest_meta(payload: Any) -> Dict[str, Any]:
    if not is_envelope(payload):
        return {}
    meta = payload.get("ingest")
    return dict(meta) if isinstance(meta, dict) else {}


NON_LIVE_FALLBACK = "simulation"


def effective_source_mode(raw_alert: Any, resolved: Optional[str], *, is_mock: bool) -> Optional[str]:
    """
    source_mode to stamp on the normalized alert (None = keep the alert's own label, pre-ADR-29 behaviour).

    Trust boundary (W-07): only the queue record decides liveness. `is_mock` is derived from the queue row
    (`source_mode != "live"`), never from payload content. When `is_mock` is True the result is never "live" —
    neither from `resolved` (e.g. `ingest.source_mode` inside a replayed/DLQ envelope) nor from a "live" claim
    inside the alert itself.

    When the record is non-mock, the channel's resolved mode wins when it is "live" (explicit + authenticated) or when
    the alert itself claims "live". A specific non-live label the alert carries (e.g. "dataset_replay") is kept.
    """
    declared = raw_alert.get("source_mode") if isinstance(raw_alert, dict) else None
    declared = declared.strip().lower() if isinstance(declared, str) else ""
    if is_mock:
        if resolved == "live" or (not resolved and declared == "live"):
            return NON_LIVE_FALLBACK
        if not resolved:
            return None
        return None if declared and declared != "live" else resolved
    if not resolved:
        return None
    if resolved == "live":
        return resolved
    if declared and declared != "live":
        return None
    return resolved


def event_id_of(payload: Any) -> Optional[str]:
    alert = raw_alert_of(payload)
    if not isinstance(alert, dict):
        return None
    if isinstance(alert.get("_source"), dict):  # Wazuh Indexer document
        alert = alert["_source"]
    value = alert.get("id") or alert.get("alert_id") or alert.get("event_id")
    return None if value is None or isinstance(value, (dict, list, bool)) else str(value)
