"""
Wazuh timestamp parsing (production HTTP 500: `ValueError: Invalid isoformat string: '2026-11-27T17:59:28.760+0000'`).

Root cause: `soar/persistence/store.py:_utc_datetime` called `datetime.fromisoformat()` directly. Python 3.10 (Ubuntu
22.04) only accepts the `+hh:mm` offset form there; Python 3.11+ (the Windows dev machine) also accepts `+0000`.
These tests run the shared parser both with this interpreter's `fromisoformat` and with an emulation of the
Python 3.10 grammar, so the production failure mode is covered on any development Python.
"""

from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

import soar.timestamps as ts_mod
from soar.canonical_event import parse_to_utc_iso
from soar.correlation import parse_timestamp_epoch
from soar.timestamps import parse_timestamp_utc

INSTANT = datetime(2026, 11, 27, 17, 59, 28, 760000, tzinfo=timezone.utc)
REQUIRED_FORMATS = [
    "2026-11-27T17:59:28.760+0000",
    "2026-11-27T17:59:28+0000",
    "2026-11-27T17:59:28.760+00:00",
    "2026-11-27T17:59:28+00:00",
    "2026-11-27T17:59:28.760Z",
    "2026-11-27T17:59:28Z",
]

# Python 3.10 datetime.fromisoformat grammar: YYYY-MM-DD[*HH[:MM[:SS[.fff[fff]]]][+HH:MM[:SS[.ffffff]]]]
_PY310_GRAMMAR = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:.\d{2}(?::\d{2}(?::\d{2}(?:\.(?:\d{3}|\d{6}))?)?)?"
    r"(?:[+-]\d{2}:\d{2}(?::\d{2}(?:\.\d{6})?)?)?)?"
)


def py310_fromisoformat(text):
    if not isinstance(text, str) or not _PY310_GRAMMAR.fullmatch(text):
        raise ValueError(f"Invalid isoformat string: {text!r}")
    return datetime.fromisoformat(text)


@pytest.fixture(params=["this_python", "python_3_10"])
def interpreter(request, monkeypatch):
    if request.param == "python_3_10":
        monkeypatch.setattr(ts_mod, "_fromisoformat", py310_fromisoformat)
    return request.param


def _whole_second(dt):
    return dt.replace(microsecond=0)


# ── root cause ────────────────────────────────────────────────────────────────
class TestRootCause:
    def test_python_3_10_grammar_rejects_wazuh_offset(self):
        with pytest.raises(ValueError, match="Invalid isoformat string"):
            py310_fromisoformat("2026-11-27T17:59:28.760+0000")
        assert py310_fromisoformat("2026-11-27T17:59:28.760+00:00") == INSTANT

    def test_store_parses_wazuh_offset_under_python_3_10(self, monkeypatch):
        monkeypatch.setattr(ts_mod, "_fromisoformat", py310_fromisoformat)
        from soar.persistence.store import _alert_occurred_at, _utc_datetime
        assert _utc_datetime("2026-11-27T17:59:28.760+0000") == INSTANT
        assert _alert_occurred_at("2026-11-27T17:59:28.760+0000", "a-1") == INSTANT


# ── required formats ──────────────────────────────────────────────────────────
class TestFormats:
    @pytest.mark.parametrize("text", REQUIRED_FORMATS)
    def test_required_formats_same_utc_instant(self, interpreter, text):
        dt = parse_timestamp_utc(text)
        assert dt.tzinfo is not None and dt.utcoffset() == timedelta(0)
        expected = INSTANT if ".760" in text else _whole_second(INSTANT)
        assert dt == expected

    @pytest.mark.parametrize("text", ["2026-11-28T00:59:28.760+0700", "2026-11-28T00:59:28.760+07:00",
                                      "2026-11-27T12:59:28.760-0500", "2026-11-27T12:59:28.760-05:00",
                                      "2026-11-28T00:59:28.760+07"])
    def test_non_utc_offsets_converted(self, interpreter, text):
        assert parse_timestamp_utc(text) == INSTANT

    def test_equivalent_representations_identical(self, interpreter):
        values = {parse_timestamp_utc(t) for t in ["2026-11-27T17:59:28.760+0000", "2026-11-27T17:59:28.760Z",
                                                   "2026-11-28T00:59:28.760+07:00", "2026-11-28T00:59:28.760+0700",
                                                   "2026-11-27 17:59:28.760+00:00"]}
        assert values == {INSTANT}

    @pytest.mark.parametrize("text,micro", [
        ("2026-11-27T17:59:28.7+0000", 700000),
        ("2026-11-27T17:59:28.76+0000", 760000),
        ("2026-11-27T17:59:28.760123+0000", 760123),
        ("2026-11-27T17:59:28.760123456+0000", 760123),  # nanoseconds truncated to microseconds
        ("2026-11-27T17:59:28,760+0000", 760000),
    ])
    def test_fractional_seconds(self, interpreter, text, micro):
        assert parse_timestamp_utc(text).microsecond == micro

    def test_missing_timezone_is_utc(self, interpreter):
        # Project convention (store, queue fingerprint, canonical event): naive timestamps are UTC.
        assert parse_timestamp_utc("2026-11-27T17:59:28.760") == INSTANT

    def test_aware_datetime_input(self):
        local = INSTANT.astimezone(timezone(timedelta(hours=7)))
        assert parse_timestamp_utc(local) == INSTANT and parse_timestamp_utc(local).tzinfo == timezone.utc

    @pytest.mark.parametrize("bad", ["not-a-time", "", "   ", "2026-13-40T17:59:28+0000", "2026-11-27T25:00:00Z",
                                     "2026-11-27T17:59:28+2500", "2026-11-27T17:59:28.760+0", "x" * 100,
                                     None, 12345, ["2026-11-27"]])
    def test_invalid_raises_value_error(self, interpreter, bad):
        with pytest.raises(ValueError):
            parse_timestamp_utc(bad)


# ── callers ───────────────────────────────────────────────────────────────────
class TestCallers:
    def test_queue_fingerprint_unchanged_and_version_independent(self, interpreter):
        """Golden values computed with the pre-fix code on Python 3.13 (which accepted every form below)."""
        from soar.durable_queue import compute_payload_fingerprint, _normalize_timestamp
        golden = {
            "2026-11-27T17:59:28.760+0000": "bb48c1b2504489d981f30c8bc95920f5df6334050cb125d40c927d413cdcbe62",
            "2026-11-27T17:59:28+0000": "719bae29b526d3a8c1efbfd1e387f5506abde39113f560a060846e6f76bd0d6f",
            "2026-11-27T17:59:28.760Z": "bb48c1b2504489d981f30c8bc95920f5df6334050cb125d40c927d413cdcbe62",
            "2026-11-28T00:59:28.760+07:00": "bb48c1b2504489d981f30c8bc95920f5df6334050cb125d40c927d413cdcbe62",
            "2026-11-28T00:59:28.760+0700": "bb48c1b2504489d981f30c8bc95920f5df6334050cb125d40c927d413cdcbe62",
            "2026-11-27T17:59:28.760": "bb48c1b2504489d981f30c8bc95920f5df6334050cb125d40c927d413cdcbe62",
            "not-a-time": "01a60fb68e30d889fd5bf9261be72e02ec2a1af3adb7aaa80bbe9c338879dbd7",
        }
        for text, fp in golden.items():
            alert = {"id": "1764266368.12345", "timestamp": text, "rule": {"id": "5712"}, "agent": {"id": "001"},
                     "manager": {"name": "wazuh01"}}
            assert compute_payload_fingerprint(alert) == fp, text
        assert _normalize_timestamp("2026-11-27T17:59:28.760+0000") == "2026-11-27T17:59:28.760Z"

    def test_canonical_event_parse(self, interpreter):
        for text in REQUIRED_FORMATS:
            iso, dt = parse_to_utc_iso(text)
            assert iso == "2026-11-27T17:59:28Z"  # existing contract: whole seconds, "Z"
            assert dt == (INSTANT if ".760" in text else _whole_second(INSTANT))

    def test_correlation_epoch_not_replaced_by_now(self, interpreter):
        epoch = parse_timestamp_epoch("2026-11-27T17:59:28.760+0000")
        assert epoch == pytest.approx(INSTANT.timestamp())

    def test_indexer_hit_time_without_sort(self, interpreter):
        from soar.wazuh_indexer.puller import _hit_time
        hit = {"_source": {"timestamp": "2026-11-27T17:59:28.760+0000"}}
        assert _hit_time(hit, "timestamp") == INSTANT

    def test_invalid_alert_timestamp_logged_not_replaced(self, caplog):
        from soar.persistence.store import _alert_occurred_at
        with caplog.at_level(logging.WARNING):
            assert _alert_occurred_at("27/11/2026 17:59", "alert-x") is None  # NULL, not "now"
        assert "alert-x" in caplog.text and "unparseable source timestamp" in caplog.text


# ── end to end: webhook → orchestrator → PostgresRecommendationStore, under Python 3.10 parsing ────────────
def _pre_fix_utc_datetime(value):
    """soar/persistence/store.py:_utc_datetime before the fix, with Python 3.10's fromisoformat."""
    if value is None or value == "":
        return None
    parsed = value if isinstance(value, datetime) else py310_fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


class TestWebhookEndToEnd:
    """Production configuration: PostgreSQL engine => the orchestrator persists through PostgresRecommendationStore
    (soar/recommendation/store.py:_LazyRecommendationStore). Here it runs on the hermetic test database."""

    @pytest.fixture(autouse=True)
    def _env(self, monkeypatch):
        from soar.persistence.store import PostgresRecommendationStore
        from soc_dashboard import server
        from soc_dashboard import webhook_guard as wg
        for var in ("SOAR_WEBHOOK_TOKEN", "SOAR_WEBHOOK_SECRET", "SOAR_WEBHOOK_REQUIRE_AUTH", "SOC_ALLOW_REMOTE",
                    "SOAR_ASYNC_INGESTION"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setattr(wg, "rate_limiter", wg.RateLimiter(10_000, 60))
        monkeypatch.setattr(ts_mod, "_fromisoformat", py310_fromisoformat)
        monkeypatch.setattr(server.service.orchestrator, "recommendation_store", PostgresRecommendationStore())

    def _alert(self, timestamp):
        return {"timestamp": timestamp, "id": f"1764266368.{uuid.uuid4().int % 10**9}",
                "rule": {"id": "5712", "level": 10, "description": "sshd: brute force"},
                "agent": {"id": "001", "name": "web01"}, "manager": {"name": "wazuh01"},
                "data": {"srcip": "203.0.113.7"}, "location": "/var/log/auth.log"}

    def _post(self, alert):
        from soc_dashboard.server import app
        return TestClient(app, raise_server_exceptions=False).post("/api/webhook/wazuh", json=alert)

    def _row(self, alert_id):
        from soar.iam.db import SessionFactory
        from soar.persistence.models import SoarAlert
        with SessionFactory() as s:
            return s.query(SoarAlert).filter(SoarAlert.alert_id == alert_id).first()

    def test_pre_fix_code_reproduces_production_500(self, monkeypatch):
        import soar.persistence.store as store_mod
        # pre-fix line 141: row.occurred_at = _utc_datetime(source_alert.get("timestamp"))
        monkeypatch.setattr(store_mod, "_alert_occurred_at", lambda value, alert_id: _pre_fix_utc_datetime(value))
        r = self._post(self._alert("2026-11-27T17:59:28.760+0000"))
        # production saw HTTP 500 here; since W-09/ADR-32 the durable alert is answered 202 + RETRY_SCHEDULED and the
        # queue row records the original ValueError
        import soar.durable_queue as dq
        assert r.status_code == 202 and r.json()["processing"] == "RETRY_SCHEDULED", r.text
        row = dq.durable_queue.get_item(r.json()["ingress_id"])
        assert row.status in ("FAILED", "RETRY_PENDING") and "Invalid isoformat string" in (row.error or "")

    @pytest.mark.parametrize("timestamp", ["2026-11-27T17:59:28.760+0000", "2026-11-27T17:59:28+0000",
                                           "2026-11-28T00:59:28.760+0700", "2026-11-27T17:59:28.760Z"])
    def test_sync_webhook_accepts_wazuh_offsets(self, timestamp):
        alert = self._alert(timestamp)
        r = self._post(alert)
        assert r.status_code == 202, r.text
        row = self._row(alert["id"])
        assert row is not None, "alert row not persisted"
        occurred = row.occurred_at if row.occurred_at.tzinfo else row.occurred_at.replace(tzinfo=timezone.utc)
        assert occurred == parse_timestamp_utc(timestamp)
        assert row.sanitized_payload.get("timestamp") == timestamp  # raw value preserved

    def test_unparseable_timestamp_persisted_with_null_occurred_at(self, caplog):
        alert = self._alert("27/11/2026 17:59:28")
        with caplog.at_level(logging.WARNING):
            r = self._post(alert)
        assert r.status_code == 202, r.text
        row = self._row(alert["id"])
        assert row is not None and row.occurred_at is None
        assert row.sanitized_payload.get("timestamp") == "27/11/2026 17:59:28"
        assert "unparseable source timestamp" in caplog.text

    def test_raw_timestamp_preserved_in_queue_envelope(self):
        import soar.durable_queue as dq
        from soc_dashboard.server import app
        alert = self._alert("2026-11-27T17:59:28.760+0000")
        r = TestClient(app, raise_server_exceptions=False).post("/api/webhook/wazuh", json=alert,
                                                                headers={"X-SOC-Delivery": "async"})
        assert r.status_code == 202, r.text
        payload = dq.durable_queue.get_item(r.json()["ingress_id"]).payload
        assert payload["raw"]["timestamp"] == "2026-11-27T17:59:28.760+0000"
        assert payload["normalized"]["timestamp"] == "2026-11-27T17:59:28.760+0000"
