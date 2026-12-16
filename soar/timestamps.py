"""
Shared, Python-version-independent timestamp parsing for ingested alerts.

Why this exists: `datetime.fromisoformat()` only accepts the full ISO-8601 grammar from Python 3.11. On Python 3.10
(Ubuntu 22.04) it rejects the format Wazuh writes, `2026-11-27T17:59:28.760+0000` (basic UTC offset without a colon),
as well as a trailing `Z` and fractional seconds that are not exactly 3 or 6 digits. Code that worked on the Windows
development machine (Python 3.13) therefore raised `ValueError: Invalid isoformat string` in production.

`parse_timestamp_utc()` rewrites the Wazuh/ISO-8601 date-time grammar into the subset every supported Python accepts
(`+hh:mm` offset, 6-digit fraction) before calling `fromisoformat()`, and returns an aware UTC datetime. Anything
outside that grammar falls through to `fromisoformat()` unchanged, so nothing previously accepted is rejected now.

Conventions (unchanged from the existing call sites):
  - naive timestamps (no offset) are interpreted as UTC;
  - invalid input raises ValueError — callers decide (reject, log, or fall back) and must not hide it silently;
  - the original string is never modified here; callers keep the raw value as evidence.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

# date "T"|" " time [.fraction] [Z | ±hh | ±hh[:]mm]
_WAZUH_ISO_RE = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})[T ](?P<time>\d{2}:\d{2}(?::\d{2})?)"
    r"(?:[.,](?P<fraction>\d{1,9}))?"
    r"(?:(?P<z>[Zz])|(?P<sign>[+-])(?P<oh>\d{2})(?::?(?P<om>\d{2}))?)?"
)
MAX_TIMESTAMP_LENGTH = 64
# Indirection so tests can substitute Python 3.10's stricter grammar (tests/test_wazuh_timestamp_parsing.py).
_fromisoformat = datetime.fromisoformat


def parse_timestamp_utc(value: Any) -> datetime:
    """Parse an ISO-8601 / Wazuh timestamp into an aware UTC datetime. Raises ValueError if invalid."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("empty timestamp")
        if len(text) > MAX_TIMESTAMP_LENGTH:
            raise ValueError("timestamp too long")
        dt = _fromisoformat(_portable_iso(text))
    else:
        raise ValueError(f"unsupported timestamp type: {type(value).__name__}")
    if dt.tzinfo is None or dt.utcoffset() is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _portable_iso(text: str) -> str:
    m = _WAZUH_ISO_RE.fullmatch(text)
    if not m:
        return text  # other ISO forms (e.g. date only): fromisoformat decides, as before
    out = f"{m['date']}T{m['time']}"
    if m["fraction"]:
        out += "." + (m["fraction"] + "000000")[:6]  # microsecond precision; extra digits truncated
    if m["z"]:
        out += "+00:00"
    elif m["sign"]:
        out += f"{m['sign']}{m['oh']}:{m['om'] or '00'}"
    return out
