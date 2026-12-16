"""Small typed helpers for reading untrusted JSON-like payloads (Wazuh alerts, stored records).

`dict_or(x.get("k"), {})` replaces `x.get("k") if isinstance(x.get("k"), dict) else {}`: the value is read once and
the type checker knows the result is a dict.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def dict_or(value: Any, default: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """`value` if it is a dict, else `default` (a new empty dict when omitted)."""
    if isinstance(value, dict):
        return value
    return {} if default is None else default


def list_or(value: Any, default: Optional[List[Any]] = None) -> List[Any]:
    """`value` if it is a list, else `default` (a new empty list when omitted)."""
    if isinstance(value, list):
        return value
    return [] if default is None else default
