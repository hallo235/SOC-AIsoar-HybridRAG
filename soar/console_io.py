"""Console helpers shared by the command-line entry points."""

from __future__ import annotations

import sys


def force_utf8_console() -> None:
    """Write UTF-8 to stdout/stderr (Windows consoles default to a legacy code page); undecodable text is replaced.
    Streams without `reconfigure` (pytest capture, redirected wrappers) are left as they are."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
