"""
soar/__main__.py — Execution wrapper for `python -m soar`.
"""

from __future__ import annotations

import sys
from soar.cli import main

if __name__ == "__main__":
    sys.exit(main())
