"""
TIME-03 (2026-12-08, owner on the VM): the "Lý do chuyển L2" box and the alert header showed `2026-12-07 15:35:58Z`
(UTC) while the queue and approvals show local time (UTC+7): looked like a wrong time. F-075 rule: one time zone per
screen, UTC only in tooltips. The real fmtTs / fmtUtc / tsSpan of soc1.js run in Node with TZ=Asia/Ho_Chi_Minh.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

import pytest

from tests.console_source import console_script

NODE = shutil.which("node")


def _helpers(src: str) -> str:
    start = src.index("const esc = ")
    esc_line = src[start:src.index("\n", start)]
    block = src[src.index("const fmtUtc = "):src.index("\n", src.index("const tsSpan = "))]
    return esc_line + "\n" + block


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_console_times_are_local_with_utc_tooltip():
    code = _helpers(console_script()) + "\nconsole.log(JSON.stringify({a: fmtTs('2026-12-07T15:35:58Z'), "\
        "b: fmtUtc('2026-12-07T15:35:58Z'), c: tsSpan('2026-12-07T15:35:58Z'), d: fmtTs(null), e: fmtTs('bad')}));"
    env = dict(os.environ, TZ="Asia/Ho_Chi_Minh")
    out = json.loads(subprocess.run([str(NODE), "-e", code], capture_output=True, text=True, encoding="utf-8", env=env, check=True).stdout)
    assert out["a"] == "2026-12-07 22:35:58"
    assert out["b"] == "2026-12-07 15:35:58Z"
    assert out["c"] == '<span title="UTC 2026-12-07 15:35:58Z">2026-12-07 22:35:58</span>'
    assert out["d"] == "–" and out["e"] == "bad"


def test_no_visible_utc_times_left_in_console():
    src = console_script()
    # the escalation reason box and the alert header use the local-time span
    assert "${i.last.at ? tsSpan(i.last.at) : '—'}" in src
    assert "· ${tsSpan(rec.timestamp)}</div>" in src
    # fmtUtc appears only in tooltips (title=…) or inside tsSpan
    for m in re.finditer(r"fmtUtc\(", src):
        line = src[src.rfind("\n", 0, m.start()) + 1:src.index("\n", m.start())]
        assert "title=" in line or "const fmtUtc" in line, line
    assert "getUTCHours()" not in src
