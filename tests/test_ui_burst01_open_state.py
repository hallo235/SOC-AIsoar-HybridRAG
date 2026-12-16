"""
UI-BURST-01 (2026-12-07, owner): an attack-wave ("Đợt tấn công") group the analyst opened collapsed every time a new
alert arrived, because its open state was keyed on the newest alert's timestamp. The real functions of soc1.js
(buildBursts, burstIsOpen, toggleBurst) are extracted and executed in Node.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest

from tests.console_source import console_script

NODE = shutil.which("node")


def _extract(src: str, start: str) -> str:
    i = src.index(start)
    depth, j, seen = 0, i, False
    while True:
        c = src[j]
        if c == "{":
            depth += 1
            seen = True
        elif c == "}":
            depth -= 1
            if seen and depth == 0:
                return src[i:j + 1]
        j += 1


def _run(scenario: str):
    src = console_script()
    block_start = src.index("appState.openBursts = appState.openBursts")
    block = src[block_start:src.index("function rowHtml", block_start)]
    code = "\n".join([
        "const appState = {};",
        "function isLive(r) { return r.source_mode === 'live'; }",
        "function tsOf(r) { return r.ts; }",
        _extract(src, "function buildBursts"),
        block,
        "function idOf(g) { return `${g.key}#${g.items[g.items.length - 1].recommendation_id}`; }",
        "function register(gs) { appState.burstMembers = {}; gs.forEach(g => appState.burstMembers[idOf(g)] = burstMemberKeys(g)); }",
        "const mk = (i, ip) => ({ recommendation_id: 'rec-' + i, ts: 1000000 + i * 5000, source_ip: ip || '10.0.0.66', host: 'web01', source_mode: 'live' });",
        scenario,
    ])
    out = subprocess.run([str(NODE), "-e", code], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")


def test_open_burst_stays_open_when_new_alerts_join():
    res = _run("""
      let list = [1, 2, 3, 4].map(i => mk(i));
      let g = buildBursts(list).filter(x => x.burst)[0]; register([g]);
      toggleBurst(idOf(g));                                   // analyst opens the wave
      list = list.concat([5, 6].map(i => mk(i)));             // two new alerts arrive (realtime)
      const g2 = buildBursts(list).filter(x => x.burst)[0]; register([g2]);
      const openAfter = burstIsOpen(g2);
      toggleBurst(idOf(g2));                                  // analyst closes it
      const g3 = buildBursts(list.concat([mk(7)])).filter(x => x.burst)[0];
      console.log(JSON.stringify({ size: g2.items.length, openAfter, closedAfter: !burstIsOpen(g3), sameId: idOf(g) === idOf(g2) }));
    """)
    assert res == {"size": 6, "openAfter": True, "closedAfter": True, "sameId": True}


def test_opening_one_wave_does_not_open_another_source():
    res = _run("""
      const a = [1, 2, 3].map(i => mk(i)), b = [1, 2, 3].map(i => mk(100 + i, '10.0.0.99'));
      const gs = buildBursts(a.concat(b)).filter(x => x.burst); register(gs);
      const ga = gs.find(g => g.items[0].source_ip === '10.0.0.66'), gb = gs.find(g => g.items[0].source_ip === '10.0.0.99');
      toggleBurst(idOf(ga));
      console.log(JSON.stringify({ a: burstIsOpen(ga), b: burstIsOpen(gb) }));
    """)
    assert res == {"a": True, "b": False}


def test_old_newest_timestamp_key_is_gone():
    src = console_script()
    assert "openBursts.has(g.key + g.newest)" not in src
    assert re.search(r"data-burst=\"\$\{esc\(burstId\)\}\"", src)
