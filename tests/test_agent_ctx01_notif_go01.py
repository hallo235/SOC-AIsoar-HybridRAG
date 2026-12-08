"""
AGENT-CTX-01 / NOTIF-GO-01 (2026-12-08, owner on the VM).
1. After one question the assistant stayed bound to the first alert: picking another alert still asked and handed
   off about the old one. 2. Opening an alert from the L2 bell showed its detail but the list did not move to its card;
   an escalated alert older than the loaded page fell back to the newest alert. The real functions run in Node.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.console_source import console_script

NODE = shutil.which("node")
AGENT_JS = (Path(__file__).resolve().parents[1] / "soc_dashboard" / "web" / "soc1-agent.js").read_text(encoding="utf-8")


def _fn(src: str, start: str) -> str:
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


def _node(code: str):
    out = subprocess.run([str(NODE), "-e", code], capture_output=True, text=True, encoding="utf-8", check=True).stdout
    return json.loads(out)


AGENT_HARNESS = """
let picked = 'A1';
const C = { getContext: () => ({ alert_id: picked }) };
const chat = { innerHTML: 'old answer', dataset: { session: 's1' } };
const chatBox = () => chat; let welcomed = 0; const renderWelcome = () => { welcomed++; };
const st = { profile: { context_policy: { alerts: true } }, sessionId: 's1', sessionAlertId: 'A1', busy: false,
  tab: 'chat', useContext: true, pendingHandoff: null, lastPicked: undefined, savedFrom: null };
"""


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_picking_another_alert_starts_a_conversation_for_it():
    code = AGENT_HARNESS + _fn(AGENT_JS, "function followPickedAlert") + """
followPickedAlert();                       // same alert: conversation kept
const kept = st.sessionId;
picked = 'B2'; followPickedAlert();         // another alert: old conversation put away
console.log(JSON.stringify({ kept, sid: st.sessionId, bound: st.sessionAlertId, saved: st.savedFrom,
  chat: chat.innerHTML, session: chat.dataset.session || null, welcomed }));
"""
    out = _node(code)
    assert out == {"kept": "s1", "sid": None, "bound": None, "saved": "A1", "chat": "", "session": None, "welcomed": 1}


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("guard", ["st.busy = true", "st.pendingHandoff = 'ho-1'", "st.useContext = false"])
def test_conversation_kept_while_busy_continuing_handoff_or_context_off(guard):
    code = AGENT_HARNESS + _fn(AGENT_JS, "function followPickedAlert") + f"""
followPickedAlert(); {guard}; picked = 'B2'; followPickedAlert();
console.log(JSON.stringify({{ sid: st.sessionId, bound: st.sessionAlertId }}));
"""
    assert _node(code) == {"sid": "s1", "bound": "A1"}


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_reopened_history_session_is_not_reset_without_a_new_pick():
    code = AGENT_HARNESS + _fn(AGENT_JS, "function followPickedAlert") + """
picked = 'B2'; followPickedAlert();               // analyst is on B2
st.sessionId = 'old'; st.sessionAlertId = 'A1';     // then reopens an A1 conversation from Lịch sử
followPickedAlert();                               // a re-render with the same pick
console.log(JSON.stringify({ sid: st.sessionId }));
"""
    assert _node(code) == {"sid": "old"}


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_bell_open_lists_older_alert_and_scrolls_to_its_card():
    src = console_script()
    code = "const appState = { recommendations: [{ recommendation_id: 'r1' }] };\n" \
        + _fn(src, "function ensureRecListed") + "\n" + _fn(src, "function revealInvCard") + """
ensureRecListed({ recommendation_id: 'old', status: 'ESCALATED' }); ensureRecListed({ recommendation_id: 'r1' });
const el = { offsetTop: 900, offsetHeight: 80 };
const box = { scrollTop: 0, clientHeight: 400 };
revealInvCard(box, { querySelector: () => el });
const box2 = { scrollTop: 880, clientHeight: 400 };   // already visible: list does not move (UI-STEADY-01)
revealInvCard(box2, { querySelector: () => el });
console.log(JSON.stringify({ ids: appState.recommendations.map(r => r.recommendation_id),
  lazy: appState.recommendations[1].detail_loaded, top: box.scrollTop, top2: box2.scrollTop }));
"""
    assert _node(code) == {"ids": ["r1", "old"], "lazy": False, "top": 740, "top2": 880}


def test_explicit_pick_reveals_but_realtime_render_does_not():
    src = console_script()
    pick = _fn(src, "window.selectAndInvestigate = function")
    assert "appState.revealSelected = true" in pick
    render = _fn(src, "function renderInvestigationWorkspace")
    assert "if (appState.revealSelected) revealInvCard(listBox, listContainer);" in render
    assert "appState.revealSelected = false;" in render
    assert "ensureRecListed(" in _fn(src, "window.openNotif = function")
    assert "C.onViewChange(() => { followPickedAlert(); renderCtx(); });" in AGENT_JS


def test_bell_lands_on_alert_header_even_when_that_alert_is_open():
    """Owner 2026-12-08: clicking any bell item lands on that alert (header on screen) for L1, L2 and admin; only
    the bell forces it — realtime renders and re-renders after a decision keep the reading position."""
    src = console_script()
    render = _fn(src, "function renderInvestigationWorkspace")
    assert render.index("const jump = appState.jumpToHead === true; appState.jumpToHead = false;") < render.index("if (!rec)")
    assert "const sameRec = ws.dataset.recId === rec.recommendation_id && !jump;" in render
    assert "appState.jumpToHead = true;" in _fn(src, "window.openNotif = function")
    assert "appState.jumpToHead = true;" in _fn(src, "window.openHandoffNotif = function")
    assert "jumpToHead" not in _fn(src, "window.selectAndInvestigate = function")
