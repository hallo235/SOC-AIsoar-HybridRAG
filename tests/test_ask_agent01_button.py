"""
ASK-AGENT-01 (owner 2026-12-08, ADR-73): an "Hỏi trợ lý về alert này" button for every role in the analyst actions;
it opens the role's assistant bound to that alert and waits for the analyst's own question. The real functions run
in Node.
"""
from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.console_source import console_script
from tests.test_agent_ctx01_notif_go01 import AGENT_JS, _fn

NODE = shutil.which("node")

HARNESS = """
const chat = { innerHTML: 'old', dataset: { session: 's1' } };
const chatBox = () => chat; let opened = 0, sent = 0, focused = 0;
const render = () => {}; const toggle = (o) => { if (o) opened++; }; const send = () => { sent++; };
const document = { getElementById: () => ({ focus: () => { focused++; } }) };
const window = {};
const st = { profile: { context_policy: { alerts: true } }, sessionId: 's1', sessionAlertId: 'A1', busy: false,
  tab: 'history', useContext: false, pendingHandoff: null, lastPicked: 'A1', savedFrom: null };
"""


def _run(body: str):
    code = HARNESS + _fn(AGENT_JS, "window.socAgentFocus = function") + ";\n" + body
    return json.loads(subprocess.run([NODE, "-e", code], capture_output=True, text=True, encoding="utf-8",
                                     check=True).stdout)


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_button_opens_the_assistant_on_that_alert_without_sending():
    out = _run("""const r = window.socAgentFocus('B2');
console.log(JSON.stringify({ r, sid: st.sessionId, saved: st.savedFrom, tab: st.tab, ctx: st.useContext, picked: st.lastPicked,
  chat: chat.innerHTML, opened, sent, focused }));""")
    assert out == {"r": True, "sid": None, "saved": "A1", "tab": "chat", "ctx": True, "picked": "B2", "chat": "",
                   "opened": 1, "sent": 0, "focused": 1}


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_same_alert_keeps_the_conversation_and_guards_hold():
    out = _run("""const same = window.socAgentFocus('A1'); const kept = st.sessionId;
st.busy = true; const busy = window.socAgentFocus('B2');
st.busy = false; st.profile.context_policy.alerts = false; const noctx = window.socAgentFocus('B2');
st.profile = null; const none = window.socAgentFocus('B2');
console.log(JSON.stringify({ same, kept, busy, noctx, none, sid: st.sessionId }));""")
    assert out == {"same": True, "kept": "s1", "busy": "BUSY", "noctx": "NO_ALERT_CONTEXT", "none": "NO_AGENT",
                   "sid": "s1"}


def test_button_in_l1_and_l2_actions_and_gated_by_auth_me_permissions():
    src = console_script()
    btn = _fn(src, "function askAgentBtnHtml")
    assert "p.includes('agent.chat')" in btn and "p.includes('alert.view')" in btn
    actions = _fn(src, "function analystActionsHtml")
    assert actions.count("${askAgentBtnHtml(rec)}") == 2, "L2 bar and L1/other bar"
    assert "window.socAgentFocus" in _fn(src, "window.askAgentAbout = function")
