"""INV-01 (owner 2026-12-02): the L2 Actions panel offers investigation, not only Approve / Add note. Static contract;
the browser run checks that each button opens the L2 agent on the open alert."""
from tests.console_source import console_script


def test_l2_actions_panel_has_investigation_entry_points():
    js = console_script()
    assert "${expiredNote}${investigateBarHtml(rec)}" in js
    for label in ("Điều tra sâu", "Săn mối đe doạ", "Kế hoạch ứng phó", "Chuỗi tấn công"):
        assert label in js, label
    assert "window.invAsk = function(question, alertId)" in js


def test_agent_exposes_ask_bound_to_the_alert():
    from pathlib import Path
    agent = (Path(__file__).resolve().parents[1] / "soc_dashboard" / "web" / "soc1-agent.js").read_text(encoding="utf-8")
    fn = agent.split("window.socAgentAsk = function(question, alertId, needProfile)")[1].split("mount();")[0]
    assert "st.sessionAlertId !== alertId" in fn and "st.sessionId = null" in fn  # new alert = new conversation
    assert "send();" in fn and ".slice(0, 2000)" in fn


def test_investigation_questions_route_to_the_l2_tasks():
    from soar.agents.profiles import PROFILES
    from soar.agents.runtime import plan_request
    js = console_script()
    block = js.split("const INV_ACTIONS = [")[1].split("];")[0]
    import re
    questions = re.findall(r"'([^']+)'\],", block)
    assert [plan_request(PROFILES["soc_l2"], q, "a1").task for q in questions] == ["investigate", "hunt", "response_plan"]


def test_l2_answer_offers_the_next_investigative_step():
    from pathlib import Path
    agent = (Path(__file__).resolve().parents[1] / "soc_dashboard" / "web" / "soc1-agent.js").read_text(encoding="utf-8")
    assert "${followUpHtml(out)}" in agent and "wireFollowUps(wait);" in agent
    assert "investigate: ['trace', 'hunt', 'response_plan']" in agent  # TRACE-01 (ADR-67) adds the deep trace step
    assert "trace: ['Truy vết sâu'," in agent


def test_inv02_investigation_buttons_never_reach_another_roles_agent():
    """INV-02 (owner VM 2026-12-03): the administrator in the L2 workspace pressed 'Săn mối đe doạ' and the admin agent
    answered its default overview, labelled 'Gemini hiểu câu hỏi'. The button now requires the L2 agent and says so."""
    from pathlib import Path
    js = console_script()
    agent = (Path(__file__).resolve().parents[1] / "soc_dashboard" / "web" / "soc1-agent.js").read_text(encoding="utf-8")
    fn = agent.split("window.socAgentAsk = function(question, alertId, needProfile)")[1].split("mount();")[0]
    assert "if (needProfile && st.profile.profile !== needProfile) return 'WRONG_PROFILE';" in fn
    inv = js.split("window.invAsk = function(question, alertId) {")[1].split("};")[0]
    assert "window.socAgentAsk(question, alertId, 'soc_l2')" in inv and "r === 'WRONG_PROFILE'" in inv
    assert "route.confidence === 'NONE' ? 'Chưa nhận ra câu hỏi'" in agent
