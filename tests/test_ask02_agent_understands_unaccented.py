"""
ASK-02 (owner, VM 2026-12-02): "ip nao tan cong nhieu nhat" (typed without diacritics) got the admin overview instead of
the top attacking IPs. The planner now folds diacritics on both sides, and an unrecognised question says so and suggests
the questions this agent can answer instead of silently dumping its default task. Hermetic.
"""
from __future__ import annotations

import pytest

from soar.agents.profiles import PROFILES
from soar.agents.runtime import _args_for, fold, plan_request

CASES = [
    # (profile, question, expected task)
    ("admin", "ip nao tan cong nhieu nhat", "top_sources"),
    ("admin", "IP nào tấn công nhiều nhất?", "top_sources"),
    ("admin", "top ip tan cong 30 ngay", "top_sources"),
    ("admin", "co phe duyet nao sap het han khong", "approvals"),
    ("admin", "chi phi gemini 7 ngay qua", "ai_cost"),
    ("admin", "suc khoe he thong the nao", "health"),
    ("admin", "co truy cap bi tu choi gan day khong", "audit"),
    ("admin", "tong quan quan tri hom nay", "overview"),
    ("soc_l1", "ip nao tan cong nhieu nhat", "top_sources"),
    ("soc_l1", "hang doi hom nay the nao", "queue"),
    ("soc_l1", "alert nay co phai duong tinh gia khong", "false_positive"),
    ("soc_l1", "chuan bi goi chuyen l2", "escalation"),
    ("soc_l1", "Triage alert này", "triage"),
    ("soc_l2", "ip nao tan cong nhieu nhat", "top_sources"),
    ("soc_l2", "dieu tra su co cua alert nay", "investigate"),
    ("soc_l2", "de xuat gia thuyet san moi de doa", "hunt"),
    ("soc_l2", "ke hoach ung pho cho alert nay", "response_plan"),
    ("soar_dev", "playbook nao chua hop le", "playbooks"),
    ("soar_dev", "trang thai hybrid rag", "retrieval"),
]


@pytest.mark.parametrize("pid,question,task", CASES)
def test_question_routes_to_the_right_task_with_or_without_diacritics(pid, question, task):
    plan = plan_request(PROFILES[pid], question, "alert-1")
    assert plan.task == task, (question, plan.task, plan.reason)
    assert plan.matched


def test_fold_strips_vietnamese_marks():
    assert fold("  IP nào  TẤN CÔNG nhiều nhất, đường ") == "ip nao tan cong nhieu nhat, duong"


def test_unaccented_time_window_is_read():
    plan = plan_request(PROFILES["admin"], "ip tan cong nhieu nhat 30 ngay", None)
    assert _args_for("alert.top_sources", plan, {}, "ip tan cong nhieu nhat 30 ngay") == {"days": 30}
    assert _args_for("alert.top_sources", plan, {}, "top ip hom nay") == {"days": 1}
    assert _args_for("alert.top_sources", plan, {}, "top ip thang nay") == {"days": 30}


def test_unrecognised_question_says_so_and_names_the_tasks_not_sample_questions():
    """ADR-61 (owner 2026-12-03: "đừng thêm câu mẫu"): the hint lists what the agent can do, never canned questions."""
    from soar.agents.runtime import _deterministic_answer, unmatched_hint
    plan = plan_request(PROFILES["admin"], "xin chao ban", None)
    assert not plan.matched and plan.task == "overview"
    hint = unmatched_hint(PROFILES["admin"], plan)
    assert "Chưa nhận ra câu hỏi" in hint and "IP tấn công nhiều nhất" in hint and "Chi phí và token Gemini" in hint
    assert not any(e in hint for e in PROFILES["admin"].examples)
    text = _deterministic_answer({"headline": "Tổng quan quản trị", "findings": [], "uncertainty": [hint]}, plan)
    assert "Chưa nhận ra câu hỏi" in text.splitlines()[1]


def test_selected_alert_still_counts_as_understood_context():
    plan = plan_request(PROFILES["soc_l1"], "xin chao", "alert-1")
    assert plan.task == "triage" and plan.matched


def test_unmatched_answer_through_the_api(client, monkeypatch):  # noqa: F811
    monkeypatch.setenv("SOAR_AGENT_LLM_ENABLED", "false")
    from tests.test_agent_core import _auth
    h = _auth(client, "soc_l2")
    r = client.post("/api/v1/agent/chat", headers=h, json={"message": "xin chao"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "Chưa nhận ra câu hỏi" in body["answer"] and body["executed"] is False
    r = client.post("/api/v1/agent/chat", headers=h, json={"message": "ip nao tan cong nhieu nhat"})
    assert r.status_code == 200 and r.json()["task"]["id"] == "top_sources"


from tests.test_agent_core import client  # noqa: E402,F401  (fixture)
