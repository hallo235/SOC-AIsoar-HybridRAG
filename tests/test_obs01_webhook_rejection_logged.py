"""OBS-01: webhook rejections are logged at WARNING (visible in journald under uvicorn) with metadata only."""
import logging

from soc_dashboard import webhook_guard as wg


def test_rejection_is_warning_and_success_is_info(caplog):
    caplog.set_level(logging.INFO, logger="soc_dashboard.webhook")
    wg.log_event(client="100.64.0.9", status=401, reason="hmac")
    wg.log_event(client="100.64.0.9", status=202, reason=None)
    levels = [(r.levelno, r.getMessage()) for r in caplog.records if r.name == "soc_dashboard.webhook"]
    assert levels[0][0] == logging.WARNING and "status=401" in levels[0][1] and "reason=hmac" in levels[0][1]
    assert levels[1][0] == logging.INFO
