"""Source of the SOC console for static contract tests (MAINT-01: soc1.html markup + soc1.css + soc1.js)."""

from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "soc_dashboard" / "web"


def console_markup() -> str:
    return (WEB / "soc1.html").read_text(encoding="utf-8")


def console_css() -> str:
    return (WEB / "soc1.css").read_text(encoding="utf-8")


def console_script() -> str:
    return (WEB / "soc1.js").read_text(encoding="utf-8")


def console_source() -> str:
    """Markup, styles and script together — for checks that only ask whether something is present in the console."""
    return console_markup() + "\n" + console_css() + "\n" + console_script()
