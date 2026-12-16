"""
scripts/seed_demo_users.py — the FIXED demo/test accounts of SOC-AIsoar-HybridRAG (DEMO-01, 2026-11-29).

    admin  SUPER_ADMIN          every workspace; the only account that manages accounts and roles
    soc1   SOC_ANALYST_L1       L1 workspace only: triage, notes/tasks, escalate / request approval
    soc2   SENIOR_SOC_ANALYST   L2 workspace only: investigation, cases, approvals (never its own: Four-Eyes)

These three accounts are the only ones used for testing and demos. They live in an ISOLATED demo database (the name
contains "ephemeral", enforced by scripts/_test_env_guard.py) — never the production or real local databases.

Passwords are never stored in the repository (SEC-05). Order of precedence per account:
    1. SOAR_DEMO_PASSWORD_<USER> / SOAR_DEMO_PASSWORD in the environment
    2. the existing credentials file  <demo dir>/credentials.local.json   (keeps passwords stable between runs)
    3. a new random password, written to that file with mode 600 and never printed by this script

Usage (scripts/demo/run_demo.sh sets the environment):
    python scripts/seed_demo_users.py --credentials <demo dir>/credentials.local.json [--alerts 12]
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from _test_env_guard import require_isolated_database  # noqa: E402
from _demo_credentials import env_var_for  # noqa: E402

FIXED_ACCOUNTS = [
    # username, display name, role
    ("admin", "Administrator", "SUPER_ADMIN"),
    ("soc1", "SOC Analyst L1", "SOC_ANALYST_L1"),
    ("soc2", "Senior SOC Analyst L2", "SENIOR_SOC_ANALYST"),
]

# Synthetic alerts for the demo queue. Always labelled simulation (provenance rule): never presented as live.
DEMO_ALERTS = [
    ("31101", 11, "Web path traversal attempt", {"url": "/admin/../../../etc/passwd", "method": "GET"}),
    ("31103", 12, "SQL injection attempt", {"url": "/login.php?id=1' OR '1'='1", "method": "GET"}),
    ("5712", 10, "sshd: brute force trying to get access to the system", {"dstuser": "root"}),
    ("31105", 9, "XSS (Cross Site Scripting) attempt", {"url": "/search?q=<script>alert(1)</script>"}),
    ("5503", 5, "PAM: User login failed", {"dstuser": "ubuntu"}),
    ("31151", 7, "Multiple web server 400 error codes from same source ip", {"url": "/wp-login.php"}),
    ("550", 7, "Integrity checksum changed", {"file": "/etc/passwd"}),
    ("31101", 11, "Web path traversal attempt", {"url": "/../../windows/win.ini", "method": "GET"}),
    ("92057", 13, "Powershell executed encoded command", {"win": {"system": {"computer": "ws-07"}}}),
    ("5402", 3, "Successful sudo to ROOT executed", {"dstuser": "root"}),
    ("31103", 12, "SQL injection attempt", {"url": "/api/items?id=1;DROP TABLE users", "method": "POST"}),
    ("60204", 10, "Multiple Windows logon failures", {"dstuser": "Administrator"}),
]


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, ValueError):
        return {}


def _save(path: Path, creds: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(creds, fh, indent=2)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def seed_accounts(cred_path: Path) -> dict:
    from soar.iam.bootstrap import bootstrap_iam
    from soar.iam.db import get_iam_db
    from soar.iam.models import User
    from soar.iam.rbac_service import RBACService

    bootstrap_iam()
    stored = _load(cred_path)
    creds, report = dict(stored), {}
    with get_iam_db() as db:
        for username, display, role in FIXED_ACCOUNTS:
            password = (os.environ.get(env_var_for(username)) or os.environ.get("SOAR_DEMO_PASSWORD")
                        or stored.get(username) or "Demo-" + secrets.token_urlsafe(10) + "7a!")
            user = db.query(User).filter(User.username == username).first()
            if user is None:
                ok, err, user = RBACService.create_user(
                    db, username=username, email=f"{username}@demo.invalid", password=password,
                    display_name=display, role_names=[role], must_change_password=False)
                if not ok:
                    raise SystemExit(f"cannot create {username}: {err}")
                report[username] = "created"
            else:
                # Fixed means fixed: role, status and password are restored to the defined values.
                if sorted(r.name for r in user.roles) != [role]:
                    RBACService.assign_roles_to_user(db, user_id=user.id, role_names=[role])
                if user.status != "ACTIVE":
                    RBACService.set_user_status(db, user.id, "ACTIVE")
                if creds.get(username) != password:
                    RBACService.admin_reset_password(db, user.id, password, must_change_password=False)
                report[username] = "verified"
            creds[username] = password
    if creds != stored:
        _save(cred_path, creds)
    return report


def seed_alerts(count: int) -> int:
    from soar.orchestrator import SOAROrchestrator

    orch = SOAROrchestrator()
    if orch.recommendation_store.list_recommendations(limit=1):
        return 0  # keep the demo data that is already there (and every action recorded on it)
    made = 0
    for i, (rid, lvl, desc, data) in enumerate(DEMO_ALERTS[:count]):
        alert = {"id": f"demo-{uuid.uuid4().hex[:10]}", "timestamp": "2026-11-29T08:%02d:00Z" % i,
                 "rule": {"id": rid, "level": lvl, "description": desc},
                 "agent": {"name": ["web-01", "web-02", "db-01", "ws-07"][i % 4], "ip": f"10.0.0.{10 + i % 4}"},
                 "data": {"srcip": f"203.0.113.{20 + i}", **data}}
        orch.process_raw_alert(alert, source="wazuh", is_mock=True)
        made += 1
    return made


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--credentials", required=True, help="credentials file inside the demo directory (mode 600)")
    ap.add_argument("--alerts", type=int, default=12, help="synthetic alerts to seed into an EMPTY demo store")
    args = ap.parse_args()
    require_isolated_database("seed_demo_users")
    rec_db = os.environ.get("SOAR_RECOMMENDATION_DB", "")
    if "ephemeral" not in Path(rec_db).name:
        raise SystemExit("SOAR_RECOMMENDATION_DB must point at an isolated *ephemeral* demo store")
    report = seed_accounts(Path(args.credentials))
    made = seed_alerts(args.alerts) if args.alerts else 0
    print(json.dumps({"accounts": report, "alerts_seeded": made, "credentials_file": args.credentials}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
