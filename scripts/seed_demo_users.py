"""
Seed default demo/evaluation users for SOC-AIsoar-HybridRAG.
Matches the accounts defined in soc_dashboard/web/login.html dropdown.
"""
from __future__ import annotations
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from soar.iam.db import get_iam_db
from soar.iam.rbac_service import RBACService
from soar.iam.bootstrap import bootstrap_iam
try:
    from scripts._demo_credentials import demo_password
except ImportError:  # run as `python scripts/<name>.py`
    from _demo_credentials import demo_password


def seed():
    bootstrap_iam()
    users = [
        ("admin", "admin@soc.local", demo_password("admin"), "Super Admin", ["SUPER_ADMIN"]),
        ("developer", "dev@soc.local", demo_password("developer"), "SOAR Developer", ["SOAR_DEVELOPER"]),
        ("soar_admin", "soaradmin@soc.local", demo_password("soar_admin"), "SOAR Admin", ["SOAR_ADMIN"]),
        ("soc_l2", "socl2@soc.local", demo_password("soc_l2"), "Senior SOC Analyst L2", ["SOC_ANALYST_L2"]),
        ("soc_l1", "socl1@soc.local", demo_password("soc_l1"), "SOC Analyst L1", ["SOC_ANALYST_L1"]),
        ("breakglass", "breakglass@soc.local", demo_password("breakglass"), "Break-Glass Emergency", ["BREAK_GLASS"]),
    ]
    with get_iam_db() as db:
        for u, email, pwd, dname, roles in users:
            success, err, user = RBACService.create_user(
                db,
                username=u,
                email=email,
                password=pwd,
                display_name=dname,
                role_names=roles,
                must_change_password=False,
            )
            status = f"OK (ID: {user.id})" if success else f"Skipped ({err})"
            print(f"[+] User '{u}': {status}")


if __name__ == "__main__":
    seed()
