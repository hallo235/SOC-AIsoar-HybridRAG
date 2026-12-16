"""
RBAC-LP-01 (2026-11-29): least privilege for the SOC analyst roles.

SOC_ANALYST_L1 and SENIOR_SOC_ANALYST now hold exactly the permissions their console screens use. Before, L1 held 31
and L2 44 grants, including synthetic-alert creation (`case.create` → POST /api/v1/alerts/simulate), the live Neo4j
probe (`graph.query`), dataset dry-run/catalog (`telemetry.view`), telemetry ingestion (`telemetry.ingest`, L2) and AI
cost data. Role seeding only ever ADDED grants, so narrowing the catalog never reached an existing database; system
roles are now synchronised exactly (custom roles untouched).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from iam_test_support import TEST_IAM_USERS
from soar.iam.db import get_iam_db
from soar.iam.models import Permission, Role, RolePermission
from soar.iam.permission_catalog import DEFAULT_ROLES_DEFINITIONS, expand_permissions, seed_permissions_and_roles
from soc_dashboard.server import app

# Every permission an endpoint actually checks that each analyst role may hold. A new endpoint guarded by a
# permission an analyst already has (e.g. a job permission such as case.create) makes this test fail until the
# grant is reviewed — least privilege is checked against real enforcement, not the role's declaration.
L1 = {"alert.view", "alert.read", "alert.update", "case.view", "case.update", "graph.view", "rag.query",
      "knowledge.read", "platform.health.read",
      "agent.chat",  # ADR-48 (reviewed 2026-12-01): the L1 triage agent; its tools re-check alert.view / rag.query
      # ADR-48: job permission of both analyst roles; its only guard is the read-only hunting tool, which is NOT in
      # the L1 agent profile (soar/agents/profiles.py), so L1 cannot reach it — the profile check runs first.
      "investigation.execute"}
L2 = L1 | {"response.approve", "audit.view",
           "audit.read"}  # ADR-48: job permission; enforced only by admin-agent tools, outside the L2 profile
ROOT = Path(__file__).resolve().parents[1]


def _enforced_permissions() -> set:
    pattern = re.compile(r'require_(?:permission|any_permission|action)\(\s*request\s*,\s*(?:permission_code=|action=)?'
                         r"""["']([a-z_.]+)["']""")
    tool_guard = re.compile(r"""required_permission\s*=\s*["']([a-z_.]+)["']""")  # AI analyst tool registry
    found = set()
    for base in ("soc_dashboard", "soar"):
        for f in (ROOT / base).rglob("*.py"):
            text = f.read_text(encoding="utf-8", errors="ignore")
            found.update(pattern.findall(text))
            found.update(tool_guard.findall(text))
    from soar.agents.tools import TOOLS  # ADR-48: agent tools declare their permission in the registry
    found.update(spec.permission for spec in TOOLS.values())
    return found


def test_analyst_roles_reach_exactly_their_job_endpoints():
    enforced = _enforced_permissions()
    assert len(enforced) > 30, "permission scan found too few guards"
    for role, expected in (("SOC_ANALYST_L1", L1), ("SENIOR_SOC_ANALYST", L2)):
        effective = expand_permissions(set(DEFAULT_ROLES_DEFINITIONS[role]["permissions"]))
        assert effective & enforced == expected, (role, sorted((effective & enforced) ^ expected))


@pytest.fixture()
def call(test_iam_accounts):
    with TestClient(app, raise_server_exceptions=False) as c:
        tokens = {}

        def do(user, method, path, body=None):
            if user not in tokens:
                c.cookies.clear()
                r = c.post("/api/v1/auth/login", json={"username": user, "password": TEST_IAM_USERS[user]["password"]})
                tokens[user] = r.json()["token"]
            c.cookies.clear()
            return c.request(method, path, json=body, headers={"Authorization": f"Bearer {tokens[user]}"})
        yield do


@pytest.mark.parametrize("user", ["soc_l1", "soc_l2"])
def test_analysts_cannot_reach_admin_or_engineering_endpoints(call, user):
    denied = [
        ("POST", "/api/v1/alerts/simulate", {"scenario": "sqli"}),   # synthetic alerts into the queue
        ("POST", "/api/graph/check-live", {}),                       # live Neo4j probe
        ("GET", "/api/catalog", None),                               # dataset catalog
        ("POST", "/api/ingest/run-x", {"confirm_mock_ingestion": True}),  # telemetry ingestion
        ("GET", "/api/v1/ai/usage", None),                           # AI cost data
        ("GET", "/api/v1/iam/users", None),
        ("GET", "/api/v1/governance/playbooks", None),
        ("GET", "/api/soar/config", None),
    ]
    for method, path, body in denied:
        assert call(user, method, path, body).status_code == 403, (user, path)


def test_analysts_keep_what_their_screens_need(call):
    for user in ("soc_l1", "soc_l2"):
        assert call(user, "GET", "/api/v1/recommendations?view=summary&limit=5").status_code == 200
        assert call(user, "GET", "/api/v1/graph/osg").status_code == 200
        assert call(user, "GET", "/api/v1/incidents").status_code == 200
        assert call(user, "GET", "/api/v1/approvals").status_code == 200
    assert call("soc_l2", "GET", "/api/v1/iam/audit-logs").status_code == 200
    assert call("soc_l1", "GET", "/api/v1/iam/audit-logs").status_code == 403


def test_seeding_revokes_stale_grants_from_system_roles_only(test_iam_accounts):
    with get_iam_db() as db:
        seed_permissions_and_roles(db)
        l1 = db.query(Role).filter(Role.name == "SOC_ANALYST_L1").one()
        extra = db.query(Permission).filter(Permission.code == "telemetry.ingest").one()
        db.add(RolePermission(role_id=l1.id, permission_id=extra.id))           # a grant left over from an old catalog
        custom = db.query(Role).filter(Role.name == "LP01_CUSTOM").first() or Role(
            name="LP01_CUSTOM", description="custom", is_system=False, is_active=True)
        db.add(custom)
        db.flush()
        if not any(rp.permission_id == extra.id for rp in custom.permission_associations):
            db.add(RolePermission(role_id=custom.id, permission_id=extra.id))
    with get_iam_db() as db:
        seed_permissions_and_roles(db)
    with get_iam_db() as db:
        l1 = db.query(Role).filter(Role.name == "SOC_ANALYST_L1").one()
        assert {p.code for p in l1.permissions} == set(DEFAULT_ROLES_DEFINITIONS["SOC_ANALYST_L1"]["permissions"])
        custom = db.query(Role).filter(Role.name == "LP01_CUSTOM").one()
        assert "telemetry.ingest" in {p.code for p in custom.permissions}, "custom roles are never pruned"


def test_console_gives_no_workspace_without_a_mapped_role():
    from console_source import console_source  # MAINT-01: markup + css + js
    html = console_source()
    block = re.search(r"const ROLE_WORKSPACES = \{(.*?)\};", html, re.S).group(1)
    assert "AUDITOR_READONLY" not in block and "SOAR_OPERATOR" not in block
    assert "appState.allowedWorkspaces = resolvedRoles ? workspacesForRoles(resolvedRoles) : [];" in html
    assert re.search(r'id="btn-toggle-sim" hidden', html), "simulator button hidden until telemetry.replay is confirmed"
    assert "simBtn.hidden = !perms.includes('telemetry.replay')" in html
