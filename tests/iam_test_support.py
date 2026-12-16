import secrets


_SUFFIX = "Aa1!"
TEST_IAM_USERS = {
    "admin": {
        "username": "admin",
        "email": "admin@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["SUPER_ADMIN"],
    },
    "manager": {
        "username": "manager",
        "email": "manager@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["SOC_MANAGER"],
    },
    "analyst2": {
        "username": "analyst2",
        "email": "analyst2@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["TIER2_SENIOR_ANALYST"],
    },
    "analyst1": {
        "username": "analyst1",
        "email": "analyst1@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["TIER1_ANALYST"],
    },
    "auditor": {
        "username": "auditor",
        "email": "auditor@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["AUDITOR_READONLY"],
    },
    "developer": {
        "username": "developer",
        "email": "developer@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["SOAR_DEVELOPER"],
    },
    "soar_admin": {
        "username": "soar_admin",
        "email": "soar_admin@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["SOAR_ADMINISTRATOR"],
    },
    "soc_l2": {
        "username": "soc_l2",
        "email": "soc_l2@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["SENIOR_SOC_ANALYST"],
    },
    "soc_l1": {
        "username": "soc_l1",
        "email": "soc_l1@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["SOC_ANALYST_L1"],
    },
    "breakglass": {
        "username": "breakglass",
        "email": "breakglass@example.test",
        "password": secrets.token_urlsafe(18) + _SUFFIX,
        "roles": ["BREAK_GLASS_SUPERUSER"],
    },
}


def ensure_test_identity(key: str) -> dict:
    """Create one isolated test identity (and the IAM tables) if missing; works without app startup."""
    from soar.iam.db import get_iam_db, init_db
    from soar.iam.models import User
    from soar.iam.rbac_service import RBACService

    init_db()
    acct = TEST_IAM_USERS[key]
    with get_iam_db() as db:
        if not db.query(User).filter(User.username == acct["username"]).first():
            ok, err, _ = RBACService.create_user(db, username=acct["username"], email=acct["email"],
                                                 password=acct["password"], role_names=acct["roles"])
            if not ok:
                raise RuntimeError(f"Unable to create isolated test identity: {err}")
    return acct


def login_client(client, key: str = "soc_l2") -> str:
    """Log a Starlette TestClient in as a test identity, the way the console does (session cookie).

    Production runs with SOC_IAM_STRICT=true: API tests must authenticate instead of relying on the
    non-strict fallback. A cookie (not an Authorization header) is used so webhook requests made with the same
    client keep their own token headers. Returns the session token for callers that need a Bearer header.
    """
    acct = ensure_test_identity(key)
    client.cookies.clear()
    resp = client.post("/api/v1/auth/login", json={"username": acct["username"], "password": acct["password"]})
    assert resp.status_code == 200, resp.text
    token = resp.json()["token"]
    client.cookies.set("soc_session_token", token)
    return token
