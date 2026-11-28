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
