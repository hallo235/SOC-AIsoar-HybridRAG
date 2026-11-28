"""
A-04: operator controls for accounts whose passwords were published — disable (revoking every session), re-enable,
and admin password reset (complexity enforced, sessions revoked, change forced) with IAM audit records. The last active
SUPER_ADMIN cannot be disabled. In-memory SQLite per test (same pattern as tests/test_iam_core.py).
"""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from soar.iam.auth_service import AuthService
from soar.iam.models import Base, IAMAuditLog, User
from soar.iam.permission_catalog import seed_permissions_and_roles
from soar.iam.rbac_service import RBACService

PW = "Demo-Published@2026"
NEW_PW = "Rotated-Strong#2026x"


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    s = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    seed_permissions_and_roles(s)
    yield s
    s.close()
    Base.metadata.drop_all(bind=engine)


def _user(db, name, roles=("SOC_ANALYST_L1",)):
    ok, err, user = RBACService.create_user(db, username=name, email=f"{name}@example.test", password=PW,
                                            role_names=list(roles), must_change_password=False)
    assert ok, err
    db.commit()
    return user


def _login(db, name, pw=PW):
    ok, _err, _user, token = AuthService.login(db, name, pw)
    db.commit()
    return ok, token


def _actions(db, user):
    return [a.action for a in db.query(IAMAuditLog).filter(IAMAuditLog.target_user_id == user.id).all()]


def test_disable_blocks_login_and_kills_existing_sessions(db):
    u = _user(db, "demo_l1")
    ok, token = _login(db, "demo_l1")
    assert ok and AuthService.authenticate_token(db, token) is not None
    assert RBACService.set_user_status(db, u.id, "DISABLED") == (True, None)
    db.commit()
    assert AuthService.authenticate_token(db, token) is None          # stolen/old session is dead
    assert _login(db, "demo_l1")[0] is False                          # and the password no longer opens it
    assert "USER_DISABLE" in _actions(db, u)


def test_enable_restores_access(db):
    u = _user(db, "demo_l2")
    RBACService.set_user_status(db, u.id, "DISABLED"); db.commit()
    assert RBACService.set_user_status(db, u.id, "ACTIVE") == (True, None); db.commit()
    assert _login(db, "demo_l2")[0] is True
    assert "USER_ENABLE" in _actions(db, u)


def test_last_active_super_admin_cannot_be_disabled(db):
    admin = _user(db, "demo_admin", roles=("SUPER_ADMIN",))
    ok, err = RBACService.set_user_status(db, admin.id, "DISABLED")
    assert ok is False and "SUPER_ADMIN" in err
    _user(db, "real_admin", roles=("SUPER_ADMIN",))
    assert RBACService.set_user_status(db, admin.id, "DISABLED") == (True, None)


def test_actor_cannot_disable_itself(db):
    u = _user(db, "someone")
    ok, err = RBACService.set_user_status(db, u.id, "DISABLED", actor_user_id=u.id)
    assert ok is False and err


def test_reset_password_rotates_and_revokes(db):
    u = _user(db, "demo_dev")
    ok, token = _login(db, "demo_dev")
    assert ok
    assert RBACService.admin_reset_password(db, u.id, NEW_PW) == (True, None)
    db.commit()
    assert AuthService.authenticate_token(db, token) is None
    assert _login(db, "demo_dev", PW)[0] is False                     # published password is dead
    assert _login(db, "demo_dev", NEW_PW)[0] is True
    db.refresh(u)
    assert u.must_change_password is True
    assert "USER_PASSWORD_RESET" in _actions(db, u)


@pytest.mark.parametrize("weak", ["short", "alllowercase123456", PW])
def test_reset_password_rejects_weak_or_unchanged(db, weak):
    u = _user(db, "demo_weak")
    ok, err = RBACService.admin_reset_password(db, u.id, weak)
    assert ok is False and err


def test_audit_never_contains_the_password(db):
    u = _user(db, "demo_audit")
    RBACService.admin_reset_password(db, u.id, NEW_PW); db.commit()
    blob = " ".join(str(vars(a)) for a in db.query(IAMAuditLog).all())
    assert NEW_PW not in blob and PW not in blob
