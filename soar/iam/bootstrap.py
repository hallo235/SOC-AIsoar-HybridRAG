"""
Idempotent IAM schema check and permission/role catalog bootstrap.
Account creation is an explicit CLI operation and never uses a fixed credential.
"""

from __future__ import annotations

import logging

from soar.iam.db import get_iam_db, init_db
from soar.iam.permission_catalog import seed_permissions_and_roles

logger = logging.getLogger("soar.iam.bootstrap")


def bootstrap_iam() -> bool:
    """Prepare the database and seed system permissions/roles, without creating users."""
    logger.info("Starting IAM catalog bootstrap.")
    init_db()

    with get_iam_db() as db:
        seed_permissions_and_roles(db)

    logger.info("IAM catalog bootstrap completed.")
    return True


if __name__ == "__main__":
    bootstrap_iam()
