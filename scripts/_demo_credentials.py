"""
Demo/staging account passwords for local helper scripts (SEC-05).

Passwords are never stored in the repository. Each script asks for them by user name:

    SOAR_DEMO_PASSWORD_<USERNAME>   e.g. SOAR_DEMO_PASSWORD_SOC_L1   (per account, preferred)
    SOAR_DEMO_PASSWORD              (one shared value for all demo accounts, development only)

These are *development/staging demo* credentials for isolated environments. Never put production credentials here;
the values are never printed. A missing value stops the script with the variable name to set.
"""

from __future__ import annotations

import os
import re


class MissingDemoCredential(SystemExit):
    pass


def env_var_for(username: str) -> str:
    return "SOAR_DEMO_PASSWORD_" + re.sub(r"[^A-Z0-9]", "_", username.upper())


def demo_password(username: str) -> str:
    specific = env_var_for(username)
    value = os.environ.get(specific) or os.environ.get("SOAR_DEMO_PASSWORD")
    if not value:
        raise MissingDemoCredential(
            f"Demo password for '{username}' not configured: set {specific} (or SOAR_DEMO_PASSWORD) in the environment."
        )
    return value
