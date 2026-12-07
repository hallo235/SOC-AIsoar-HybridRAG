"""
soar/cli_admin.py — administrator commands of `soar`, in parity with the console's admin workspace.

    soar users list                                   User Management & IAM
    soar users create USER --role ROLE --email E      (password from the prompt or --password-stdin)
    soar users update USER [--role R] [--status ACTIVE|DISABLED] [--display-name N] [--email E] [--reset-password]
    soar users delete USER [--yes]                    unused account → deleted; account with history → retired
    soar playbooks list                               Playbook Activation & Scope (registry the pipeline uses)
    soar playbooks enable ID [--version V] --reason R
    soar playbooks disable ID --reason R

Same endpoints and bodies as the console; the server enforces who may do what (only the administrator holds the
user.* / role.assign / playbook.enable|disable permissions). Nothing here executes a response action.
"""

from __future__ import annotations

import argparse
import getpass
import sys
import urllib.parse
from typing import Any, Dict, List

from soar.cli_api import ApiError, client_from_args, emit_json, paint, status_text, table, truncate
from soar.cli_console import _api_parent  # shared --url/--ca-file/--json options

MIN_REASON = 5


def _q(v: str) -> str:
    return urllib.parse.quote(str(v), safe="")


def _users(client) -> List[Dict[str, Any]]:
    return (client.get("/api/v1/iam/users") or {}).get("users") or []


def _find_user(client, username: str) -> Dict[str, Any]:
    for u in _users(client):
        if u.get("username") == username:
            return u
    raise ApiError(404, f"no account named '{username}'")


def _roles_of(u: Dict[str, Any]) -> List[str]:
    return [r if isinstance(r, str) else r.get("name", "") for r in (u.get("roles") or [])]


def _read_password(args) -> str:
    if getattr(args, "password_stdin", False):
        return sys.stdin.readline().rstrip("\r\n")
    p1 = getpass.getpass("New password: ")
    if getpass.getpass("Repeat: ") != p1:
        raise SystemExit("error: passwords do not match")
    return p1


def _need_reason(reason: str) -> None:
    if len((reason or "").strip()) < MIN_REASON:
        raise SystemExit(f"error: --reason must be at least {MIN_REASON} characters (it is recorded in the audit trail)")


# ---------------------------------------------------------------------------------------------------------- users

def cmd_users_list(args) -> int:
    client = client_from_args(args)
    users = _users(client)
    if args.json:
        emit_json({"users": users})
        return 0
    rows = [[u.get("username"), u.get("display_name") or "-", ",".join(_roles_of(u)) or "(no role)",
             status_text(u.get("status")), str(u.get("last_login_at") or "-")[:16].replace("T", " ")] for u in users]
    print(table(["USERNAME", "DISPLAY NAME", "ROLE", "STATUS", "LAST LOGIN (UTC)"], rows))
    return 0


def cmd_users_create(args) -> int:
    client = client_from_args(args)
    body = {"username": args.username, "email": args.email, "display_name": args.display_name or args.username,
            "roles": [args.role], "password": _read_password(args)}
    res = client.post("/api/v1/iam/users", body) or {}
    if args.json:
        emit_json(res)
    else:
        print(f"Created {args.username} with role {args.role}.")
    return 0


def cmd_users_update(args) -> int:
    client = client_from_args(args)
    user = _find_user(client, args.username)
    body: Dict[str, Any] = {}
    if args.role:
        body["roles"] = [args.role]
    if args.status:
        body["status"] = args.status
    if args.display_name is not None:
        body["display_name"] = args.display_name
    if args.email:
        body["email"] = args.email
    if args.reset_password:
        body["password"] = _read_password(args)
    if not body:
        raise SystemExit("error: nothing to update")
    res = client.patch(f"/api/v1/iam/users/{_q(user['id'])}", body) or {}
    if args.json:
        emit_json(res)
    else:
        u = res.get("user") or {}
        print(f"Updated {args.username}: role {','.join(_roles_of(u)) or '-'}, status {u.get('status', '-')}"
              + ("; password reset, existing sessions revoked" if args.reset_password else "") + ".")
    return 0


def cmd_users_delete(args) -> int:
    client = client_from_args(args)
    user = _find_user(client, args.username)
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("error: refusing to delete without confirmation; pass --yes in scripts")
        if input(f"Delete account {args.username}? Type 'yes': ").strip().lower() != "yes":
            print("Cancelled.")
            return 1
    res = client.request("DELETE", f"/api/v1/iam/users/{_q(user['id'])}") or {}
    if args.json:
        emit_json(res)
    elif res.get("result") == "DELETED":
        print(f"Deleted {args.username}.")
    else:
        print(f"Retired {args.username}: it has history ({', '.join(res.get('history') or {})}); "
              "disabled, roles and sessions removed, audit trail kept.")
    return 0


# ------------------------------------------------------------------------------------------------------ playbooks

def _playbooks(client) -> List[Dict[str, Any]]:
    return (client.get("/api/v1/governance/playbooks") or {}).get("playbooks") or []


def cmd_playbooks_list(args) -> int:
    client = client_from_args(args)
    pbs = _playbooks(client)
    if args.json:
        emit_json({"playbooks": pbs})
        return 0
    rows = []
    for p in sorted(pbs, key=lambda x: x.get("playbook_id") or ""):
        versions = p.get("versions") or []
        rows.append([p.get("playbook_id"), truncate(p.get("name"), 46), status_text(p.get("status")),
                     p.get("active_version") or "-", len(versions)])
    print(table(["PLAYBOOK", "NAME", "STATUS", "ACTIVE VERSION", "VERSIONS"], rows))
    enabled = sum(1 for p in pbs if p.get("status") == "ENABLED")
    print(f"\n{enabled} enabled of {len(pbs)}. The pipeline proposes only ENABLED playbooks (advisory, executed: false).")
    return 0


def cmd_playbooks_enable(args) -> int:
    _need_reason(args.reason)
    client = client_from_args(args)
    version = args.version
    if not version:
        pb = next((p for p in _playbooks(client) if p.get("playbook_id") == args.playbook_id), None)
        if pb is None:
            raise ApiError(404, f"playbook '{args.playbook_id}' is not in the registry")
        published = [v for v in (pb.get("versions") or []) if v.get("release_status") == "PUBLISHED"]
        if not published:
            raise SystemExit(f"error: {args.playbook_id} has no PUBLISHED version to enable")
        version = published[0]["version"]  # newest published (the API lists newest first)
    res = client.post(f"/api/v1/governance/playbooks/{_q(args.playbook_id)}/activate",
                      {"version": version, "reason": args.reason}) or {}
    if args.json:
        emit_json(res)
    else:
        print(f"Enabled {args.playbook_id} version {version}. New alerts use it at once.")
    return 0


def cmd_playbooks_disable(args) -> int:
    _need_reason(args.reason)
    client = client_from_args(args)
    res = client.post(f"/api/v1/governance/playbooks/{_q(args.playbook_id)}/disable", {"reason": args.reason}) or {}
    if args.json:
        emit_json(res)
    else:
        print(f"Disabled {args.playbook_id}. New alerts no longer receive its steps or containment proposal.")
    return 0


# ---------------------------------------------------------------------------------------------------- registration

ROLES = ["SOC_ANALYST_L1", "SENIOR_SOC_ANALYST", "SUPER_ADMIN", "SOC_MANAGER", "SOAR_ADMINISTRATOR",
         "SOAR_DEVELOPER", "AUDITOR_READONLY"]


def register(subparsers: Any) -> None:
    parent = _api_parent()
    pu = subparsers.add_parser("users", help="[admin] accounts and roles (administrator only)")
    us = pu.add_subparsers(dest="users_action", metavar="{list,create,update,delete}")
    us.add_parser("list", parents=[parent], help="list accounts").set_defaults(func=cmd_users_list)
    p = us.add_parser("create", parents=[parent], help="create an account with one role")
    p.add_argument("username")
    p.add_argument("--role", required=True, type=str.upper, choices=ROLES)
    p.add_argument("--email", required=True)
    p.add_argument("--display-name")
    p.add_argument("--password-stdin", action="store_true")
    p.set_defaults(func=cmd_users_create)
    p = us.add_parser("update", parents=[parent], help="change role, status, name, e-mail or password")
    p.add_argument("username")
    p.add_argument("--role", type=str.upper, choices=ROLES)
    p.add_argument("--status", type=str.upper, choices=["ACTIVE", "DISABLED"])
    p.add_argument("--display-name")
    p.add_argument("--email")
    p.add_argument("--reset-password", action="store_true")
    p.add_argument("--password-stdin", action="store_true")
    p.set_defaults(func=cmd_users_update)
    p = us.add_parser("delete", parents=[parent], help="delete (or retire, if it has history) an account")
    p.add_argument("username")
    p.add_argument("-y", "--yes", action="store_true")
    p.set_defaults(func=cmd_users_delete)

    pp = subparsers.add_parser("playbooks", help="[admin] playbook registry used by the pipeline")
    ps = pp.add_subparsers(dest="playbooks_action", metavar="{list,enable,disable}")
    ps.add_parser("list", parents=[parent], help="registry status").set_defaults(func=cmd_playbooks_list)
    p = ps.add_parser("enable", parents=[parent], help="enable a published version")
    p.add_argument("playbook_id")
    p.add_argument("--version", help="default: newest PUBLISHED version")
    p.add_argument("--reason", required=True)
    p.set_defaults(func=cmd_playbooks_enable)
    p = ps.add_parser("disable", parents=[parent], help="stop proposing a playbook")
    p.add_argument("playbook_id")
    p.add_argument("--reason", required=True)
    p.set_defaults(func=cmd_playbooks_disable)
