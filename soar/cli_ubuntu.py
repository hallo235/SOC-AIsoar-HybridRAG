"""
soar/cli_ubuntu.py — Ubuntu host commands for operators (read-only).

    soar services [--json]                    systemd state of the SOAR units + nginx + postgresql (exit 1 if a
                                              required unit is not active)
    soar logs [api|worker|pull|nginx|postgres] [-n 200] [-f] [--since "1 hour ago"] [-p warning]
                                              journalctl for that unit (needs the adm or systemd-journal group)
    soar completion bash                      bash completion script, e.g.
                                              soar completion bash | sudo tee /etc/bash_completion.d/soar

Nothing here starts, stops or restarts a service and nothing needs root: changing production stays a deliberate
human step (sudo systemctl …), as required by docs/operations/DEPLOYMENT.md.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from typing import Any, Dict, List

from soar.cli_api import paint, table

# name used on the command line -> (systemd unit, required for the platform to work)
UNITS: Dict[str, tuple] = {
    "api": ("soar-api.service", True),
    "worker": ("soar-worker.service", True),
    "pull": ("soar-wazuh-pull.service", False),  # stays disabled until the Indexer pull is verified (W-02)
    "nginx": ("nginx.service", True),
    "postgres": ("postgresql.service", False),   # may run on another host
}
_PROPS = ["ActiveState", "SubState", "UnitFileState", "MainPID", "NRestarts", "ActiveEnterTimestamp",
          "MemoryCurrent", "Result"]


def _need(binary: str) -> str:
    path = shutil.which(binary)
    if not path:
        raise SystemExit(f"error: '{binary}' not found — this command needs a systemd host (Ubuntu).")
    return path


def unit_state(unit: str, runner: Any = subprocess.run) -> Dict[str, str]:
    proc = runner([_need("systemctl"), "show", unit, "--no-pager", "--property=" + ",".join(_PROPS)],
                  capture_output=True, text=True, timeout=10)
    out: Dict[str, str] = {}
    for line in (proc.stdout or "").splitlines():
        key, _, value = line.partition("=")
        if key:
            out[key] = value
    return out


def _mem(value: str) -> str:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return "-"
    if n <= 0 or n >= 2 ** 63:  # systemd reports [not set] as 2^64-1
        return "-"
    return f"{n / 1048576:.0f} MiB"


def cmd_services(args: argparse.Namespace) -> int:
    runner = getattr(args, "_runner", subprocess.run)
    results: List[Dict[str, Any]] = []
    failed_required = []
    for name, (unit, required) in UNITS.items():
        st = unit_state(unit, runner)
        active = st.get("ActiveState", "unknown")
        if st.get("UnitFileState") in ("", None) and active == "inactive" and st.get("SubState") == "dead":
            loaded = "not-installed" if not st.get("UnitFileState") else st.get("UnitFileState")
        else:
            loaded = st.get("UnitFileState") or "-"
        if required and active != "active":
            failed_required.append(unit)
        results.append({"name": name, "unit": unit, "required": required, "active": active,
                        "sub": st.get("SubState", "-"), "enabled": loaded, "pid": st.get("MainPID", "-"),
                        "restarts": st.get("NRestarts", "-"), "since": st.get("ActiveEnterTimestamp", "") or "-",
                        "memory": _mem(st.get("MemoryCurrent", "")), "result": st.get("Result", "-")})
    if getattr(args, "json", False):
        print(json.dumps({"services": results, "ok": not failed_required}, indent=2))
        return 0 if not failed_required else 1
    rows = []
    for r in results:
        color = "32" if r["active"] == "active" else ("1;31" if r["required"] else "2")
        rows.append([r["name"], r["unit"], paint(r["active"], color) + f"/{r['sub']}", r["enabled"], r["pid"],
                     r["restarts"], r["memory"], r["since"]])
    print(table(["NAME", "UNIT", "STATE", "ENABLED", "PID", "RESTARTS", "MEMORY", "SINCE"], rows))
    if failed_required:
        print(paint(f"\nNot active: {', '.join(failed_required)}", "1;31") +
              "\n  inspect: soar logs <name> -n 100   (restart is a human decision: sudo systemctl restart <unit>)")
        return 1
    print("\nAll required units are active.")
    return 0


def build_logs_command(args: argparse.Namespace) -> List[str]:
    unit = UNITS[args.service][0]
    cmd = [_need("journalctl"), "-u", unit, "--no-pager", "-o", "short-iso", "-n", str(max(1, args.lines))]
    if args.since:
        cmd += ["--since", args.since]
    if args.priority:
        cmd += ["-p", args.priority]
    if args.follow:
        cmd.append("-f")
    if args.grep:
        cmd += ["--grep", args.grep]
    return cmd


def cmd_logs(args: argparse.Namespace) -> int:
    cmd = build_logs_command(args)
    if getattr(args, "print_command", False):
        print(" ".join(cmd))
        return 0
    sys.stdout.flush()
    try:
        if args.follow and hasattr(os, "execv"):
            os.execv(cmd[0], cmd)  # hand the terminal to journalctl so Ctrl+C behaves normally
        return subprocess.call(cmd)
    except KeyboardInterrupt:
        return 0


# ----------------------------------------------------------------------------------------------------------------
# bash completion generated from the live parser (never drifts from the real commands)
# ----------------------------------------------------------------------------------------------------------------

def _walk(parser: argparse.ArgumentParser, prefix: str, table_: Dict[str, List[str]]) -> None:
    words: List[str] = []
    for action in parser._actions:  # argparse has no public API for this
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                words.append(name)
                _walk(sub, f"{prefix} {name}".strip(), table_)
        else:
            words.extend(o for o in action.option_strings if o.startswith("--"))
            if action.choices and not action.option_strings:
                words.extend(str(c).lower() for c in action.choices)
    table_[prefix] = sorted(set(words))


def bash_completion(parser: argparse.ArgumentParser) -> str:
    words: Dict[str, List[str]] = {}
    _walk(parser, "", words)
    cases = "\n".join(f'        "{k}") opts="{" ".join(v)}" ;;' for k, v in sorted(words.items()) if k)
    return f"""# bash completion for soar (generated by: soar completion bash)
_soar_complete() {{
    local cur path w opts
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    path=""
    for ((i = 1; i < COMP_CWORD; i++)); do
        w="${{COMP_WORDS[i]}}"
        [[ "$w" == -* ]] && continue
        case "${{_soar_paths}}" in *"|${{path:+$path }}$w|"*) path="${{path:+$path }}$w" ;; esac
    done
    case "$path" in
{cases}
        *) opts="{" ".join(words.get("", []))}" ;;
    esac
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
}}
_soar_paths="|{"|".join(k for k in sorted(words) if k)}|"
complete -F _soar_complete soar
"""


def cmd_completion(args: argparse.Namespace) -> int:
    from soar.cli import build_parser
    print(bash_completion(build_parser()))
    return 0


def register(subparsers: Any) -> None:
    p = subparsers.add_parser("services", help="[ubuntu] systemd state of the SOAR units (read-only)")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_services)

    p = subparsers.add_parser("logs", help="[ubuntu] journalctl for a SOAR unit (read-only)")
    p.add_argument("service", nargs="?", default="api", choices=list(UNITS))
    p.add_argument("-n", "--lines", type=int, default=200)
    p.add_argument("-f", "--follow", action="store_true")
    p.add_argument("--since", help='e.g. "1 hour ago", "today", "2026-11-29 08:00"')
    p.add_argument("-p", "--priority", choices=["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"])
    p.add_argument("--grep", help="only lines matching this pattern")
    p.add_argument("--print-command", action="store_true", help="print the journalctl command instead of running it")
    p.set_defaults(func=cmd_logs)

    p = subparsers.add_parser("completion", help="print the bash completion script")
    p.add_argument("shell", choices=["bash"])
    p.set_defaults(func=cmd_completion)
