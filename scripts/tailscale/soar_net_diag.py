#!/usr/bin/env python3
"""
scripts/tailscale/soar_net_diag.py — Mission 4N.39 connectivity diagnostics for the SOAR <-> partner tailnet.

Read-only. It never runs `tailscale up/set/login`, never changes firewall/DNS/routes and never prints secrets.
For the given ROLE of the host it runs on, it takes the flows from docs/infrastructure/tailscale/network_flows.json:

  * required flows whose source is this role  -> DNS resolves, TCP connects, HTTPS /healthz answers (port 443,
    TLS verified against --cacert or the system store; --insecure-tls only labels the result as unverified)
  * must_be_denied flows whose source is this role -> TCP must NOT connect (refused or filtered = PASS)
  * local `tailscale status --json` (device level only, if the CLI exists)

Examples
  python3 soar_net_diag.py --role wazuh --map tag:soar=soar-vm.tailnet-xyz.ts.net --cacert /var/ossec/etc/soar-ca.pem
  python3 soar_net_diag.py --role admin --map tag:soar=soar-vm.tailnet-xyz.ts.net --map tag:wazuh=wazuh.tailnet-xyz.ts.net
  python3 soar_net_diag.py --role soar  --map tag:wazuh=100.101.102.103 --dry-run
Exit code: 0 all checks passed, 1 a check failed, 2 usage/config error.
"""
from __future__ import annotations

import argparse
import json
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FLOWS = ROOT / "docs" / "infrastructure" / "tailscale" / "network_flows.json"
ROLE_IDENTITY = {
    "soar": "tag:soar", "wazuh": "tag:wazuh", "waf": "tag:waf", "windows": "tag:windows-endpoint",
    "linux": "tag:linux-endpoint", "admin": "group:soar-admins", "partner": "group:infra-partner",
}


def tcp_check(host: str, port: int, timeout: float) -> Dict[str, Any]:
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return {"dns": False, "open": False, "detail": f"DNS failed ({exc.__class__.__name__})"}
    addr = infos[0][4][0]
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except (socket.timeout, TimeoutError):
        return {"dns": True, "addr": addr, "open": False, "detail": f"timeout after {timeout:g}s (filtered)"}
    except OSError as exc:
        return {"dns": True, "addr": addr, "open": False, "detail": f"{exc.__class__.__name__}"}
    return {"dns": True, "addr": addr, "open": True,
            "detail": f"connected in {round((time.perf_counter() - started) * 1000, 1)} ms"}


def https_healthz(host: str, port: int, timeout: float, cacert: Optional[str], insecure: bool) -> Dict[str, Any]:
    if insecure:
        ctx = ssl._create_unverified_context()  # diagnostics only; result is labelled tls_verified=False
    else:
        ctx = ssl.create_default_context(cafile=cacert or None)
    url = f"https://{host}:{port}/healthz"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=timeout, context=ctx) as r:
            return {"ok": 200 <= r.status < 300, "status": r.status, "tls_verified": not insecure}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "tls_verified": not insecure}
    except ssl.SSLError as exc:
        return {"ok": False, "status": None, "tls_verified": False,
                "detail": f"TLS verification failed ({exc.__class__.__name__}); pass --cacert with the SOAR certificate"}
    except (urllib.error.URLError, OSError) as exc:
        if isinstance(getattr(exc, "reason", None), ssl.SSLError):  # urllib wraps certificate failures
            return {"ok": False, "status": None, "tls_verified": False,
                    "detail": "TLS verification failed; pass --cacert with the SOAR certificate"}
        return {"ok": False, "status": None, "tls_verified": not insecure, "detail": exc.__class__.__name__}


def tailscale_device_status(timeout: float = 3.0) -> Dict[str, Any]:
    binary = shutil.which("tailscale")
    if not binary:
        return {"available": False, "state": "NOT_INSTALLED"}
    try:
        proc = subprocess.run([binary, "status", "--json"], capture_output=True, text=True, timeout=timeout)
        data = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"available": True, "state": "UNKNOWN", "detail": exc.__class__.__name__}
    me = data.get("Self") or {}
    return {"available": True, "state": data.get("BackendState"), "hostname": me.get("HostName"),
            "tailscale_ips": me.get("TailscaleIPs"), "tags": me.get("Tags") or [], "online": me.get("Online")}


def plan(flows: Dict[str, Any], identity: str, host_map: Dict[str, str], port_map: Dict[int, int]) -> List[Dict[str, Any]]:
    checks: List[Dict[str, Any]] = []
    for f in flows.get("required_flows", []):
        if f["src"] == identity:
            checks.append({"kind": "required", "flow": f.get("id"), "dst": f["dst"], "port": int(f["port"]),
                           "purpose": f.get("purpose", "")})
    for f in flows.get("must_be_denied", []):
        if f["src"] == identity:
            checks.append({"kind": "denied", "flow": None, "dst": f["dst"], "port": int(f["port"]),
                           "purpose": f.get("why", "")})
    for c in checks:
        c["host"] = host_map.get(c["dst"])
        c["connect_port"] = port_map.get(c["port"], c["port"])
    return checks


def run(args: argparse.Namespace) -> Dict[str, Any]:
    flows = json.loads(Path(args.flows).read_text(encoding="utf-8"))
    identity = ROLE_IDENTITY[args.role]
    host_map = dict(m.split("=", 1) for m in args.map)
    port_map = {int(a): int(b) for a, b in (p.split(":", 1) for p in args.port_map)}
    checks = plan(flows, identity, host_map, port_map)
    report: Dict[str, Any] = {"role": args.role, "identity": identity, "dry_run": args.dry_run,
                              "tailscale": None if args.dry_run else tailscale_device_status(), "checks": []}
    for c in checks:
        entry = dict(c)
        if not c["host"]:
            entry.update(result="SKIPPED", detail=f"no --map for {c['dst']}")
        elif args.dry_run:
            entry.update(result="PLANNED", detail=f"would TCP-connect {c['host']}:{c['connect_port']}"
                         + (" and GET /healthz" if c["kind"] == "required" and c["port"] == 443 else ""))
        else:
            tcp = tcp_check(c["host"], c["connect_port"], args.timeout)
            entry["tcp"] = tcp
            if c["kind"] == "required":
                ok = tcp["open"]
                if ok and c["port"] == 443:
                    hz = https_healthz(c["host"], c["connect_port"], args.timeout, args.cacert, args.insecure_tls)
                    entry["https"] = hz
                    ok = hz["ok"]
                entry["result"] = "PASS" if ok else "FAIL"
            else:
                entry["result"] = "PASS" if not tcp["open"] else "FAIL"
                entry["expected"] = "closed"
        report["checks"].append(entry)
    results = [c["result"] for c in report["checks"]]
    report["summary"] = {r: results.count(r) for r in sorted(set(results))}
    report["ok"] = "FAIL" not in results
    return report


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only SOAR tailnet diagnostics (4N.39)")
    ap.add_argument("--role", required=True, choices=sorted(ROLE_IDENTITY))
    ap.add_argument("--map", action="append", default=[], metavar="IDENTITY=HOST",
                    help="e.g. tag:soar=soar-vm.tailnet-xyz.ts.net (MagicDNS name or 100.x address)")
    ap.add_argument("--flows", default=str(DEFAULT_FLOWS))
    ap.add_argument("--cacert", help="CA/self-signed certificate of the SOAR Nginx (PEM)")
    ap.add_argument("--insecure-tls", action="store_true", help="diagnostics only; result marked tls_verified=false")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--port-map", action="append", default=[], metavar="PORT:CONNECT_PORT",
                    help="connect to a different port than the policy port (lab proxies / tests)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        if any("=" not in m for m in args.map):
            raise ValueError("--map must be IDENTITY=HOST")
        report = run(args)
    except (OSError, ValueError, KeyError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        ts = report["tailscale"] or {}
        print(f"role={report['role']} identity={report['identity']} dry_run={report['dry_run']} "
              f"tailscale={ts.get('state', 'n/a (dry-run)')}")
        for c in report["checks"]:
            extra = c.get("https") or {}
            print(f"[{c['result']:7}] {c['kind']:8} {c['dst']}:{c['port']} host={c.get('host') or '-'} "
                  f"{(c.get('tcp') or {}).get('detail', c.get('detail', ''))} "
                  f"{'https=' + str(extra.get('status')) + (' tls_verified' if extra.get('tls_verified') else ' TLS_NOT_VERIFIED') if extra else ''}")
        print("RESULT:", "OK" if report["ok"] else "FAILED", report["summary"])
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
