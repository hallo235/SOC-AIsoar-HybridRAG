#!/usr/bin/env python3
"""
scripts/tailscale/validate_policy.py — Mission 4N.39 offline validator for the PROPOSED Tailscale policy.

It does NOT contact Tailscale and does NOT apply anything. It checks, locally:
  1. HuJSON parses (comments + trailing commas, as the Tailscale policy file allows).
  2. Structure follows the documented policy-file / grants syntax (top-level sections, grant fields,
     `ip` forms like "tcp:443", "443", "80-443", "*", tag naming, tagOwners coverage, tests shape).
  3. Least-privilege rules for this project: no "*" source/destination, no autogroup:internet, no exit
     nodes, no route auto-approval, no Tailscale SSH rules, no `via` routing.
  4. A small default-deny evaluator runs the policy's own `tests` and every flow in network_flows.json
     (required flows must be allowed, must_be_denied and disabled optional flows must be denied).
  5. --strict: placeholder identities (example.com) are an error (use before applying for real).

The authoritative check remains Tailscale's own: the admin console rejects the file if a `tests` entry fails.
Usage: python scripts/tailscale/validate_policy.py [--policy PATH] [--flows PATH] [--strict] [--json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = ROOT / "docs" / "infrastructure" / "tailscale" / "TAILSCALE_ACCESS_POLICY.hujson"
DEFAULT_FLOWS = ROOT / "docs" / "infrastructure" / "tailscale" / "network_flows.json"

TOP_LEVEL = {"grants", "acls", "ssh", "autoApprovers", "nodeAttrs", "postures", "tagOwners", "groups", "hosts",
             "ipsets", "tests", "sshTests", "derpMap", "disableIPv4", "OneCGNATRoute", "randomizeClientPort"}
GRANT_FIELDS = {"src", "dst", "ip", "app", "srcPosture", "via"}
TEST_FIELDS = {"src", "srcPostureAttrs", "proto", "accept", "deny"}
TAG_RE = re.compile(r"^tag:[A-Za-z][A-Za-z0-9-]*$")
GROUP_RE = re.compile(r"^group:[A-Za-z0-9][A-Za-z0-9._-]*$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")
PROTO_ALIASES = {"igmp": 2, "ipv4": 4, "ip-in-ip": 4, "tcp": 6, "egp": 8, "igp": 9, "udp": 17, "gre": 47,
                 "esp": 50, "ah": 51, "sctp": 132, "icmp": 1}
PORT_RE = r"(\*|\d{1,5}(-\d{1,5})?)"
IP_SPEC_RE = re.compile(rf"^(\*|{PORT_RE}|([a-z-]+|\d{{1,3}}):{PORT_RE})$")
PLACEHOLDER_RE = re.compile(r"@example\.(com|org|net)$")


# ------------------------------------------------------------------ HuJSON

def hujson_to_json(text: str) -> str:
    """Strip // and /* */ comments and trailing commas outside strings."""
    out: List[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True; out.append(c); i += 1; continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ValueError("unterminated /* comment")
            i = j + 2
            continue
        out.append(c); i += 1
    if in_str:
        raise ValueError("unterminated string")
    stripped = "".join(out)
    # trailing commas: a comma followed only by whitespace before ] or }
    return re.sub(r",(\s*[\]}])", r"\1", stripped)


def load_policy(path: Path) -> Dict[str, Any]:
    data = json.loads(hujson_to_json(path.read_text(encoding="utf-8")))
    if not isinstance(data, dict):
        raise ValueError("policy root must be an object")
    return data


# ------------------------------------------------------------------ evaluator

def parse_ip_spec(spec: str) -> Tuple[Optional[int], int, int]:
    """Return (protocol number or None=tcp/udp/icmp, port_lo, port_hi)."""
    if spec == "*":
        return None, 0, 65535
    proto: Optional[int] = None
    ports = spec
    if ":" in spec:
        p, ports = spec.split(":", 1)
        proto = int(p) if p.isdigit() else PROTO_ALIASES[p]
    if ports == "*":
        return proto, 0, 65535
    if "-" in ports:
        lo, hi = ports.split("-", 1)
        return proto, int(lo), int(hi)
    return proto, int(ports), int(ports)


class Evaluator:
    def __init__(self, policy: Dict[str, Any]):
        self.groups: Dict[str, List[str]] = policy.get("groups", {})
        self.grants: List[Dict[str, Any]] = policy.get("grants", [])

    def identities(self, principal: str) -> Set[str]:
        ids = {principal, "*"}
        if EMAIL_RE.match(principal):
            ids |= {g for g, members in self.groups.items() if principal in members}
            ids.add("autogroup:member")
        elif principal.startswith("group:"):
            ids |= set(self.groups.get(principal, []))  # a group "acts" as its members
        if principal.startswith("tag:"):
            ids.add("autogroup:tagged")
        return ids

    def allowed(self, src: str, dst: str, proto: str, port: int) -> bool:
        src_ids = self.identities(src)
        proto_num = PROTO_ALIASES.get(proto, 6)
        for g in self.grants:
            if not (set(g.get("src", [])) & src_ids):
                continue
            if dst not in g.get("dst", []) and "*" not in g.get("dst", []):
                continue
            for spec in g.get("ip", []):
                try:
                    p, lo, hi = parse_ip_spec(spec)
                except (KeyError, ValueError):
                    continue  # reported as an error by validate(); an invalid spec grants nothing
                proto_ok = (p is None and proto_num in (6, 17, 1)) or p == proto_num
                if proto_ok and lo <= port <= hi:
                    return True
        return False


def split_dest(dest: str) -> Tuple[str, int]:
    host, _, port = dest.rpartition(":")
    return host, int(port)


# ------------------------------------------------------------------ checks

def validate(policy: Dict[str, Any], flows: Optional[Dict[str, Any]], strict: bool) -> Tuple[List[str], List[str], Dict[str, int]]:
    errors: List[str] = []
    warnings: List[str] = []
    counts = {"grants": 0, "policy_tests": 0, "flow_checks": 0}

    for key in policy:
        if key not in TOP_LEVEL:
            errors.append(f"unknown top-level section: {key}")

    groups = policy.get("groups", {})
    for g, members in groups.items():
        if not GROUP_RE.match(g):
            errors.append(f"bad group name: {g}")
        for m in members:
            if m.startswith("group:"):
                errors.append(f"{g}: groups cannot contain groups ({m})")
            elif not EMAIL_RE.match(m):
                errors.append(f"{g}: member is not an e-mail: {m}")
            elif PLACEHOLDER_RE.search(m):
                (errors if strict else warnings).append(f"{g}: placeholder member {m} must be replaced before applying")

    tag_owners = policy.get("tagOwners", {})
    for tag, owners in tag_owners.items():
        if not TAG_RE.match(tag):
            errors.append(f"bad tag name: {tag}")
        for o in owners:
            if o.startswith("group:") and o not in groups:
                errors.append(f"tagOwners[{tag}] references undefined {o}")

    def check_selector(sel: str, where: str) -> None:
        if sel == "*":
            errors.append(f"{where}: '*' is not allowed (least privilege)")
        elif sel.startswith("tag:"):
            if sel not in tag_owners:
                errors.append(f"{where}: {sel} not defined in tagOwners")
        elif sel.startswith("group:"):
            if sel not in groups:
                errors.append(f"{where}: {sel} not defined in groups")
        elif sel == "autogroup:internet":
            errors.append(f"{where}: autogroup:internet (exit-node use) is not approved")
        elif sel.startswith("autogroup:"):
            warnings.append(f"{where}: broad selector {sel}")
        elif "/" in sel:
            warnings.append(f"{where}: CIDR selector {sel} (prefer tags)")

    grants = policy.get("grants", [])
    if "acls" in policy:
        warnings.append("legacy `acls` present; this project uses grants only")
    for idx, g in enumerate(grants):
        counts["grants"] += 1
        where = f"grants[{idx}]"
        extra = set(g) - GRANT_FIELDS
        if extra:
            errors.append(f"{where}: unknown fields {sorted(extra)}")
        if not g.get("src") or not g.get("dst"):
            errors.append(f"{where}: src and dst are required")
        if not g.get("ip") and not g.get("app"):
            errors.append(f"{where}: needs `ip` or `app`")
        if g.get("via"):
            errors.append(f"{where}: `via` routing is not approved")
        for sel in g.get("src", []):
            check_selector(sel, f"{where}.src")
        for sel in g.get("dst", []):
            check_selector(sel, f"{where}.dst")
        for spec in g.get("ip", []):
            if not IP_SPEC_RE.match(spec):
                errors.append(f"{where}: invalid ip spec {spec!r}")
                continue
            try:
                p, lo, hi = parse_ip_spec(spec)
            except (KeyError, ValueError):
                errors.append(f"{where}: unknown protocol in {spec!r}")
                continue
            if hi > 65535 or lo > hi:
                errors.append(f"{where}: bad port range {spec!r}")
            if spec == "*" or (lo == 0 and hi == 65535):
                errors.append(f"{where}: all-ports grant {spec!r} is not least privilege")

    if policy.get("ssh"):
        errors.append("`ssh` rules present: Tailscale SSH is not part of the approved design")
    auto = policy.get("autoApprovers") or {}
    if auto.get("exitNode"):
        errors.append("autoApprovers.exitNode present: exit nodes are not approved")
    if auto.get("routes"):
        errors.append("autoApprovers.routes present: subnet routes need explicit per-route approval")

    ev = Evaluator(policy)
    for idx, t in enumerate(policy.get("tests", [])):
        counts["policy_tests"] += 1
        where = f"tests[{idx}]"
        extra = set(t) - TEST_FIELDS
        if extra:
            errors.append(f"{where}: unknown fields {sorted(extra)}")
        src = t.get("src")
        if not isinstance(src, str) or src == "*":
            errors.append(f"{where}: src must be a single principal")
            continue
        if src.startswith("tag:") and src not in tag_owners:
            errors.append(f"{where}: {src} not in tagOwners")
        proto = t.get("proto", "tcp")
        for kind in ("accept", "deny"):
            for dest in t.get(kind, []):
                if "*" in dest or "/" in dest:
                    errors.append(f"{where}.{kind}: {dest!r} — tests take host:port, no '*' or CIDR")
                    continue
                try:
                    host, port = split_dest(dest)
                except ValueError:
                    errors.append(f"{where}.{kind}: {dest!r} is not host:port")
                    continue
                got = ev.allowed(src, host, proto, port)
                if got != (kind == "accept"):
                    errors.append(f"{where}: expected {kind.upper()} {src} -> {dest}, evaluator says "
                                  f"{'ALLOW' if got else 'DENY'}")

    if flows:
        for f in flows.get("required_flows", []):
            counts["flow_checks"] += 1
            if not ev.allowed(f["src"], f["dst"], f["proto"], int(f["port"])):
                errors.append(f"required flow {f['id']} not allowed: {f['src']} -> {f['dst']}:{f['port']}")
        for f in flows.get("must_be_denied", []):
            counts["flow_checks"] += 1
            if ev.allowed(f["src"], f["dst"], f["proto"], int(f["port"])):
                errors.append(f"forbidden flow allowed: {f['src']} -> {f['dst']}:{f['port']} ({f['why']})")
        for f in flows.get("optional_flows", []):
            counts["flow_checks"] += 1
            allowed = ev.allowed(f["src"], f["dst"], f["proto"], int(f["port"]))
            if allowed != bool(f.get("enabled")):
                errors.append(f"optional flow {f['id']} enabled={f.get('enabled')} but policy "
                              f"{'allows' if allowed else 'denies'} it")
        declared = set(flows.get("identities", {}))
        used = {s for g in grants for s in g.get("src", []) + g.get("dst", [])}
        for sel in used - declared:
            errors.append(f"policy uses {sel} which network_flows.json does not declare")
    return errors, warnings, counts


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "\n").splitlines()[1])
    ap.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    ap.add_argument("--flows", type=Path, default=DEFAULT_FLOWS)
    ap.add_argument("--strict", action="store_true", help="placeholders are errors (use before applying)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(list(argv) if argv is not None else None)
    try:
        policy = load_policy(args.policy)
        flows = json.loads(args.flows.read_text(encoding="utf-8")) if args.flows and args.flows.exists() else None
    except (OSError, ValueError) as exc:
        print(f"PARSE ERROR: {exc}", file=sys.stderr)
        return 2
    errors, warnings, counts = validate(policy, flows, args.strict)
    report = {"policy": str(args.policy), "valid": not errors, "errors": errors, "warnings": warnings, **counts}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"policy: {args.policy}")
        print(f"grants={counts['grants']} policy_tests={counts['policy_tests']} flow_checks={counts['flow_checks']}")
        for w in warnings:
            print(f"WARNING: {w}")
        for e in errors:
            print(f"ERROR:   {e}")
        print("RESULT: " + ("VALID (offline checks)" if not errors else "INVALID"))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
