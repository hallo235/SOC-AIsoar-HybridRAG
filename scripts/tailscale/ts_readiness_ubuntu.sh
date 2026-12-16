#!/usr/bin/env bash
# scripts/tailscale/ts_readiness_ubuntu.sh — Mission 4N.39 Tailscale readiness check for an Ubuntu host
# (SOAR VM, or the partner's Wazuh manager VM). READ-ONLY.
#
# It never installs anything, never runs `tailscale up|set|login`, never changes sysctl, firewall, DNS or
# routes, and never prints keys. It reports what exists and prints the exact official steps to run by hand.
#
#   bash ts_readiness_ubuntu.sh [--role soar|wazuh] [--quiet]
# Exit: 0 ready (no BLOCKER), 1 at least one BLOCKER, 2 usage error.
set -uo pipefail

ROLE="soar"
QUIET=0
while [ $# -gt 0 ]; do
    case "$1" in
        --role) ROLE="${2:-}"; shift 2 ;;
        --quiet) QUIET=1; shift ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
case "$ROLE" in soar|wazuh) ;; *) echo "--role must be soar or wazuh" >&2; exit 2 ;; esac

BLOCKERS=0
WARNINGS=0
say()     { [ "$QUIET" -eq 1 ] || echo "$*"; }
ok()      { say "[ OK     ] $*"; }
warn()    { WARNINGS=$((WARNINGS + 1)); echo "[ WARN   ] $*"; }
blocker() { BLOCKERS=$((BLOCKERS + 1)); echo "[ BLOCKER] $*"; }

say "== Tailscale readiness (role=${ROLE}) on $(hostname) — read-only =="

# 1. OS
if [ -r /etc/os-release ]; then
    . /etc/os-release
    ok "OS: ${PRETTY_NAME:-unknown}"
    case "${ID:-}" in ubuntu|debian) ;; *) warn "not Ubuntu/Debian: use the matching instructions at https://tailscale.com/download/linux" ;; esac
else
    warn "cannot read /etc/os-release"
fi
command -v systemctl >/dev/null 2>&1 && ok "systemd present" || warn "systemctl not found"

# 2. Tailscale client
if command -v tailscale >/dev/null 2>&1; then
    ok "tailscale CLI: $(tailscale version 2>/dev/null | head -n1)"
    if command -v systemctl >/dev/null 2>&1; then
        state=$(systemctl is-active tailscaled 2>/dev/null || true)
        [ "$state" = "active" ] && ok "tailscaled service active" || warn "tailscaled service state: ${state:-unknown}"
    fi
    backend=$(tailscale status --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("BackendState",""), ",".join((d.get("Self") or {}).get("Tags") or []) or "-")' 2>/dev/null || echo "unknown -")
    ok "tailscale backend state / tags: ${backend}"
    case "$backend" in
        Running*) expected="tag:${ROLE}"
                  echo "$backend" | grep -q "$expected" && ok "device carries ${expected}" \
                      || warn "device is not tagged ${expected} (policy grants are tag-based)";;
        *) say "           (not joined yet — see 'Manual steps' below)";;
    esac
else
    warn "tailscale not installed (see 'Manual steps' below)"
fi

# 3. Routing must stay off on a plain node (Model A: no subnet router / exit node)
fwd=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "?")
if [ "$fwd" = "1" ]; then
    warn "net.ipv4.ip_forward=1 — fine only if this host is an approved subnet router (Model B is NOT selected)"
else
    ok "net.ipv4.ip_forward=${fwd} (no routing)"
fi
if command -v tailscale >/dev/null 2>&1; then
    prefs=$(tailscale debug prefs 2>/dev/null || true)
    echo "$prefs" | grep -q '"AdvertiseRoutes": \[\s*"' && blocker "this node advertises subnet routes — not approved" || true
    echo "$prefs" | grep -qi '"ExitNodeID": "[^"]' && warn "this node uses an exit node — not part of the design" || true
fi

# 4. Service exposure on this host (anything bound to all interfaces is reachable over tailscale0 too)
if command -v ss >/dev/null 2>&1; then
    listeners=$(ss -H -ltn 2>/dev/null | awk '{print $4}')
    check_port() {  # port label must_be_loopback(1/0)
        local port="$1" label="$2" strict="$3"
        local hit
        hit=$(echo "$listeners" | grep -E "[:.]${port}\$" || true)
        if [ -z "$hit" ]; then say "[ INFO   ] ${label} (${port}) not listening"; return; fi
        if echo "$hit" | grep -qvE '^(127\.0\.0\.1|\[::1\]|::1):'; then
            if [ "$strict" = "1" ]; then blocker "${label} (${port}) listens on a non-loopback address: ${hit//$'\n'/ }"
            else ok "${label} (${port}) listening on: ${hit//$'\n'/ }"; fi
        else
            ok "${label} (${port}) loopback only"
        fi
    }
    if [ "$ROLE" = "soar" ]; then
        check_port 8765 "SOAR API (must sit behind Nginx)" 1
        check_port 5432 "PostgreSQL" 1
        check_port 7687 "Neo4j Bolt" 1
        check_port 8000 "ChromaDB server" 1
        check_port 443 "Nginx HTTPS (webhook + console)" 0
        check_port 22 "OpenSSH" 0
    else
        check_port 55000 "Wazuh API (only needed if optional flow O1 is approved)" 0
        check_port 1514 "Wazuh agent channel (partner LAN)" 0
    fi
else
    warn "ss not available; cannot inspect listening sockets"
fi

# 5. Firewall (read-only)
if command -v ufw >/dev/null 2>&1; then
    ufw_state=$(ufw status 2>/dev/null | head -n1 || true)
    ok "ufw: ${ufw_state:-needs root to read}"
else
    say "[ INFO   ] ufw not installed (iptables/nftables not inspected)"
fi

# 6. Role-specific prerequisites
if [ "$ROLE" = "soar" ]; then
    for pem in /etc/letsencrypt/live/soc/fullchain.pem /etc/letsencrypt/live/soc/privkey.pem; do
        [ -e "$pem" ] && ok "TLS file present: $pem" || blocker "TLS file missing: $pem (Nginx cannot serve the webhook)"
    done
    env_file=/opt/soc-aisoar/.env
    if [ -r "$env_file" ]; then
        for key in SOAR_WEBHOOK_TOKEN SOAR_WEBHOOK_SECRET; do
            grep -qE "^${key}=.+" "$env_file" && ok "${key} is set (value not shown)" || blocker "${key} is not set in ${env_file}"
        done
        grep -qiE '^SOAR_WEBHOOK_REQUIRE_TIMESTAMP=(1|true|yes)' "$env_file" && ok "timestamp anti-replay required" \
            || warn "SOAR_WEBHOOK_REQUIRE_TIMESTAMP is not true"
        grep -qiE '^SOC_ALLOW_REMOTE=(1|true|yes)' "$env_file" && ok "SOC_ALLOW_REMOTE=true (needed behind Nginx)" \
            || blocker "SOC_ALLOW_REMOTE is not true: Nginx-proxied webhook calls will get 403"
    else
        warn "cannot read ${env_file} (run with sudo to check webhook settings; values are never printed)"
    fi
else
    [ -x /var/ossec/integrations/custom-soar-integration ] && ok "custom-soar-integration installed" \
        || warn "custom-soar-integration not installed in /var/ossec/integrations"
    [ -r /var/ossec/etc/soar-ca.pem ] && ok "SOAR CA/certificate present: /var/ossec/etc/soar-ca.pem" \
        || warn "no /var/ossec/etc/soar-ca.pem: HTTPS to a self-signed SOAR will fail verification (by design)"
fi

cat <<'EOF'

== Manual steps (run by the device OWNER, only after both owners approved the policy) ==
  # Install from Tailscale's official package repository (https://tailscale.com/download/linux):
  curl -fsSL https://tailscale.com/install.sh | sh
  # Join the LAB tailnet with a pre-authorized, single-use auth key created for exactly this tag:
  sudo tailscale up --auth-key=<ONE-TIME-KEY> --advertise-tags=tag:<role>
  # Do NOT add --advertise-routes, --advertise-exit-node, --ssh or --accept-routes (not part of the design).
  # Leave / kill switch at any time:   sudo tailscale down     (temporary)   |   sudo tailscale logout (remove)
EOF

echo
echo "SUMMARY: blockers=${BLOCKERS} warnings=${WARNINGS}"
[ "$BLOCKERS" -eq 0 ]
