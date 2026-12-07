"""
soar/edr/live_bridge.py — controlled execution of an APPROVED Four-Eyes block (EDR-LIVE-01, ADR-47).

Decision 2026-11-30 (owner + lab): S4 (web01) and S7 (dc01) move from "advisory only" to "controlled execution through
Four-Eyes, off by default". Nothing runs unless ALL of these hold:
  * SOAR_EDR_LIVE_RESPONSE_ENABLED=true and WAZUH_API_ENABLED=true (both default off);
  * the approval is APPROVED by an L2 who is not the requester, and the requester is a human (escalation), never the
    orchestrator;
  * the alert is a live record, its rule id is in SOAR_EDR_RULE_IDS and its agent id in SOAR_EDR_AGENTS;
  * the target is a valid external IP: never one in SOAR_EDR_NEVER_BLOCK (lab: wazuh01, the SOAR host, the VMware host's
    management IP, the four fw01 gateways) or in SOAR_INTERNAL_CIDRS; real values live in .env only (public repo);
  * no block of the same IP on the same agent was submitted in the last SOAR_EDR_BLOCK_TTL_S seconds (persisted check,
    works across the API and worker processes and across restarts).
The result is persisted in ``analyst_review.response_execution`` (the approval record keeps the decision only and its
advisory ``executed: false``). Wazuh results (651/652/100150) arriving through the webhook — usually in the worker
process — are folded into that persisted record by :func:`fold_ar_event_persisted`.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json as _json
import logging
import os
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from .ar_telemetry import BLOCK_FAILED, BLOCK_REPORTED, UNBLOCKED, ArEvent
from .inventory import EndpointInventory
from .response_gateway import ResponseGateway, ResponsePolicyError
from .wazuh_client import WazuhApiError, WazuhHttpClient

logger = logging.getLogger("soar.edr.live_bridge")

KEY = "response_execution"
IN_FORCE = {"SUBMITTED", "APPLIED_REPORTED", "PARTIAL", "TIMED_OUT", "VERIFIED"}
SYSTEM_REQUESTERS = {"", "system:orchestrator", None}


def _truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


def live_enabled() -> bool:
    return _truthy("SOAR_EDR_LIVE_RESPONSE_ENABLED") and _truthy("WAZUH_API_ENABLED")


def _csv(name: str) -> List[str]:
    return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]


def _networks(name: str) -> List[ipaddress._BaseNetwork]:
    out = []
    for item in _csv(name):
        try:
            out.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            logger.warning("ignoring invalid network in %s", name)
    return out


def protected_reason(ip: str) -> Optional[str]:
    """Why this IP may never be blocked, or None."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "not a valid IP address"
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return "loopback/unspecified/multicast/link-local"
    if any(addr in n for n in _networks("SOAR_EDR_NEVER_BLOCK")):
        return "listed in SOAR_EDR_NEVER_BLOCK (infrastructure)"
    if any(addr in n for n in _networks("SOAR_INTERNAL_CIDRS")):
        return "internal source (SOAR_INTERNAL_CIDRS)"
    return None


_SEV_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def block_first_min_severity() -> Optional[str]:
    """BLOCK-FIRST-01 (owner 2026-12-07): "chặn trước, điều tra sau" from this severity up (HIGH or CRITICAL);
    unset/empty/invalid = off (the detection contract and the rule engine decide the action, as before)."""
    v = os.getenv("SOAR_BLOCK_MIN_SEVERITY", "").strip().upper()
    return v if v in ("HIGH", "CRITICAL") else None


def block_first_applies(severity: Any, ip: Any) -> bool:
    """True when the alert's severity reaches SOAR_BLOCK_MIN_SEVERITY and its source IP may be blocked at all
    (valid, not infrastructure, not internal). The proposal still needs a human requester and a different approver."""
    floor = block_first_min_severity()
    if not floor or not ip:
        return False
    if _SEV_RANK.get(str(severity or "").upper(), -1) < _SEV_RANK[floor]:
        return False
    return protected_reason(str(ip)) is None


def ttl_seconds() -> int:
    try:
        return max(60, int(os.getenv("SOAR_EDR_BLOCK_TTL_S", "900")))
    except ValueError:
        return 900


def _parse(ts: Any) -> Optional[datetime]:
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# ── real HTTPS transport (stdlib, strict TLS — same context builder as the Indexer client; ADR-60 pinned exception) ─

def _norm_fp(value: str) -> str:
    return "".join(ch for ch in str(value or "").lower() if ch in "0123456789abcdef")


def _single_cert_sha256(ca_file: str) -> Optional[str]:
    """SHA-256 of the DER certificate when the file holds exactly ONE PEM certificate, else None."""
    import re as _re
    import ssl
    try:
        pem = open(ca_file, "r", encoding="ascii", errors="strict").read()
    except (OSError, UnicodeDecodeError):
        return None
    blocks = _re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, _re.S)
    if len(blocks) != 1 or "PRIVATE KEY" in pem:
        return None
    try:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(blocks[0])).hexdigest()
    except ValueError:
        return None


def api_tls_context(ca_file: str):
    """TLS context for the Wazuh Manager API (ADR-60).

    Default: the same strict context as the Indexer client (RFC 5280 profile, VERIFY_X509_STRICT, no partial chain).
    The lab's root CA from wazuh-certs-tool has no Key Usage extension, which the strict profile rejects although the
    chain is otherwise valid. When WAZUH_API_CA_PIN_SHA256 is set, it must equal the SHA-256 fingerprint of the ONE
    certificate in WAZUH_API_CA_FILE; only then the RFC 5280 profile check is relaxed for this context. Everything
    else stays verified: chain to that pinned root only, signature, validity, hostname (check_hostname), TLS >= 1.2,
    no partial chain. A pin that does not match refuses the connection (fail closed)."""
    import ssl
    from soar.wazuh_indexer.client import build_tls_context
    ctx = build_tls_context(ca_file)
    raw = os.getenv("WAZUH_API_CA_PIN_SHA256", "").strip()
    if not raw:
        return ctx
    pin = _norm_fp(raw)
    if len(pin) != 64 or any(ch not in "0123456789abcdefABCDEF: " for ch in raw):
        raise WazuhApiError("WAZUH_API_CA_PIN_SHA256 must be a SHA-256 fingerprint (64 hex digits)")
    actual = _single_cert_sha256(ca_file)
    if actual is None:
        raise WazuhApiError("WAZUH_API_CA_PIN_SHA256 is set: WAZUH_API_CA_FILE must hold exactly one certificate")
    if actual != pin:
        raise WazuhApiError("WAZUH_API_CA_FILE does not match WAZUH_API_CA_PIN_SHA256 (refusing the connection)")
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    if not (ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED):
        raise WazuhApiError("TLS verification must stay on (hostname + certificate required)")
    logger.info("Wazuh API TLS: pinned root CA %s…; RFC 5280 strict profile relaxed for this CA only (ADR-60)", pin[:16])
    return ctx


def make_transport(ca_file: str) -> Callable[..., Dict[str, Any]]:
    ctx = api_tls_context(ca_file)

    def transport(method: str, url: str, headers: Optional[Dict[str, str]] = None, json: Any = None,
                  timeout: float = 10.0, verify: bool = True, auth: Optional[tuple] = None) -> Dict[str, Any]:
        if not verify:
            raise ValueError("TLS verification cannot be disabled")
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https":
            raise ValueError("Wazuh API must use HTTPS")
        h = dict(headers or {})
        if auth:
            h["Authorization"] = "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        body = None
        if json is not None:
            body = _json.dumps(json).encode("utf-8")
            h["Content-Type"] = "application/json"
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
        try:
            conn.request(method, u.path + (("?" + u.query) if u.query else ""), body=body, headers=h)
            resp = conn.getresponse()
            raw = resp.read(1_000_000)
            status = resp.status
        finally:
            conn.close()
        try:
            doc = _json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            doc = {}
        return {"status": status, "json": doc}

    return transport


def default_api() -> WazuhHttpClient:
    ca = os.getenv("WAZUH_API_CA_FILE", "").strip()
    if not ca:
        raise WazuhApiError("WAZUH_API_CA_FILE is not set (the lab root CA for the Manager API)")
    return WazuhHttpClient(transport=make_transport(ca))


# ── eligibility and execution ─────────────────────────────────────────────────────────────────────────────────────

def _field(record: Any, name: str) -> Any:
    return record.get(name) if isinstance(record, dict) else getattr(record, name, None)


def eligibility(record: Any, rec: Dict[str, Any]) -> tuple:
    """(ok, reason, context) — every refusal names its rule."""
    if str(_field(record, "status") or "").upper() != "APPROVED":
        return False, "approval is not APPROVED", {}
    if str(_field(record, "action") or "").upper() != "BLOCK":
        return False, "proposed action is not BLOCK", {}
    if str(rec.get("source_mode") or "") != "live":
        return False, "alert is not a live record", {}
    if _field(record, "requested_by") in SYSTEM_REQUESTERS:
        return False, "no human requester (escalate first: Four-Eyes needs two people)", {}
    alert = rec.get("source_alert") if isinstance(rec.get("source_alert"), dict) else {}
    raw = alert.get("original_source") if isinstance(alert.get("original_source"), dict) else alert
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    agent_id = str(agent.get("id") or "").strip()
    rule_id = str(rule.get("id") or alert.get("rule_id") or "").strip()
    ip = str(_field(record, "target") or "").strip()
    ctx = {"agent_id": agent_id, "agent_name": agent.get("name"), "rule_id": rule_id, "ip": ip}
    if not agent_id.isdigit() or agent_id not in _csv("SOAR_EDR_AGENTS"):
        return False, f"agent '{agent_id or '?'}' is not in SOAR_EDR_AGENTS", ctx
    # BLOCK-FIRST-01: a rule outside the scenario list is executable when the case reaches SOAR_BLOCK_MIN_SEVERITY
    if rule_id not in _csv("SOAR_EDR_RULE_IDS") and not block_first_applies(rec.get("severity"), ip):
        return False, f"rule '{rule_id or '?'}' is not an executable scenario (SOAR_EDR_RULE_IDS)", ctx
    why = protected_reason(ip)
    if why:
        return False, f"target {ip or '?'} is protected: {why}", ctx
    return True, "", ctx


def _executions(store: Any, limit: int = 500) -> List[Dict[str, Any]]:
    try:
        recs = store.list_recommendations(limit=limit, source_mode="live")
    except TypeError:
        recs = store.list_recommendations(limit=limit)
    return [r for r in recs if isinstance((r.get("analyst_review") or {}).get(KEY), dict)]


def _active_block(store: Any, agent_id: str, ip: str, now: datetime) -> Optional[str]:
    for r in _executions(store):
        ex = r["analyst_review"][KEY]
        sent = _parse(ex.get("submitted_at"))
        if (ex.get("agent_id") == agent_id and ex.get("ip") == ip and ex.get("state") in IN_FORCE and sent
                and (now - sent).total_seconds() < ttl_seconds()):
            return r.get("recommendation_id")
    return None


def _ticket(approval_id: str) -> str:
    return "SOC-" + str(int(hashlib.sha256(str(approval_id).encode()).hexdigest()[:8], 16) % 10**8)


def execute_for_approval(record: Any, rec: Dict[str, Any], *, approver: str, approver_user_id: Optional[str],
                         store: Any, api: Any = None, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """Run the approved block when every rule allows it. None = live response off (advisory behaviour unchanged)."""
    if not live_enabled():
        return None
    now = now or datetime.now(timezone.utc)
    base = {"decided_by": approver, "approval_id": _field(record, "approval_id"), "at": now.isoformat()}
    ok, reason, ctx = eligibility(record, rec)
    if not ok:
        return {**base, **ctx, "state": "NOT_EXECUTED", "reason": reason, "executed": False}
    existing = _active_block(store, ctx["agent_id"], ctx["ip"], now)
    if existing:
        return {**base, **ctx, "state": "NOT_EXECUTED", "executed": False,
                "reason": f"already blocked on this agent by {existing} within {ttl_seconds()} s"}
    try:
        api = api or default_api()
        inv = EndpointInventory()
        ep = inv.upsert_from_wazuh(api.get_agent(ctx["agent_id"]) or {"id": ctx["agent_id"]})
        gw = ResponseGateway(inv, api, live_enabled=True, clock=lambda: now)
        req = gw.request(capability="block_ip", endpoint_id=ep.endpoint_id, params={"ip": ctx["ip"]},
                         requester=str(_field(record, "requested_by")),
                         requester_id=_field(record, "requested_by_user_id"),
                         requester_permissions=["edr:respond:network"],
                         reason=str(_field(record, "reason") or "Four-Eyes approved block")[:500],
                         ticket_ref=_ticket(base["approval_id"]))
        gw.approve(req.request_id, approver=approver, approver_id=approver_user_id,
                   approver_permissions=["edr:respond:approve"], reason="Four-Eyes approval in SOAR")
        gw.execute(req.request_id, executor=approver, executor_permissions=["edr:respond:execute"])
        res = req.execution_result or {}
        return {**base, **ctx, "request_id": req.request_id, "state": req.state, "executed": bool(req.executed),
                "command": res.get("command"), "submitted_at": res.get("submitted_at"),
                "error": res.get("error"), "audit": [{"action": a["action"], "result": a["result"], "hash": a["hash"]}
                                                      for a in gw.audit_log]}
    except (ResponsePolicyError, WazuhApiError, ValueError, OSError) as exc:
        return {**base, **ctx, "state": "FAILED", "executed": False, "error": f"{type(exc).__name__}: {exc}"}


# ── Wazuh results folded into the persisted execution (any process) ───────────────────────────────────────────────

def fold_ar_event_persisted(store: Any, event: ArEvent, *, match_window_s: float = 120.0) -> List[str]:
    """Update the persisted execution(s) a 651/652/100150 result answers. Returns the recommendation ids changed."""
    ev_time = _parse(event.timestamp) or datetime.now(timezone.utc)
    rows = [r for r in _executions(store) if r["analyst_review"][KEY].get("agent_id") == event.agent_id]
    evidence = {"rule_id": event.rule_id, "alert_id": event.alert_id, "timestamp": event.timestamp}
    targets: List[tuple] = []
    if event.kind == BLOCK_REPORTED:
        targets = [(r, "APPLIED_REPORTED") for r in rows
                   if r["analyst_review"][KEY].get("ip") == event.ip and r["analyst_review"][KEY].get("state") == "SUBMITTED"]
    elif event.kind == UNBLOCKED:
        targets = [(r, "UNBLOCKED") for r in rows if r["analyst_review"][KEY].get("ip") == event.ip
                   and r["analyst_review"][KEY].get("state") in ("SUBMITTED", "APPLIED_REPORTED", "VERIFIED")]
    elif event.kind == BLOCK_FAILED:
        near = [r for r in rows if r["analyst_review"][KEY].get("state") == "SUBMITTED"
                and _parse(r["analyst_review"][KEY].get("submitted_at"))
                and abs((ev_time - _parse(r["analyst_review"][KEY]["submitted_at"])).total_seconds()) <= match_window_s]
        if len(near) == 1:
            targets = [(near[0], "FAILED")]
    changed = []
    for r, state in targets:
        review = dict(r.get("analyst_review") or {})
        ex = dict(review[KEY])
        ex["state"] = state
        ex["executed"] = state in ("APPLIED_REPORTED", "UNBLOCKED")
        ex.setdefault("results", []).append({**evidence, "state": state})
        review[KEY] = ex
        store.update_review(r["recommendation_id"], status=r.get("status") or "IN_REVIEW", analyst_review=review,
                            reviewed_by="wazuh:active-response", audit_action="active_response_result")
        changed.append(r["recommendation_id"])
    return changed


# ── EDR-L2-01: what an L2 sees before and after deciding (read-only; never returns infrastructure lists) ───────────

def _approval_of(rec: Dict[str, Any]) -> Dict[str, Any]:
    review = rec.get("analyst_review") if isinstance(rec.get("analyst_review"), dict) else {}
    apr = review.get("approval") if isinstance(review.get("approval"), dict) else {}
    return apr if apr.get("approval_id") else (rec.get("approval") if isinstance(rec.get("approval"), dict) else {})


def preflight(rec: Dict[str, Any], store: Any, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """What approving this case's BLOCK proposal would do, decided by the same rules as :func:`execute_for_approval`
    (no Wazuh call). None when the case has no BLOCK proposal."""
    apr = _approval_of(rec)
    if str(apr.get("action") or "").upper() != "BLOCK":
        return None
    now = now or datetime.now(timezone.utc)
    live = live_enabled()
    ok, reason, ctx = eligibility({**apr, "status": "APPROVED"}, rec)
    already = _active_block(store, ctx.get("agent_id", ""), ctx.get("ip", ""), now) if ok else None
    if already:
        reason = f"already blocked on this agent by {already} within {ttl_seconds()} s"
    would = bool(live and ok and not already)
    return {"live": live, "eligible": bool(ok and not already), "would_execute": would,
            "reason": reason or ("" if live else "EDR live response is OFF (SOAR_EDR_LIVE_RESPONSE_ENABLED)"),
            "agent_id": ctx.get("agent_id"), "agent_name": ctx.get("agent_name"), "rule_id": ctx.get("rule_id"),
            "ip": ctx.get("ip") or apr.get("target"), "ttl_s": ttl_seconds(), "executed": False}


def status_summary(store: Any, *, probe: bool = False, api: Any = None, limit: int = 20) -> Dict[str, Any]:
    """EDR status for the L2 console: switches, scope, recent executions; with ``probe`` a read-only Manager API check
    (health + the in-scope agents). Protected networks are counted, never listed (public repo / least disclosure)."""
    now = datetime.now(timezone.utc)
    rows = []
    for r in _executions(store):
        ex = r["analyst_review"][KEY]
        sent = _parse(ex.get("submitted_at"))
        rows.append({"recommendation_id": r.get("recommendation_id"), "alert_id": r.get("alert_id"),
                     "state": ex.get("state"), "agent_id": ex.get("agent_id"), "agent_name": ex.get("agent_name"),
                     "ip": ex.get("ip"), "rule_id": ex.get("rule_id"), "decided_by": ex.get("decided_by"),
                     "submitted_at": ex.get("submitted_at"), "at": ex.get("at"),
                     "reason": ex.get("reason") or ex.get("error"),
                     "in_force": bool(ex.get("state") in IN_FORCE and sent
                                      and (now - sent).total_seconds() < ttl_seconds())})
    rows.sort(key=lambda x: str(x.get("at") or x.get("submitted_at") or ""), reverse=True)
    out: Dict[str, Any] = {
        "live": live_enabled(), "api_enabled": _truthy("WAZUH_API_ENABLED"),
        "response_enabled": _truthy("SOAR_EDR_LIVE_RESPONSE_ENABLED"),
        "ca_pinned": bool(os.getenv("WAZUH_API_CA_PIN_SHA256", "").strip()),
        "agents_in_scope": _csv("SOAR_EDR_AGENTS"), "rule_ids": _csv("SOAR_EDR_RULE_IDS"),
        "protected_networks": len(_networks("SOAR_EDR_NEVER_BLOCK")), "ttl_s": ttl_seconds(),
        "in_force": sum(1 for x in rows if x["in_force"]), "executions": rows[:limit], "executed": False,
    }
    if probe:
        if not out["api_enabled"]:
            out["probe"] = {"status": "DISABLED"}
        else:
            try:
                api = api or default_api()
                health = api.health() or {}
                if health.get("status") != "UP":  # the detail may carry the Manager address: not returned
                    out["probe"] = {"status": str(health.get("status") or "DOWN")}
                    return out
                scope = set(out["agents_in_scope"])
                agents = [{"id": a.get("id"), "name": a.get("name"), "status": a.get("status"),
                           "platform": (a.get("os") or {}).get("platform"), "version": a.get("version")}
                          for a in api.list_agents(limit=500) if str(a.get("id")) in scope]
                out["probe"] = {"status": "OK", "api_version": health.get("api_version"), "agents": agents,
                                "missing": sorted(scope - {str(a["id"]) for a in agents})}
            except (WazuhApiError, ValueError, OSError) as exc:
                out["probe"] = {"status": "UNREACHABLE", "error": type(exc).__name__}
    return out
