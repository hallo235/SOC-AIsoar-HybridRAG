"""
soar/grounding_guard.py — shared grounding guard for every Gemini output path (G-1, ADR-52).

Security boundary, not a formatter: a claim about an IP address, hostname, username or MITRE ATT&CK technique that a
model writes must be supported by the original alert data or by explicitly VERIFIED evidence. Unverified retrieval
(`unverified_knowledge`, e.g. a vector chunk) and evidence flagged as prompt injection never authorise a claim.

Two consumers:
  * pipeline AI Analyst (soar/ai_analyst.py) — `sanitize_payload` removes each finding/list item that carries an
    unsupported claim and blanks unsupported scalar text, keeping the valid findings;
  * Agent Core (soar/agents/runtime.py) — `unsupported_in_text` rejects the whole Gemini answer (status GUARDED) and the
    deterministic, already-validated answer is returned instead.

Fail closed: any internal error raises `GroundingGuardError`; callers discard the model output. After sanitising, the
result is re-scanned and an unsupported claim that survived also raises `GroundingGuardError` (so "blocked" is a checked
statement, never an assumption).

Metric semantics (computed once per evaluated model output — a retry or a cache replay is a different output event):
  ungrounded_claims_detected — distinct (kind, value) claims in the model output that are not supported;
  ungrounded_claims_blocked  — distinct unsupported claims verified ABSENT from what reaches the analyst;
  grounding_guard_triggered  — at least one unsupported claim was detected.

Known limits (documented, not hidden): IPv6 literals are not extracted; a plain alphabetic hostname is only recognised
when introduced by a keyword AND a delimiter ("host: web", "host 'web'"), alphanumeric names ("dc01", "web-01",
"srv.corp.local") are recognised after a keyword or as a fully-qualified name.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

IP, HOST, USER, MITRE = "ip", "host", "user", "mitre"

# Knowledge classes that may authorise a claim. Anything else — `unverified_knowledge`, an unknown/missing class —
# does not (fail closed). Same rule as hybrid_rag.fuse_evidence `_authorizes`.
VERIFIED_KNOWLEDGE_CLASSES = frozenset({"operational_log", "curated_knowledge", "curated_static_mapping"})
INJECTION_FLAG = "prompt_injection_suspected"

# not part of a longer dotted number; a sentence-final period ("from 203.0.113.9.") must still match
_IPV4_RE = re.compile(r"(?<![\d.])(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
_MITRE_RE = re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?!\d)")
_DELIM = r"""(?P<delim>\s*[:=]\s*|\s+[`'"(\[]|\s*[:=]\s*[`'"(\[])?"""
_HOST_KW = re.compile(r"(?i)(?<![\w-])(?:host(?:name)?|máy(?:\s+(?:chủ|trạm))?|server|endpoint|workstation|agent|"
                      r"asset|tài\s+sản|machine|device)(?![\w-])" + _DELIM + r"\s*(?P<tok>\S+)")
_USER_KW = re.compile(r"(?i)(?<![\w-])(?:user(?:name)?|account|tài\s+khoản|người\s+dùng|danh\s+tính)(?![\w-])"
                      + _DELIM + r"\s*(?P<tok>\S+)")
_DOMAIN_USER_RE = re.compile(r"(?<![\w\\])[A-Za-z0-9-]{2,}\\[A-Za-z0-9._$-]{2,}")
_FQDN_RE = re.compile(r"(?i)(?<![\w.@-])(?:[a-z0-9-]+\.)+(?:local|lan|corp|internal|intra|home|lab|ad|com|net|org|"
                      r"vn|io|edu|gov|info|biz|xyz|ru|cn|top)(?![\w-])")
_HOST_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\\$@-]{0,127}$")
_CORPUS_SPLIT = re.compile(r"[^A-Za-z0-9._\\$@-]+")
_STRIP = "`'\"()[]{}<>,;:!?*"
# Plain-word account names a model commonly asserts; always validated even in prose ("user root").
COMMON_ACCOUNT_NAMES = frozenset({"root", "admin", "administrator", "guest", "sa", "postgres", "mysql", "oracle",
                                  "system", "nobody", "daemon", "backup", "operator", "support", "test", "ubuntu",
                                  "pi", "ftp", "apache", "nginx", "jenkins", "git", "deploy", "service", "svc"})
PSEUDONYM_RE = re.compile(r"^user_(\d{1,3})$")
# Public reference sites a model may cite; they are not claims about the monitored environment.
REFERENCE_HOSTS = frozenset({"attack.mitre.org", "mitre.org", "cve.mitre.org", "nvd.nist.gov", "cisa.gov",
                             "www.cisa.gov", "owasp.org", "learn.microsoft.com"})
_STOPWORDS = frozenset("""
a an the is was are were be been being and or of to in on at for with from by as that this these those which who
has have had not no may might could should would will can its it his her their our your any all each both other
another same more most multiple several some such itself name names level count list id ids details detail logs log
activity activities event events data group groups info information context entity entities type types field fields
account accounts user users credential credentials login logins logon session sessions behavior behaviour
enumeration input privilege privileges access rights password passwords interaction awareness agent agents host
hosts server servers asset assets machine machines device devices endpoint endpoints workstation workstations
unknown none null n/a na nao khac nay do lien quan
fail failed failure failures success successful attempt attempts lockout locked created deleted
modified disabled enabled
""".split())


class GroundingGuardError(RuntimeError):
    """The guard could not establish that the output is grounded; callers must discard the model output."""


@dataclass(frozen=True)
class Claim:
    kind: str
    value: str

    def key(self) -> Tuple[str, str]:
        return self.kind, self.value


@dataclass
class GroundingContext:
    """Values a claim may be grounded in: original alert data + explicitly verified evidence (never unverified)."""
    ips: Set[str] = field(default_factory=set)
    mitre: Set[str] = field(default_factory=set)
    tokens: Set[str] = field(default_factory=set)
    pseudonyms: int = 0  # user_1..user_N produced by the outbound data policy for THIS prompt (llm_data_policy)

    def add_text(self, text: Any, *, mitre_from_text: bool) -> None:
        s = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False, default=str)
        for m in _IPV4_RE.findall(s):
            ip = _norm_ip(m)
            if ip:
                self.ips.add(ip)
        if mitre_from_text:
            self.mitre.update(t.upper() for t in _MITRE_RE.findall(s))
        for raw in _CORPUS_SPLIT.split(s):
            tok = raw.strip(".").lower()
            if not tok:
                continue
            self.tokens.add(tok)
            for part in re.split(r"[\\@]", tok):
                if part:
                    self.tokens.add(part)
            if "." in tok:
                self.tokens.add(tok.split(".", 1)[0])  # dc01.corp.local supports "dc01"

    def add_mitre(self, ids: Iterable[Any]) -> None:
        for t in ids or []:
            for m in _MITRE_RE.findall(str(t)):
                self.mitre.add(m.upper())

    def supports(self, claim: Claim) -> bool:
        if claim.kind == IP:
            return claim.value in self.ips
        if claim.kind == MITRE:
            if claim.value in self.mitre:
                return True
            # a parent technique is supported by an allowed sub-technique (less specific); the reverse is not
            return "." not in claim.value and any(m.split(".")[0] == claim.value for m in self.mitre)
        v = claim.value.lower()
        if claim.kind == USER and self.pseudonyms:
            m = PSEUDONYM_RE.match(v)
            if m and 1 <= int(m.group(1)) <= self.pseudonyms:
                return True  # stands for a real alert user replaced before the prompt left the system
        if claim.kind == HOST and v in REFERENCE_HOSTS:
            return True
        if v in self.tokens:
            return True
        parts = [p for p in re.split(r"[\\@]", v) if p]
        if claim.kind == USER and len(parts) > 1:
            return parts[-1] in self.tokens if "\\" in v else parts[0] in self.tokens
        return False


def _norm_ip(s: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _clean(tok: str) -> str:
    t = tok.strip(_STRIP)
    while t.endswith("."):
        t = t[:-1]
    if t.lower().endswith("'s"):
        t = t[:-2]
    return t


def _keyword_claims(text: str, rx: re.Pattern, kind: str, token_re: re.Pattern) -> List[Claim]:
    out: List[Claim] = []
    for m in rx.finditer(text):
        tok = _clean(m.group("tok"))
        if not tok or not token_re.match(tok) or tok.isdigit() or _norm_ip(tok) or _MITRE_RE.fullmatch(tok):
            continue
        if tok.lower() in _STOPWORDS:
            continue
        has_marker = bool(re.search(r"[0-9._\\$@-]", tok))
        if kind == HOST and not has_marker and not (m.group("delim") or "").strip():
            continue  # plain word after "host" without a delimiter is prose, not a hostname claim
        if kind == USER and not has_marker and not (m.group("delim") or "").strip()                 and tok.lower() not in COMMON_ACCOUNT_NAMES:
            # G-4 live finding: "user via / account over / user actions / user typing" are prose, not usernames.
            # Plain words count only with a delimiter ("user: x", "'x'") or when they are the account names models
            # most often invent; names with digits/./_/-/\/@ are always checked.
            continue
        out.append(Claim(kind, tok))
    return out


def extract_claims(text: Any, *, kind_hint: Optional[str] = None) -> List[Claim]:
    """Entity claims written in `text`. `kind_hint` treats the whole value as one claim of that kind (structured
    fields such as affected_entities.hosts)."""
    if text is None:
        return []
    s = str(text)
    claims: List[Claim] = []
    if kind_hint in (HOST, USER):
        tok = _clean(s.strip())
        if tok and not _norm_ip(tok):
            claims.append(Claim(kind_hint, tok))
    for m in _IPV4_RE.findall(s):
        ip = _norm_ip(m)
        if ip:
            claims.append(Claim(IP, ip))
    claims.extend(Claim(MITRE, t.upper()) for t in _MITRE_RE.findall(s))
    claims.extend(_keyword_claims(s, _HOST_KW, HOST, _HOST_TOKEN_RE))
    claims.extend(_keyword_claims(s, _USER_KW, USER, _USER_TOKEN_RE))
    claims.extend(Claim(USER, u) for u in _DOMAIN_USER_RE.findall(s))
    for m in _FQDN_RE.finditer(s):
        claims.append(Claim(HOST, m.group(0).lower()))
    seen: Set[Tuple[str, str]] = set()
    uniq = []
    for c in claims:
        if c.key() not in seen:
            seen.add(c.key())
            uniq.append(c)
    return uniq


def unsupported_in_text(text: Any, ctx: GroundingContext, *, kind_hint: Optional[str] = None) -> List[Claim]:
    return [c for c in extract_claims(text, kind_hint=kind_hint) if not ctx.supports(c)]


# ── context builders ────────────────────────────────────────────────────────────────────────────────────────────────

def evidence_is_verified(ev: Dict[str, Any]) -> bool:
    md = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
    kclass = str(ev.get("knowledge_class") or md.get("knowledge_class") or "")
    flags = list(ev.get("flags") or []) + list(md.get("flags") or [])
    return kclass in VERIFIED_KNOWLEDGE_CLASSES and INJECTION_FLAG not in flags


def alert_texts(alert: Any) -> List[Any]:
    """Original alert data (normalised fields + raw event). Attacker-controlled text is still *alert data*: the guard
    asks whether a claim is in the alert, not whether the alert is truthful."""
    out: List[Any] = []
    for attr in ("ip", "host", "agent", "user", "process", "description", "rule_id"):
        v = getattr(alert, attr, None) if not isinstance(alert, dict) else alert.get(attr)
        if v not in (None, "", "unknown"):
            out.append(str(v))
    for attr in ("raw_event", "original_source"):
        v = getattr(alert, attr, None) if not isinstance(alert, dict) else alert.get(attr)
        if v:
            out.append(v)
    return out


def build_pipeline_context(alert: Any, evidence_list: Sequence[Dict[str, Any]],
                           supported_mitre_ids: Optional[Iterable[str]], alert_mitre_ids: Iterable[str]) -> GroundingContext:
    """Pipeline allowlist. MITRE: alert-tagged IDs + Hybrid RAG `supported_mitre_ids` (verified-only by construction).
    When the caller has no fusion result, the fallback derives IDs from verified evidence entity fields only — never
    from free text and never from unverified evidence."""
    ctx = GroundingContext()
    for t in alert_texts(alert):
        ctx.add_text(t, mitre_from_text=False)
    ctx.add_mitre(alert_mitre_ids)
    verified = [ev for ev in evidence_list if isinstance(ev, dict) and evidence_is_verified(ev)]
    if supported_mitre_ids is not None:
        ctx.add_mitre(supported_mitre_ids)
    else:
        for ev in verified:
            ctx.add_mitre([ev.get("entity_value"), ev.get("target_value")])
    for ev in verified:
        for key in ("entity_value", "target_value", "description", "content", "title"):
            if ev.get(key):
                ctx.add_text(ev.get(key), mitre_from_text=False)
    return ctx


def build_text_context(*sources: Any) -> GroundingContext:
    """Agent allowlist: the deterministic, tool-verified analysis (MITRE IDs included as written there)."""
    ctx = GroundingContext()
    for s in sources:
        ctx.add_text(s, mitre_from_text=True)
    return ctx


# ── pipeline sanitiser ──────────────────────────────────────────────────────────────────────────────────────────────

SKIP_KEYS = frozenset({"evidence_refs", "playbook_id", "classification", "verdict", "attack_type", "risk",
                       "requires_approval", "requires_human_review", "requires_l2_approval", "uncertainty"})
_HOST_KEYS = frozenset({"host", "hosts", "hostname", "hostnames", "asset", "assets", "affected_hosts", "affected_assets"})
_USER_KEYS = frozenset({"user", "users", "username", "usernames", "account", "accounts", "affected_users"})


def _hint(key: Optional[str]) -> Optional[str]:
    k = (key or "").lower()
    return HOST if k in _HOST_KEYS else USER if k in _USER_KEYS else None


def payload_sha256(payload: Any) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def _scan(node: Any, ctx: GroundingContext, key: Optional[str] = None) -> List[Claim]:
    if isinstance(node, dict):
        out: List[Claim] = []
        for k, v in node.items():
            if k in SKIP_KEYS:
                continue
            out.extend(_scan(v, ctx, k))
        return out
    if isinstance(node, list):
        return [c for item in node for c in _scan(item, ctx, key)]
    if isinstance(node, str):
        return unsupported_in_text(node, ctx, kind_hint=_hint(key))
    return []


def sanitize_payload(payload: Dict[str, Any], ctx: GroundingContext) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Returns (sanitised copy, report). A list item (finding, step, MITRE id …) carrying an unsupported claim is
    removed whole; an unsupported scalar string becomes ''. Valid items are kept unchanged."""
    if not isinstance(payload, dict):
        raise GroundingGuardError("model payload is not an object")
    removed: List[Dict[str, Any]] = []
    detected: Dict[Tuple[str, str], Claim] = {}

    def walk(node: Any, path: str, key: Optional[str]) -> Any:
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                out[k] = v if k in SKIP_KEYS else walk(v, f"{path}.{k}" if path else k, k)
            return out
        if isinstance(node, list):
            kept = []
            for i, item in enumerate(node):
                bad = _scan(item, ctx, key)
                if bad:
                    for c in bad:
                        detected.setdefault(c.key(), c)
                    removed.append({"field": f"{path}[{i}]", "claims": [c.key() for c in bad]})
                    continue
                kept.append(walk(item, f"{path}[{i}]", key))
            return kept
        if isinstance(node, str):
            bad = unsupported_in_text(node, ctx, kind_hint=_hint(key))
            if bad:
                for c in bad:
                    detected.setdefault(c.key(), c)
                removed.append({"field": path, "claims": [c.key() for c in bad]})
                return ""
            return node
        return node

    clean = walk(payload, "", None)
    leftover = _scan(clean, ctx)
    if leftover:  # post-condition: nothing unsupported may reach the analyst
        raise GroundingGuardError(f"unsupported claims survived sanitising: {[c.key() for c in leftover][:5]}")
    blocked = [c for k, c in detected.items()]
    report = {
        "guard_status": "BLOCKED" if detected else "PASSED",
        "grounding_guard_triggered": bool(detected),
        "ungrounded_claims_detected": len(detected),
        "ungrounded_claims_blocked": len(blocked),
        "blocked_claims": [{"kind": c.kind, "value": c.value} for c in blocked][:50],
        "items_removed": len(removed),
        "removed_fields": [r["field"] for r in removed][:50],
        "original_output_sha256": payload_sha256(payload),
        "evaluated_on": "final_model_payload",
    }
    return clean, report


def failed_closed_report(reason: str, payload: Any = None) -> Dict[str, Any]:
    return {
        "guard_status": "FAILED_CLOSED",
        "grounding_guard_triggered": True,
        "ungrounded_claims_detected": 0,
        "ungrounded_claims_blocked": 0,
        "blocked_claims": [],
        "items_removed": 0,
        "removed_fields": [],
        "original_output_sha256": payload_sha256(payload) if payload is not None else None,
        "evaluated_on": "final_model_payload",
        "error": str(reason)[:200],
        "model_output_discarded": True,
    }
