"""
soar/wazuh_indexer/health.py — chẩn đoán phân tầng kết nối Wazuh Indexer (Mission 4N.40).

Mười tầng kiểm tra độc lập, theo thứ tự. Một tầng thất bại -> các tầng phụ thuộc phía sau là NOT_VERIFIED
(không bao giờ suy diễn thành công). Trạng thái: HEALTHY | DEGRADED | UNAVAILABLE | NOT_CONFIGURED | NOT_VERIFIED.

  1 config  2 dns  3 tcp  4 tls  5 auth  6 api  7 index_pattern  8 read_permission  9 soar_ingestion  10 postgresql

`integration_verified` chỉ True khi 1–8 đều HEALTHY: ping/DNS/TCP/TLS thành công KHÔNG BAO GIỜ đủ.
Kết quả không chứa credential, header hay nội dung alert (chỉ số lượng, tên index, timestamp mới nhất).

CLI: python -m soar.wazuh_indexer.health   (in JSON; exit 0 nếu integration_verified)
"""

from __future__ import annotations

import json
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from .client import AUTH, FORBIDDEN, IndexerError, WazuhIndexerClient, build_tls_context
from .config import IndexerConfig, load_config

HEALTHY, DEGRADED, UNAVAILABLE, NOT_CONFIGURED, NOT_VERIFIED = (
    "HEALTHY", "DEGRADED", "UNAVAILABLE", "NOT_CONFIGURED", "NOT_VERIFIED")
CHECK_ORDER = ("config", "dns", "tcp", "tls", "auth", "api", "index_pattern", "read_permission",
               "soar_ingestion", "postgresql")
INDEXER_CHECKS = CHECK_ORDER[:8]
CERT_EXPIRY_WARN_DAYS = 14


def _check(name: str, state: str, detail: str, **extra: Any) -> Dict[str, Any]:
    out = {"check": name, "state": state, "detail": detail}
    out.update({k: v for k, v in extra.items() if v is not None})
    return out


def _skipped(name: str, because: str) -> Dict[str, Any]:
    return _check(name, NOT_VERIFIED, f"not checked: depends on '{because}'")


def _cert_summary(cert: Dict[str, Any]) -> Dict[str, Any]:
    sans = [v for (k, v) in cert.get("subjectAltName", ()) if k in ("DNS", "IP Address")]
    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        try:
            days_left = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
        except ValueError:
            days_left = None
    return {"subject_alt_names": sans[:20], "not_after": not_after, "days_until_expiry": days_left}


def _soar_ingestion() -> Dict[str, Any]:
    import os
    try:
        from soar.durable_queue import durable_queue
        metrics = durable_queue.get_metrics()
    except Exception as exc:  # noqa: BLE001
        return _check("soar_ingestion", UNAVAILABLE, f"durable queue unavailable ({type(exc).__name__})")
    backend = metrics.get("backend")
    if os.getenv("SOAR_INGRESS_ENABLED", "true").strip().lower() in ("0", "false", "no", "disabled", "off"):
        return _check("soar_ingestion", DEGRADED, "ingress administratively disabled (SOAR_INGRESS_ENABLED)",
                      backend=backend)
    if backend == "postgresql":
        return _check("soar_ingestion", HEALTHY, "durable queue backed by PostgreSQL", backend=backend,
                      dead_letter_count=metrics.get("dead_letter_count"), queued_count=metrics.get("queued_count"))
    if backend == "in_memory":
        return _check("soar_ingestion", UNAVAILABLE, "queue is in-memory only (NOT durable)", backend=backend)
    return _check("soar_ingestion", DEGRADED, f"durable queue backend is '{backend}', not PostgreSQL", backend=backend)


def _postgresql() -> Dict[str, Any]:
    try:
        from soar.iam.db import check_database_connection, engine
        check_database_connection()
        dialect = getattr(engine.dialect, "name", "unknown")
    except Exception as exc:  # noqa: BLE001
        return _check("postgresql", UNAVAILABLE, f"database not reachable ({type(exc).__name__})")
    if dialect == "postgresql":
        return _check("postgresql", HEALTHY, "PostgreSQL reachable", dialect=dialect)
    return _check("postgresql", DEGRADED, f"connected database is '{dialect}', not PostgreSQL", dialect=dialect)


def run_health(
    config: Optional[IndexerConfig] = None,
    *,
    client_factory: Callable[[IndexerConfig], WazuhIndexerClient] = WazuhIndexerClient,
    resolver: Callable[..., Any] = socket.getaddrinfo,
    include_soar: bool = True,
) -> Dict[str, Any]:
    cfg = config or load_config()
    checks: List[Dict[str, Any]] = []

    def finish() -> Dict[str, Any]:
        done = {c["check"] for c in checks}
        for name in CHECK_ORDER[:8]:
            if name not in done:
                checks.append(_skipped(name, next(c["check"] for c in checks if c["state"] != HEALTHY)))
        if include_soar:
            checks.append(_soar_ingestion())
            checks.append(_postgresql())
        states = {c["check"]: c["state"] for c in checks}
        verified = all(states.get(n) == HEALTHY for n in INDEXER_CHECKS)
        if states.get("config") == NOT_CONFIGURED:
            overall = NOT_CONFIGURED
        elif any(s == UNAVAILABLE for s in states.values()):
            overall = UNAVAILABLE
        elif verified and all(s == HEALTHY for s in states.values()):
            overall = HEALTHY
        else:
            overall = DEGRADED
        return {
            "component": "wazuh_indexer",
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "overall": overall,
            "integration_verified": verified,
            "target": {"url": cfg.url or None, "index_pattern": cfg.index_pattern} if cfg.enabled else None,
            "checks": checks,
        }

    # 1. config
    if not cfg.enabled:
        checks.append(_check("config", NOT_CONFIGURED, "Wazuh Indexer pull disabled (WAZUH_PULL_ENABLED != true)"))
        return finish()
    if cfg.errors:
        checks.append(_check("config", UNAVAILABLE, "invalid configuration", errors=list(cfg.errors)))
        return finish()
    checks.append(_check("config", HEALTHY, "configuration valid", **{k: v for k, v in cfg.safe_summary().items()
                                                                       if k in ("url", "index_pattern")}))

    # 2. dns
    try:
        infos = resolver(cfg.host, cfg.port, type=socket.SOCK_STREAM)
        addrs = sorted({i[4][0] for i in infos})
        checks.append(_check("dns", HEALTHY, f"{cfg.host} resolved", addresses=addrs[:8]))
    except OSError as exc:
        checks.append(_check("dns", UNAVAILABLE, f"cannot resolve {cfg.host} ({type(exc).__name__})"))
        return finish()

    # 3. tcp
    try:
        t0 = time.perf_counter()
        sock = socket.create_connection((cfg.host, cfg.port), timeout=cfg.connect_timeout_s)
        rtt_ms = round((time.perf_counter() - t0) * 1000, 1)
    except ConnectionRefusedError:
        checks.append(_check("tcp", UNAVAILABLE, f"TCP {cfg.port} connection refused"))
        return finish()
    except (socket.timeout, TimeoutError):
        checks.append(_check("tcp", UNAVAILABLE, f"TCP {cfg.port} connect timed out after {cfg.connect_timeout_s}s"))
        return finish()
    except OSError as exc:
        checks.append(_check("tcp", UNAVAILABLE, f"TCP {cfg.port} unreachable ({type(exc).__name__})"))
        return finish()
    checks.append(_check("tcp", HEALTHY, f"TCP {cfg.port} reachable (TCP only; not an integration result)",
                         connect_ms=rtt_ms))

    # 4. tls
    try:
        ctx = build_tls_context(cfg.ca_cert)
        sock.settimeout(cfg.connect_timeout_s)
        with ctx.wrap_socket(sock, server_hostname=cfg.host) as tls:
            cert = tls.getpeercert() or {}
            version = tls.version()
        summary = _cert_summary(cert)
        days = summary.get("days_until_expiry")
        state = DEGRADED if isinstance(days, int) and days < CERT_EXPIRY_WARN_DAYS else HEALTHY
        checks.append(_check("tls", state, f"certificate verified against configured CA ({version})", **summary))
    except IndexerError as err:
        checks.append(_check("tls", UNAVAILABLE, str(err)))
        return finish()
    except ssl.SSLCertVerificationError as exc:
        checks.append(_check("tls", UNAVAILABLE, "certificate verification failed: "
                             + (getattr(exc, "verify_message", "") or "unknown reason")))
        return finish()
    except (ssl.SSLError, OSError) as exc:
        checks.append(_check("tls", UNAVAILABLE, f"TLS handshake failed ({type(exc).__name__})"))
        return finish()
    finally:
        try:
            sock.close()
        except OSError:
            pass

    client = client_factory(cfg)

    # 5. auth + 6. api
    try:
        info = client.info()
        checks.append(_check("auth", HEALTHY, "credentials accepted by the Indexer"))
        version = info.get("version", {}) if isinstance(info, dict) else {}
        checks.append(_check("api", HEALTHY, "Indexer API responded",
                             distribution=version.get("distribution", "elasticsearch-compatible"),
                             version=version.get("number")))
    except IndexerError as err:
        if err.category == AUTH:
            checks.append(_check("auth", UNAVAILABLE, "authentication rejected (HTTP 401)"))
        elif err.category == FORBIDDEN:
            checks.append(_check("auth", HEALTHY, "credentials accepted (root endpoint forbidden for this role)"))
            checks.append(_check("api", DEGRADED, "root endpoint forbidden (HTTP 403); API version unknown"))
        else:
            checks.append(_check("auth", UNAVAILABLE, f"Indexer request failed: {err}"))
        if not any(c["check"] == "api" for c in checks):
            return finish()

    # 7. index pattern
    try:
        indices = client.list_indices()
        if indices:
            names = sorted(str(i.get("index")) for i in indices)
            checks.append(_check("index_pattern", HEALTHY, f"{len(names)} index(es) match '{cfg.index_pattern}'",
                                 newest_indices=names[-3:]))
        else:
            checks.append(_check("index_pattern", UNAVAILABLE, f"no index matches '{cfg.index_pattern}'"))
            return finish()
    except IndexerError as err:
        if err.category == FORBIDDEN:
            checks.append(_check("index_pattern", NOT_VERIFIED,
                                 "role may not list indices (HTTP 403); existence inferred from the read check"))
        else:
            checks.append(_check("index_pattern", UNAVAILABLE, f"index listing failed: {err}"))
            return finish()

    # 8. read permission (một alert mới nhất; chỉ trả timestamp)
    try:
        now = datetime.now(timezone.utc)
        hits = client.search_alerts(since_iso="1970-01-01T00:00:00Z", until_iso=now.isoformat(), size=1,
                                    newest_first=True)
        newest = None
        if hits and isinstance(hits[0], dict) and isinstance(hits[0].get("_source"), dict):
            newest = hits[0]["_source"].get(cfg.time_field)
        if hits:
            checks.append(_check("read_permission", HEALTHY, "read access to alerts confirmed",
                                 newest_alert_timestamp=newest))
            idx = next(c for c in checks if c["check"] == "index_pattern")
            if idx["state"] == NOT_VERIFIED:
                idx.update(state=HEALTHY, detail="index pattern exists (alerts readable; listing not permitted)")
        else:
            checks.append(_check("read_permission", DEGRADED, "search permitted but returned no alerts"))
    except IndexerError as err:
        detail = "read permission denied (HTTP 403)" if err.category == FORBIDDEN else f"search failed: {err}"
        checks.append(_check("read_permission", UNAVAILABLE, detail))
    return finish()


def main() -> int:
    report = run_health()
    print(json.dumps(report, indent=2, default=str))
    return 0 if report["integration_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
