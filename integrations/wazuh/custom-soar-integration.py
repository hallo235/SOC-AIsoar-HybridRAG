#!/usr/bin/env python3
"""
integrations/wazuh/custom-soar-integration.py
Production-grade Wazuh Integration Script for SOC-AIsoar-HybridRAG.

Compatible with Wazuh Integration Daemon (wazuh-integratord).
Standard invocation by Wazuh Manager:
  custom-soar-integration <alert_file> <api_key> <hook_url>

Capabilities:
- Reads and parses native Wazuh alert JSON from temporary file.
- Generates HMAC-SHA256 signature and fresh timestamp headers (anti-replay).
- Configurable delivery mode: async background queue (X-SOC-Delivery: async) or inline sync.
- Bounded exponential backoff retry on transient network/service errors.
- Structured logging compliant with /var/ossec/logs/integrations.log.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

# Setup integration logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [wazuh-soar-integration] %(levelname)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stderr)],
)
logger = logging.getLogger("wazuh-soar-integration")

DEFAULT_HOOK_URL = "http://127.0.0.1:8765/api/webhook/wazuh"
MAX_RETRIES = 3
BACKOFF_FACTOR = 0.5

# 4N.39 transport hardening (Tailscale / remote SOAR):
#  * TLS verification is never disabled. A private CA / the SOAR self-signed certificate can be trusted via
#    SOAR_CA_FILE or by placing it at DEFAULT_CA_FILE (integratord does not always pass environment variables).
#  * Plain http:// is refused for non-loopback hosts unless SOAR_ALLOW_PLAINTEXT_HTTP=1.
#  * Alerts that cannot be delivered are spooled (bounded, mode 0600) and re-sent with --replay-spool.
DEFAULT_CA_FILE = "/var/ossec/etc/soar-ca.pem"
DEFAULT_SPOOL_DIR = "/var/ossec/logs/soar-spool"
SPOOL_MAX_FILES = 5000
PERMANENT_REJECT_STATUSES = {400, 413, 422}


class DeliveryError(RuntimeError):
    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status


def enforce_transport(hook_url: str) -> None:
    from urllib.parse import urlsplit

    parts = urlsplit(hook_url)
    if parts.scheme == "https":
        return
    if parts.scheme != "http":
        raise ValueError(f"Unsupported hook URL scheme: {parts.scheme!r}")
    host = (parts.hostname or "").lower()
    if host in ("127.0.0.1", "::1", "localhost"):
        return
    if os.getenv("SOAR_ALLOW_PLAINTEXT_HTTP", "").lower() in ("1", "true", "yes"):
        logger.warning("Plain HTTP to non-loopback host %s explicitly allowed (SOAR_ALLOW_PLAINTEXT_HTTP).", host)
        return
    raise ValueError(
        f"Refusing plain http:// to non-loopback host {host!r}: use https:// (Nginx on the SOAR host) "
        "or set SOAR_ALLOW_PLAINTEXT_HTTP=1 only on a path that is already encrypted end-to-end."
    )


def build_ssl_context():
    import ssl

    cafile = os.getenv("SOAR_CA_FILE", "").strip()
    if not cafile and os.path.isfile(DEFAULT_CA_FILE):
        cafile = DEFAULT_CA_FILE
    # Secure defaults stay on: CERT_REQUIRED and hostname checking.
    return ssl.create_default_context(cafile=cafile or None)


def spool_dir() -> str:
    return os.getenv("SOAR_SPOOL_DIR", "").strip() or DEFAULT_SPOOL_DIR


def spool_alert(alert_payload: Dict[str, Any], reason: str) -> Optional[str]:
    """Persist an undeliverable alert so it is not lost. Bounded; never raises."""
    directory = spool_dir()
    try:
        os.makedirs(directory, mode=0o750, exist_ok=True)
        existing = [n for n in os.listdir(directory) if n.endswith(".json")]
        if len(existing) >= SPOOL_MAX_FILES:
            logger.error("SOAR spool full (%d files) in %s: alert NOT spooled (%s)", len(existing), directory, reason)
            return None
        alert_id = str(alert_payload.get("id") or alert_payload.get("alert_id") or "noid")
        safe_id = "".join(ch for ch in alert_id if ch.isalnum() or ch in "-_.")[:64] or "noid"
        path = os.path.join(directory, f"{time.time_ns()}-{safe_id}.json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(alert_payload, fh, ensure_ascii=False)
        logger.warning("Alert spooled for later delivery: %s (%s)", path, reason)
        return path
    except Exception as exc:  # spooling must never crash the integration
        logger.error("Could not spool alert to %s: %s", directory, exc)
        return None


def replay_spool(hook_url: str, api_key: str) -> Dict[str, int]:
    """Re-send spooled alerts oldest first. Delivered -> deleted; permanently rejected -> rejected/; else kept."""
    directory = spool_dir()
    stats = {"delivered": 0, "rejected": 0, "kept": 0}
    if not os.path.isdir(directory):
        return stats
    names = sorted(n for n in os.listdir(directory) if n.endswith(".json"))
    for index, name in enumerate(names):
        path = os.path.join(directory, name)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                alert = json.load(fh)
            send_to_soar(alert, hook_url, api_key, spool_on_failure=False)
        except DeliveryError as exc:
            if exc.status in PERMANENT_REJECT_STATUSES:
                os.makedirs(os.path.join(directory, "rejected"), mode=0o750, exist_ok=True)
                os.replace(path, os.path.join(directory, "rejected", name))
                stats["rejected"] += 1
                continue
            if exc.status is None:  # SOAR unreachable: stop now, keep everything for the next run
                stats["kept"] += len(names) - index
                break
            stats["kept"] += 1
            continue
        except Exception as exc:
            logger.error("Unreadable spool file %s: %s", path, exc)
            stats["kept"] += 1
            continue
        os.remove(path)
        stats["delivered"] += 1
    logger.info("Spool replay finished: %s", stats)
    return stats


def parse_arguments() -> Tuple[str, str, str]:
    """
    Parses CLI arguments passed by Wazuh Integrator daemon.
    sys.argv[1]: alert json file path
    sys.argv[2]: api key / secret
    sys.argv[3]: hook url
    """
    alert_file = ""
    api_key = ""
    hook_url = ""

    if len(sys.argv) > 1:
        alert_file = sys.argv[1]
    if len(sys.argv) > 2:
        api_key = sys.argv[2]
    if len(sys.argv) > 3:
        hook_url = sys.argv[3]

    # Environment variable fallbacks
    alert_file = alert_file or os.getenv("WAZUH_ALERT_FILE", "")
    api_key = api_key or os.getenv("SOAR_WEBHOOK_TOKEN", "") or os.getenv("SOAR_WEBHOOK_SECRET", "")
    hook_url = hook_url or os.getenv("SOAR_WEBHOOK_URL", DEFAULT_HOOK_URL)

    return alert_file, api_key, hook_url


def read_alert(file_path: str) -> Dict[str, Any]:
    """Reads and parses Wazuh alert JSON from disk."""
    if not file_path:
        raise ValueError("Missing alert file path argument (sys.argv[1])")

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Alert file not found: {file_path}")

    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read().strip()
        if not content:
            raise ValueError(f"Alert file is empty: {file_path}")
        data = json.loads(content)

    return data


def generate_headers(payload_bytes: bytes, api_key: str) -> Dict[str, str]:
    """Builds secure HTTP headers with timestamp anti-replay and optional HMAC."""
    now_ts = str(time.time())
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Wazuh-SOAR-Integration/1.0",
        "X-SOC-Delivery": "async",
        "X-SOC-Timestamp": now_ts,
    }

    if api_key:
        headers["X-SOC-Webhook-Key"] = api_key
        headers["Authorization"] = f"Bearer {api_key}"
        # Compute HMAC-SHA256 signature
        sig = hmac.new(api_key.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
        headers["X-SOC-Signature"] = sig
        # W-05: timestamp-bound signature (server enforces it with SOAR_WEBHOOK_HMAC_V2_REQUIRED=true)
        sig_v2 = hmac.new(api_key.encode("utf-8"), now_ts.encode("utf-8") + b"." + payload_bytes,
                          hashlib.sha256).hexdigest()
        headers["X-SOC-Signature-V2"] = f"v2={sig_v2}"

    return headers


def send_to_soar(
    alert_payload: Dict[str, Any],
    hook_url: str,
    api_key: str,
    max_retries: int = MAX_RETRIES,
    spool_on_failure: bool = True,
) -> Dict[str, Any]:
    """Transmits alert to SOAR webhook endpoint with bounded exponential backoff."""
    enforce_transport(hook_url)
    ssl_context = build_ssl_context() if hook_url.lower().startswith("https://") else None
    body_json = {
        "source": "wazuh",
        "source_mode": "live",
        "alert": alert_payload,
    }
    raw_bytes = json.dumps(body_json, ensure_ascii=False).encode("utf-8")
    headers = generate_headers(raw_bytes, api_key)

    last_error: Optional[Exception] = None
    last_status: Optional[int] = None

    for attempt in range(1, max_retries + 1):
        try:
            req = urllib.request.Request(
                hook_url,
                data=raw_bytes,
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10.0, context=ssl_context) as resp:
                resp_code = resp.getcode()
                resp_body = resp.read().decode("utf-8")
                try:
                    resp_data = json.loads(resp_body)
                except Exception:
                    resp_data = {"raw": resp_body}

                logger.info(
                    "Alert successfully delivered to SOAR webhook. HTTP %d: %s",
                    resp_code,
                    resp_data.get("status", "OK"),
                )
                return resp_data
        except urllib.error.HTTPError as http_err:
            last_error = http_err
            status = http_err.code
            last_status = status
            err_body = http_err.read().decode("utf-8", errors="replace")
            logger.warning(
                "Delivery attempt %d/%d failed with HTTP %d: %s",
                attempt,
                max_retries,
                status,
                err_body,
            )
            # Do not retry 4xx client errors (e.g. 400 schema error, 401 auth rejected)
            if 400 <= status < 500 and status != 429:
                break
        except Exception as net_err:
            last_error = net_err
            logger.warning(
                "Delivery attempt %d/%d encountered network error: %s",
                attempt,
                max_retries,
                net_err,
            )

        if attempt < max_retries:
            sleep_s = BACKOFF_FACTOR * (2 ** (attempt - 1))
            time.sleep(sleep_s)

    message = f"Failed to deliver alert to SOAR after {max_retries} attempts: {last_error}"
    if spool_on_failure and last_status not in PERMANENT_REJECT_STATUSES:
        spool_alert(alert_payload, message)
    raise DeliveryError(message, status=last_status)


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--replay-spool":
        # Usage: custom-soar-integration.py --replay-spool <api_key> <hook_url>   (cron or manual, after an outage)
        sys.argv = [sys.argv[0], ""] + sys.argv[2:]
        _, api_key, hook_url = parse_arguments()
        try:
            enforce_transport(hook_url)
        except ValueError as exc:
            logger.error("%s", exc)
            return 2
        stats = replay_spool(hook_url, api_key)
        return 0 if stats["kept"] == 0 else 1
    try:
        alert_file, api_key, hook_url = parse_arguments()
        logger.info("Processing alert from: %s -> Hook: %s", alert_file, hook_url)
        alert_data = read_alert(alert_file)
        send_to_soar(alert_data, hook_url, api_key)
        return 0
    except Exception as exc:
        logger.error("Wazuh SOAR integration execution failed: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
