"""
soar/adapters/base.py
Mission 4N.12: Abstract Base Security Infrastructure Adapter Contract.

Defines the contract for external security telemetry source integrations:
- validate_connection()
- health_check()
- fetch_events()
- normalize_event()
- acknowledge_event()
- get_source_metadata()
"""

from __future__ import annotations

import abc
import enum
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from soar.canonical_event import CanonicalSecurityEvent, SourceType

logger = logging.getLogger("soar.adapters.base")


class ConnectionState(str, enum.Enum):
    NOT_CONFIGURED = "NOT_CONFIGURED"
    CONFIGURED = "CONFIGURED"
    CONNECTIVITY_UNKNOWN = "CONNECTIVITY_UNKNOWN"
    CONNECTED = "CONNECTED"
    AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"
    DEGRADED = "DEGRADED"
    DISCONNECTED = "DISCONNECTED"
    # Legacy / alias values for backward compatibility:
    NOT_CONNECTED = "NOT_CONNECTED"
    SIMULATED = "SIMULATED"
    CONFIGURATION_ERROR = "CONFIGURATION_ERROR"


@dataclass
class AdapterConnectionStatus:
    adapter_name: str
    source_type: str
    connection_state: str  # ConnectionState enum string
    is_live: bool
    endpoint_target: Optional[str] = None
    detail: str = ""
    # 4N.39: how far connectivity was actually proven: "none" (no network call), "tcp" (handshake only;
    # application authentication NOT verified). Never "connected" because a VPN peer is merely online.
    verification: str = "none"
    latency_ms: Optional[float] = None
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )

    @property
    def state(self) -> str:
        return self.connection_state

    @property
    def details(self) -> str:
        return self.detail

    @property
    def adapter_id(self) -> str:
        return self.adapter_name

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AdapterHealth:
    adapter_name: str
    is_healthy: bool
    latency_ms: float = 0.0
    error_count: int = 0
    total_events_processed: int = 0
    last_event_at: Optional[str] = None
    status_detail: str = "Operational"

    @property
    def state(self) -> ConnectionState:
        return ConnectionState.CONNECTED if self.is_healthy else ConnectionState.NOT_CONNECTED

    @property
    def events_ingested(self) -> int:
        return self.total_events_processed

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class BaseSecurityAdapter(abc.ABC):
    """
    Abstract Base Class for all external security telemetry adapters.
    Adheres strictly to Mission 4N.12 Safety Boundaries:
    - Never initiates unauthorized network connections.
    - Operates safely on local fixtures when live endpoint is not authorized.
    """

    def __init__(
        self,
        adapter_name: str,
        source_type: SourceType,
        source_product: str,
        source_instance: str = "default",
        config: Optional[Dict[str, Any]] = None,
        fixture_events: Optional[List[Dict[str, Any]]] = None,
        adapter_id: Optional[str] = None,
    ) -> None:
        self.adapter_name = adapter_id or adapter_name
        self._adapter_id = adapter_id or adapter_name
        self.source_type = source_type
        self.source_product = source_product
        self.source_instance = source_instance
        self.config = config or {}
        self.fixture_events = list(fixture_events or [])
        self._acknowledged_ids: set[str] = set()
        self.error_count: int = 0
        self.total_processed: int = 0

    @property
    def adapter_id(self) -> str:
        return self._adapter_id

    # ------------------------------------------------------------------ 4N.39 honest connectivity probe
    PROBE_TIMEOUT_SECONDS = 3.0
    FIXTURE_MODE_IS_HEALTHY = False

    @staticmethod
    def parse_endpoint(target: str, default_port: int) -> tuple[str, int]:
        """Return (host, port) for 'https://h:p/x', 'h:p' or 'h'. Raises ValueError on garbage."""
        from urllib.parse import urlsplit

        text = str(target or "").strip()
        if not text:
            raise ValueError("empty endpoint")
        parts = urlsplit(text if "://" in text else f"tcp://{text}")
        if not parts.hostname:
            raise ValueError(f"no host in endpoint {text!r}")
        port = parts.port
        if port is None:
            port = {"https": 443, "http": 80}.get(parts.scheme, default_port)
        return parts.hostname, int(port)

    def _probe_live_endpoint(self, target: str, default_port: int, label: str) -> AdapterConnectionStatus:
        """
        Bounded TCP handshake to an operator-authorized endpoint. Proves transport reachability only:
        CONNECTED here means "port answered", not "authenticated" (verification="tcp").
        Any failure is reported as DISCONNECTED with the real reason; nothing is fabricated.
        """
        import socket
        import time

        timeout = float(self.config.get("probe_timeout_seconds", self.PROBE_TIMEOUT_SECONDS))
        try:
            host, port = self.parse_endpoint(target, default_port)
        except ValueError as exc:
            return AdapterConnectionStatus(
                adapter_name=self.adapter_name, source_type=self.source_type.value,
                connection_state=ConnectionState.NOT_CONFIGURED.value, is_live=False,
                endpoint_target=str(target), detail=f"{label}: invalid endpoint ({exc})",
            )
        started = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                pass
        except socket.gaierror as exc:
            reason = f"DNS resolution failed for {host} ({exc.__class__.__name__})"
        except (socket.timeout, TimeoutError):
            reason = f"TCP connect to {host}:{port} timed out after {timeout:g}s"
        except OSError as exc:
            reason = f"TCP connect to {host}:{port} failed ({exc.__class__.__name__}: {exc.strerror or exc})"
        else:
            latency = round((time.perf_counter() - started) * 1000, 1)
            return AdapterConnectionStatus(
                adapter_name=self.adapter_name, source_type=self.source_type.value,
                connection_state=ConnectionState.CONNECTED.value, is_live=True,
                endpoint_target=str(target), verification="tcp", latency_ms=latency,
                detail=f"{label}: TCP {host}:{port} reachable in {latency} ms; application authentication not verified.",
            )
        self.error_count += 1
        return AdapterConnectionStatus(
            adapter_name=self.adapter_name, source_type=self.source_type.value,
            connection_state=ConnectionState.DISCONNECTED.value, is_live=False,
            endpoint_target=str(target), verification="tcp",
            latency_ms=round((time.perf_counter() - started) * 1000, 1),
            detail=f"{label}: {reason}. Events are not fetched; inbound webhooks/replay are unaffected.",
        )

    def _health_from_status(self, conn: AdapterConnectionStatus) -> AdapterHealth:
        """
        Live (probed) mode: healthy only if the probe succeeded.
        No network call made: base contract = healthy only when CONNECTED/SIMULATED; adapters that are fully
        operational on fixtures/replay set FIXTURE_MODE_IS_HEALTHY (behaviour preserved from before 4N.39).
        """
        if conn.verification != "none":
            healthy = conn.connection_state == ConnectionState.CONNECTED.value
        elif self.FIXTURE_MODE_IS_HEALTHY:
            healthy = conn.connection_state not in (ConnectionState.DISCONNECTED.value, ConnectionState.DEGRADED.value)
        else:
            healthy = conn.connection_state in (ConnectionState.CONNECTED.value, ConnectionState.SIMULATED.value)
        return AdapterHealth(
            adapter_name=self.adapter_name,
            is_healthy=healthy,
            latency_ms=conn.latency_ms or 0.0,
            error_count=self.error_count,
            total_events_processed=self.total_processed,
            status_detail=conn.detail or "Adapter operational",
        )

    @abc.abstractmethod
    def validate_connection(self) -> AdapterConnectionStatus:
        """
        Validate whether the adapter has live, authorized connectivity to the source.
        Returns NOT_CONNECTED when credentials/authorizations are not explicitly provided.
        """
        pass

    def health_check(self) -> AdapterHealth:
        """Inspect health metrics and operational status of the adapter (measured, never constant)."""
        return self._health_from_status(self.validate_connection())

    @abc.abstractmethod
    def fetch_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Fetch pending raw security events from the ingestion stream or fixture repository.
        Returns list of raw event dictionaries.
        """
        pass

    @abc.abstractmethod
    def normalize_event(self, raw_event: Dict[str, Any]) -> CanonicalSecurityEvent:
        """
        Transform a vendor raw security event into the CanonicalSecurityEvent contract.
        Must preserve original raw data and avoid unhandled exceptions.
        """
        pass

    def acknowledge_event(self, event_id: str) -> bool:
        """Acknowledge successful receipt and persistence of the event."""
        self._acknowledged_ids.add(str(event_id))
        return True

    def verify_signature(self, payload: Any, signature: str) -> bool:
        """Verify HMAC-SHA256 signature of incoming telemetry payload."""
        secret = self.config.get("secret_key")
        if not secret or not signature:
            return False
        import hashlib
        import hmac
        if isinstance(payload, (dict, list)):
            body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
        elif isinstance(payload, bytes):
            body = payload
        else:
            return False

        expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        clean_sig = signature.replace("sha256=", "").strip()
        return hmac.compare_digest(expected, clean_sig)

    def get_source_metadata(self) -> Dict[str, Any]:
        """Provide metadata describing the adapter capabilities and mode."""
        conn_status = self.validate_connection()
        return {
            "adapter_id": self.adapter_id,
            "adapter_name": self.adapter_name,
            "source_type": self.source_type.value,
            "source_product": self.source_product,
            "source_instance": self.source_instance,
            "connection_state": conn_status.connection_state,
            "is_live": conn_status.is_live,
            "supported_schema_version": "1.0.0",
            "fixtures_loaded": len(self.fixture_events),
            "acknowledged_count": len(self._acknowledged_ids),
        }
