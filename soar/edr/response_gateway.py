"""
soar/edr/response_gateway.py — Cổng đáp ứng endpoint có quản trị (policy -> quyền -> Four-Eyes -> thực thi -> xác minh -> audit).

Bất biến:
1. Chỉ capability trong catalog; tham số qua validator kiểu (không có shell/SQL/Cypher/HTTP tự do).
2. Backend kiểm tra quyền của requester/approver (danh sách permission do IAM cung cấp) — LLM không cấp quyền.
3. Four-Eyes: approver != requester (so cả username và user id, không phân biệt hoa thường).
4. Mọi yêu cầu có lý do, ticket, đúng 1 endpoint, hạn hiệu lực; quá hạn -> EXPIRED, không thực thi.
5. Thực thi thật chỉ khi ``SOAR_EDR_LIVE_RESPONSE_ENABLED=true`` VÀ adapter không phải mock trong môi trường production.
   Mặc định: DRY_RUN_NOT_EXECUTED, ``executed=False``.
6. Timeout => TIMED_OUT (kết quả KHÔNG xác định, bắt buộc xác minh), lỗi một phần => PARTIAL; không báo thành công giả.
7. Audit append-only, chuỗi hash (prev_hash) để phát hiện chỉnh sửa.

Giới hạn hiện tại (ghi trong REMAINING_RISKS.md): kho yêu cầu ở bộ nhớ (interface ``ResponseStore`` để thay bằng PostgreSQL).
"""

from __future__ import annotations

import enum
import hashlib
import json
import os
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, NoReturn, Optional

from .capabilities import CapabilityKind, get_capability
from .inventory import EndpointInventory
from .wazuh_client import WazuhApiError, WazuhApiPort, WazuhUnavailableError

APPROVE_PERMISSION = "edr:respond:approve"
EXECUTE_PERMISSION = "edr:respond:execute"
TICKET_RE = re.compile(r"^[A-Z][A-Z0-9]{1,9}-\d{1,8}$")  # vd. INC-1234, SOC-42
MIN_REASON_CHARS = 10

# capability -> (lệnh active-response theo OS). Các script "soar-*" là custom, phải được triển khai + kiểm thử trước khi bật.
AR_COMMANDS = {
    "block_ip": {"linux": "firewall-drop", "windows": "netsh"},
    # EDR-AR-01: no "unblock_ip" mapping. The Wazuh API has no delete command; a block is removed by the active-response
    # <timeout> configured on the manager (lab: 900 s). Early unblock is a manual action on the agent.
    "isolate_endpoint": {"linux": "soar-isolate", "windows": "soar-isolate"},
    "release_isolation": {"linux": "soar-release", "windows": "soar-release"},
    "kill_process": {"linux": "soar-kill-process", "windows": "soar-kill-process"},
    "quarantine_file": {"linux": "soar-quarantine", "windows": "soar-quarantine"},
    "restore_file": {"linux": "soar-restore", "windows": "soar-restore"},
    "block_hash": {"windows": "soar-block-hash"},
    "disable_account": {"linux": "disable-account", "windows": "soar-disable-account"},
    "enable_account": {"linux": "enable-account", "windows": "soar-enable-account"},
}


class ResponseState(str, enum.Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    DRY_RUN_NOT_EXECUTED = "DRY_RUN_NOT_EXECUTED"
    SUCCEEDED = "SUCCEEDED"  # legacy name; live execution now ends in SUBMITTED until an observed effect is verified
    SUBMITTED = "SUBMITTED"  # EDR-AR-01: manager accepted the command (error:0), NOT proof that the agent applied it
    APPLIED_REPORTED = "APPLIED_REPORTED"  # EDR-AR-02: agent reported the add with this IP (rule 651 + srcip)
    UNBLOCKED = "UNBLOCKED"  # EDR-AR-02: removed by the active-response timeout (rule 652)
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    VERIFIED = "VERIFIED"


TERMINAL_FOR_APPROVAL = {ResponseState.REJECTED, ResponseState.EXPIRED}


class ResponsePolicyError(PermissionError):
    """Vi phạm chính sách — yêu cầu bị từ chối, không có tác động nào."""


@dataclass
class ResponseRequest:
    request_id: str
    capability: str
    endpoint_id: str
    agent_id: Optional[str]
    os_platform: Optional[str]
    params: Dict[str, Any]
    requester: str
    requester_id: Optional[str]
    reason: str
    ticket_ref: str
    created_at: str
    expires_at: str
    state: str = ResponseState.PENDING_APPROVAL.value
    approver: Optional[str] = None
    approver_id: Optional[str] = None
    decision_reason: Optional[str] = None
    decided_at: Optional[str] = None
    executed: bool = False
    execution_result: Dict[str, Any] = field(default_factory=dict)
    verification: Dict[str, Any] = field(default_factory=dict)
    idempotency_key: Optional[str] = None
    rollback_of: Optional[str] = None
    rollback_request_id: Optional[str] = None
    rollback_status: Optional[str] = None
    scope: str = "single_endpoint"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ResponseGateway:
    def __init__(self, inventory: EndpointInventory, api: WazuhApiPort, *, live_enabled: Optional[bool] = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc), ar_timeout_s: float = 30.0) -> None:
        self.inventory = inventory
        self.api = api
        env_live = os.getenv("SOAR_EDR_LIVE_RESPONSE_ENABLED", "").strip().lower() in {"1", "true", "yes"}
        self.live_enabled = env_live if live_enabled is None else bool(live_enabled)
        self.clock = clock
        self.ar_timeout_s = ar_timeout_s
        try:  # EDR-AR-01: equals the manager's active-response <timeout> (lab: 900 s); no repeat block inside it
            self.block_ttl_s = max(60, int(os.getenv("SOAR_EDR_BLOCK_TTL_S", "900")))
        except ValueError:
            self.block_ttl_s = 900
        self._requests: Dict[str, ResponseRequest] = {}
        self._by_idem: Dict[str, str] = {}
        self.audit_log: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------ audit
    def _audit(self, action: str, actor: str, req: Optional[ResponseRequest], result: str, **details: Any) -> None:
        prev = self.audit_log[-1]["hash"] if self.audit_log else "0" * 64
        rec = {"ts": self.clock().isoformat(), "action": action, "actor": actor, "result": result,
               "request_id": req.request_id if req else None, "capability": req.capability if req else None,
               "endpoint_id": req.endpoint_id if req else None, "details": details, "prev_hash": prev}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()
        self.audit_log.append(rec)

    def verify_audit_chain(self) -> bool:
        prev = "0" * 64
        for rec in self.audit_log:
            body = {k: v for k, v in rec.items() if k != "hash"}
            if rec["prev_hash"] != prev or hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest() != rec["hash"]:
                return False
            prev = rec["hash"]
        return True

    def _active_block(self, req: ResponseRequest) -> Optional[ResponseRequest]:
        """Another block of the same IP on the same agent that may still be in force (SOAR-side dedup, EDR-AR-01)."""
        live = {ResponseState.SUBMITTED.value, ResponseState.VERIFIED.value, ResponseState.PARTIAL.value,
                ResponseState.TIMED_OUT.value, ResponseState.SUCCEEDED.value, ResponseState.APPLIED_REPORTED.value}
        now = self.clock()
        for other in self._requests.values():
            if (other is req or other.capability != "block_ip" or other.agent_id != req.agent_id
                    or other.params.get("ip") != req.params.get("ip") or other.state not in live):
                continue
            sent = (other.execution_result or {}).get("submitted_at")
            try:
                age = (now - datetime.fromisoformat(sent)).total_seconds() if sent else 0.0
            except ValueError:
                age = 0.0
            if age < self.block_ttl_s:
                return other
        return None

    def apply_ar_event(self, event: Any, *, match_window_s: float = 120.0) -> List[ResponseRequest]:
        """
        EDR-AR-02: fold a Wazuh active-response result (soar.edr.ar_telemetry.ArEvent) into the block request it answers.
          BLOCK_REPORTED (651 + srcip)  -> APPLIED_REPORTED, executed=True (the agent ran the add with this IP)
          BLOCK_FAILED (100150 / 651 without srcip; no IP) -> FAILED when exactly one block on that agent was submitted
                                          within the window; several candidates are only annotated (never guessed)
          UNBLOCKED (652 + srcip)       -> UNBLOCKED (timeout removal)
        Returns the requests changed. Audited. A result nobody asked for (manual/automatic block) changes nothing.
        """
        from .ar_telemetry import BLOCK_FAILED, BLOCK_REPORTED, UNBLOCKED as EV_UNBLOCKED
        try:
            ev_time = datetime.fromisoformat(event.timestamp) if event.timestamp else self.clock()
        except ValueError:
            ev_time = self.clock()

        def submitted_at(r: ResponseRequest) -> Optional[datetime]:
            sent = (r.execution_result or {}).get("submitted_at")
            try:
                return datetime.fromisoformat(sent) if sent else None
            except ValueError:
                return None

        blocks = [r for r in self._requests.values()
                  if r.capability == "block_ip" and r.agent_id == event.agent_id and submitted_at(r) is not None]
        changed: List[ResponseRequest] = []
        evidence = {"source": "wazuh_active_response", "rule_id": event.rule_id, "alert_id": event.alert_id,
                    "timestamp": event.timestamp, "agent": event.agent_name}
        if event.kind == BLOCK_REPORTED:
            for r in blocks:
                if r.params.get("ip") == event.ip and r.state == ResponseState.SUBMITTED.value:
                    r.state, r.executed = ResponseState.APPLIED_REPORTED.value, True
                    r.verification = {**evidence, "observed_effect": "agent_reported_add",
                                      "independent": False}
                    changed.append(r)
        elif event.kind == EV_UNBLOCKED:
            for r in blocks:
                if r.params.get("ip") == event.ip and r.state in (ResponseState.SUBMITTED.value,
                                                                  ResponseState.APPLIED_REPORTED.value,
                                                                  ResponseState.VERIFIED.value):
                    r.state = ResponseState.UNBLOCKED.value
                    r.execution_result = {**(r.execution_result or {}), "unblocked": evidence}
                    changed.append(r)
        elif event.kind == BLOCK_FAILED:
            near = [r for r in blocks if r.state == ResponseState.SUBMITTED.value
                    and (sent := submitted_at(r)) is not None
                    and abs((ev_time - sent).total_seconds()) <= match_window_s]
            if len(near) == 1:
                r = near[0]
                r.state, r.executed = ResponseState.FAILED.value, False
                r.execution_result = {**(r.execution_result or {}), "outcome": "AGENT_REPORTED_FAILURE",
                                      "failure": evidence}
                changed.append(r)
            else:
                for r in near:
                    r.execution_result = {**(r.execution_result or {}), "ambiguous_failure": evidence}
        for r in changed:
            self._audit("active_response_result", "wazuh", r, r.state, rule_id=event.rule_id, alert_id=event.alert_id)
        return changed

    def get(self, request_id: str) -> ResponseRequest:
        if request_id not in self._requests:
            raise KeyError(request_id)
        return self._requests[request_id]

    def _deny(self, action: str, actor: str, req: Optional[ResponseRequest], msg: str) -> NoReturn:
        self._audit(action, actor, req, "DENIED", reason=msg)
        raise ResponsePolicyError(msg)

    def _expired(self, req: ResponseRequest) -> bool:
        return self.clock() >= datetime.fromisoformat(req.expires_at)

    # ---------------------------------------------------------------- request
    def request(self, *, capability: str, endpoint_id: str, params: Dict[str, Any], requester: str,
                requester_permissions: List[str], reason: str, ticket_ref: str, requester_id: Optional[str] = None,
                ttl_minutes: Optional[int] = None, idempotency_key: Optional[str] = None,
                rollback_of: Optional[str] = None) -> ResponseRequest:
        if idempotency_key and idempotency_key in self._by_idem:
            return self._requests[self._by_idem[idempotency_key]]
        try:
            cap = get_capability(capability)
        except KeyError as exc:
            self._deny("request_response", requester, None, str(exc))
        if cap.kind != CapabilityKind.RESPONSE:
            self._deny("request_response", requester, None, f"'{capability}' là capability chỉ đọc — không đi qua gateway đáp ứng")
        if cap.required_permission not in set(requester_permissions or []):
            self._deny("request_response", requester, None, f"thiếu quyền '{cap.required_permission}'")
        if len(str(reason or "").strip()) < MIN_REASON_CHARS:
            self._deny("request_response", requester, None, "thiếu lý do (>= 10 ký tự)")
        if not TICKET_RE.match(str(ticket_ref or "")):
            self._deny("request_response", requester, None, "ticket_ref không hợp lệ (vd. INC-1234)")
        ep = self.inventory.get(endpoint_id)
        if ep is None:
            self._deny("request_response", requester, None, f"endpoint '{endpoint_id}' không có trong inventory")
        if not ep.wazuh_agent_id:
            self._deny("request_response", requester, None, "endpoint không có Wazuh agent id — không thể đáp ứng qua Wazuh")
        if not ep.os_platform:
            self._deny("request_response", requester, None, "chưa xác định hệ điều hành endpoint")
        if ep.os_platform not in cap.os_support or ep.os_platform not in AR_COMMANDS.get(cap.name, {}):
            self._deny("request_response", requester, None, f"'{cap.name}' không hỗ trợ trên {ep.os_platform}")
        if ep.agent_status in ("disconnected", "never_connected"):
            self._deny("request_response", requester, None, f"agent {ep.agent_status} — không thể nhận lệnh")
        try:
            clean = cap.validate_params(params)
        except (ValueError, TypeError) as exc:
            self._deny("request_response", requester, None, f"tham số không hợp lệ: {exc}")
        ttl = int(ttl_minutes or cap.default_ttl_minutes)
        if ttl <= 0 or ttl > cap.max_ttl_minutes:
            self._deny("request_response", requester, None, f"ttl_minutes ngoài phạm vi (1..{cap.max_ttl_minutes})")
        now = self.clock()
        req = ResponseRequest(
            request_id=f"edr-{uuid.uuid4().hex[:12]}", capability=cap.name, endpoint_id=endpoint_id,
            agent_id=ep.wazuh_agent_id, os_platform=ep.os_platform, params=clean, requester=requester,
            requester_id=requester_id, reason=reason.strip(), ticket_ref=ticket_ref,
            created_at=now.isoformat(), expires_at=(now + timedelta(minutes=ttl)).isoformat(),
            idempotency_key=idempotency_key, rollback_of=rollback_of,
        )
        self._requests[req.request_id] = req
        if idempotency_key:
            self._by_idem[idempotency_key] = req.request_id
        self._audit("request_response", requester, req, "PENDING_APPROVAL", ticket=ticket_ref, params=clean)
        return req

    # --------------------------------------------------------------- decision
    def _decide(self, request_id: str, approve: bool, approver: str, approver_permissions: List[str],
                reason: str, approver_id: Optional[str]) -> ResponseRequest:
        req = self.get(request_id)
        action = "approve_response" if approve else "reject_response"
        if req.state != ResponseState.PENDING_APPROVAL.value:
            self._deny(action, approver, req, f"yêu cầu ở trạng thái {req.state}, không thể quyết định")
        if self._expired(req):
            req.state = ResponseState.EXPIRED.value
            self._audit(action, approver, req, "EXPIRED")
            raise ResponsePolicyError("yêu cầu đã hết hạn")
        same_user = str(approver).strip().lower() == str(req.requester).strip().lower()
        same_id = bool(approver_id and req.requester_id and str(approver_id) == str(req.requester_id))
        if same_user or same_id:
            self._deny(action, approver, req, "Four-Eyes: người phê duyệt không được là người yêu cầu")
        if APPROVE_PERMISSION not in set(approver_permissions or []):
            self._deny(action, approver, req, f"thiếu quyền '{APPROVE_PERMISSION}'")
        if len(str(reason or "").strip()) < MIN_REASON_CHARS:
            self._deny(action, approver, req, "thiếu lý do quyết định (>= 10 ký tự)")
        req.state = (ResponseState.APPROVED if approve else ResponseState.REJECTED).value
        req.approver, req.approver_id, req.decision_reason = approver, approver_id, reason.strip()
        req.decided_at = self.clock().isoformat()
        self._audit(action, approver, req, req.state)
        return req

    def approve(self, request_id: str, *, approver: str, approver_permissions: List[str], reason: str,
                approver_id: Optional[str] = None) -> ResponseRequest:
        return self._decide(request_id, True, approver, approver_permissions, reason, approver_id)

    def reject(self, request_id: str, *, approver: str, approver_permissions: List[str], reason: str,
               approver_id: Optional[str] = None) -> ResponseRequest:
        return self._decide(request_id, False, approver, approver_permissions, reason, approver_id)

    # -------------------------------------------------------------- execution
    def execute(self, request_id: str, *, executor: str, executor_permissions: List[str]) -> ResponseRequest:
        req = self.get(request_id)
        if req.state != ResponseState.APPROVED.value:
            self._deny("execute_response", executor, req, f"chỉ thực thi yêu cầu APPROVED (hiện {req.state})")
        if EXECUTE_PERMISSION not in set(executor_permissions or []):
            self._deny("execute_response", executor, req, f"thiếu quyền '{EXECUTE_PERMISSION}'")
        if not req.agent_id:  # request() refuses endpoints without one; kept as a guard for restored requests
            self._deny("execute_response", executor, req, "endpoint không có Wazuh agent id")
        if self._expired(req):
            req.state = ResponseState.EXPIRED.value
            self._audit("execute_response", executor, req, "EXPIRED")
            raise ResponsePolicyError("phê duyệt đã hết hạn — cần yêu cầu mới")
        command = (AR_COMMANDS.get(req.capability) or {}).get(req.os_platform or "")
        if not command:  # e.g. unblock_ip: recorded as a failure (audited), nothing is sent
            hint = " (unblock happens through the active-response timeout)" if req.capability == "unblock_ip" else ""
            req.state, req.executed = ResponseState.FAILED.value, False
            req.execution_result = {"mode": "LIVE" if self.live_enabled else "DRY_RUN", "outcome": "NOT_SUPPORTED",
                                    "error": f"'{req.capability}' has no Wazuh active-response command for "
                                             f"{req.os_platform}{hint}"}
            self._audit("execute_response", executor, req, req.state, error="not_supported")
            return req
        if req.capability == "block_ip":
            # EDR-AR-01: firewall-drop/netsh read the IP from alert.data.srcip; arguments are ignored by the script.
            arguments, alert_data = [], {"srcip": str(req.params["ip"])}
            active = self._active_block(req)
            if active:
                self._deny("execute_response", executor, req,
                           f"IP already blocked on this agent by {active.request_id} (within {self.block_ttl_s} s): "
                           "a repeated call duplicates the firewall rule")
        else:
            arguments, alert_data = [f"{k}={v}" for k, v in sorted(req.params.items())], None
        if not self.live_enabled:
            req.state = ResponseState.DRY_RUN_NOT_EXECUTED.value
            req.executed = False
            req.execution_result = {"mode": "DRY_RUN", "would_run": {"agent_id": req.agent_id, "command": command,
                                                                      "arguments": arguments},
                                    "alert_data": alert_data or {},
                                    "note": "SOAR_EDR_LIVE_RESPONSE_ENABLED != true — không gửi lệnh tới endpoint"}
            self._audit("execute_response", executor, req, req.state, command=command)
            return req
        try:
            res = self.api.run_active_response(req.agent_id, command, arguments, timeout_s=self.ar_timeout_s,
                                               alert_data=alert_data)
        except ValueError as exc:  # command outside the allowlist / malformed agent id: nothing was sent
            req.state = ResponseState.FAILED.value
            req.executed = False
            req.execution_result = {"mode": "LIVE", "error": f"refused before sending: {exc}"}
            self._audit("execute_response", executor, req, req.state, error="refused")
            return req
        except TimeoutError:
            req.state = ResponseState.TIMED_OUT.value
            req.executed = False  # không xác định — không khẳng định đã thực thi
            req.execution_result = {"mode": "LIVE", "outcome": "UNKNOWN", "requires_verification": True}
            self._audit("execute_response", executor, req, req.state)
            return req
        except (WazuhUnavailableError, WazuhApiError, ConnectionError) as exc:
            req.state = ResponseState.FAILED.value
            req.executed = False
            req.execution_result = {"mode": "LIVE", "error": f"{type(exc).__name__}: {exc}"}
            self._audit("execute_response", executor, req, req.state, error=type(exc).__name__)
            return req
        failed = res.get("failed") or []
        affected = res.get("affected") or []
        if failed and affected:
            req.state = ResponseState.PARTIAL.value
        elif failed or not affected:
            req.state = ResponseState.FAILED.value
        else:
            req.state = ResponseState.SUBMITTED.value
        # EDR-AR-01: error:0 means "sent to the agent", and the confirmation rule 651 fires even when the script failed.
        # Only verify() with an observed effect marks the response executed.
        req.executed = False
        req.execution_result = {"mode": "LIVE", "outcome": "SUBMITTED_UNVERIFIED", "requires_verification": True,
                                "affected": affected, "failed": failed, "is_mock": bool(res.get("is_mock")),
                                "submitted_at": self.clock().isoformat(), "command": command,
                                "alert_data": alert_data or {}}
        self._audit("execute_response", executor, req, req.state, affected=len(affected), failed=len(failed))
        return req

    def verify(self, request_id: str, *, verifier: str, observed_effect: bool, evidence: str) -> ResponseRequest:
        req = self.get(request_id)
        if req.state not in (ResponseState.SUBMITTED.value, ResponseState.SUCCEEDED.value, ResponseState.PARTIAL.value,
                             ResponseState.TIMED_OUT.value):
            self._deny("verify_response", verifier, req, f"không có gì để xác minh ở trạng thái {req.state}")
        req.verification = {"verifier": verifier, "observed_effect": bool(observed_effect), "evidence": evidence,
                            "verified_at": self.clock().isoformat()}
        if observed_effect:
            req.state = ResponseState.VERIFIED.value
            req.executed = True
        self._audit("verify_response", verifier, req, "VERIFIED" if observed_effect else "NOT_OBSERVED")
        return req

    # --------------------------------------------------------------- rollback
    def request_rollback(self, request_id: str, *, requester: str, requester_permissions: List[str], reason: str,
                         ticket_ref: str, requester_id: Optional[str] = None) -> ResponseRequest:
        orig = self.get(request_id)
        cap = get_capability(orig.capability)
        if not cap.rollback_capability:
            self._deny("request_rollback", requester, orig, f"'{orig.capability}' không có thao tác rollback")
        if orig.os_platform not in AR_COMMANDS.get(cap.rollback_capability, {}):
            # EDR-AR-01: e.g. block_ip -> unblock_ip: the Wazuh API has no delete command
            self._deny("request_rollback", requester, orig,
                       f"'{cap.rollback_capability}' cannot be sent through the Wazuh API: the block is removed by the "
                       f"active-response timeout ({self.block_ttl_s} s)")
        if orig.state not in (ResponseState.SUBMITTED.value, ResponseState.SUCCEEDED.value, ResponseState.PARTIAL.value,
                              ResponseState.VERIFIED.value, ResponseState.TIMED_OUT.value):
            self._deny("request_rollback", requester, orig, f"không cần rollback ở trạng thái {orig.state}")
        rb_params = {k: v for k, v in orig.params.items() if k in get_capability(cap.rollback_capability).params}
        rb = self.request(capability=cap.rollback_capability, endpoint_id=orig.endpoint_id, params=rb_params,
                          requester=requester, requester_permissions=requester_permissions, reason=reason,
                          ticket_ref=ticket_ref, requester_id=requester_id, rollback_of=orig.request_id)
        orig.rollback_request_id = rb.request_id
        orig.rollback_status = "REQUESTED"
        return rb

    def finalize_rollback(self, rollback_request_id: str) -> ResponseRequest:
        rb = self.get(rollback_request_id)
        if not rb.rollback_of:
            raise ValueError("không phải yêu cầu rollback")
        orig = self.get(rb.rollback_of)
        ok = rb.state in (ResponseState.SUCCEEDED.value, ResponseState.VERIFIED.value)
        orig.rollback_status = "ROLLED_BACK" if ok else (
            "ROLLBACK_FAILED" if rb.state in (ResponseState.FAILED.value, ResponseState.PARTIAL.value, ResponseState.TIMED_OUT.value)
            else f"ROLLBACK_{rb.state}")
        self._audit("finalize_rollback", "system", orig, orig.rollback_status, rollback_request_id=rb.request_id)
        return orig
