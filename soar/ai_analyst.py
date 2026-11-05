from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from langchain_google_genai import ChatGoogleGenerativeAI

from .analyst_schemas import AnalystResult
from .schemas import NormalizedAlert


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if hasattr(value, "content"):
        content = getattr(value, "content")
        if isinstance(content, list):
            parts: List[str] = []
            for item in content:
                if isinstance(item, dict):
                    parts.append(str(item.get("text") or item.get("content") or json.dumps(item, ensure_ascii=False, default=str)))
                else:
                    parts.append(str(item))
            return "".join(parts)
        return _as_text(content)
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value)


def _to_plain_dict(item: Any) -> Dict[str, Any]:
    if item is None:
        return {}
    if hasattr(item, "to_dict") and callable(getattr(item, "to_dict")):
        return item.to_dict()
    if hasattr(item, "__dict__"):
        return vars(item)
    if isinstance(item, dict):
        return dict(item)
    return {"raw": str(item)}


class AIAnalyst:
    """
    Evidence-grounded analysis layer for SOC alerts without any live destructive execution.
    Thiết kế chuyên biệt cho vai trò SOC Level 1:
    - Đọc hiểu alert, đối chiếu bằng chứng Graph RAG.
    - Trả về JSON schema ổn định với đầy đủ 17 trường bắt buộc.
    - Chống hallucination, phân biệt rõ Fact, Inference và Recommendation.
    """

    def __init__(
        self,
        client: Any | None = None,
        *,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        enable_live: Optional[bool] = None,
    ) -> None:
        self.api_key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        self.model = model or os.getenv("GEMINI_MODEL", "models/gemini-3.5-flash")
        if enable_live is None:
            enable_live = os.getenv("SOAR_ENABLE_LIVE_ENRICHMENT", "").strip().lower() in {"1", "true", "yes", "on"}
        self.live_enabled = enable_live
        self.client = client
        if self.client is None and self.api_key and self.live_enabled:
            self.client = ChatGoogleGenerativeAI(
                model=self.model,
                temperature=0.2,
                google_api_key=self.api_key,
                max_retries=1,
                timeout=20.0,
            )

    def _build_prompt(self, alert: NormalizedAlert, context: Any | None) -> str:
        context_summary = "No additional context provided."
        evidence = []
        if context is not None:
            if hasattr(context, "evidence"):
                evidence = getattr(context, "evidence")
                context_summary = f"Context status: {getattr(context, 'status', 'UNKNOWN')}; evidence_count={len(evidence)}"
            elif isinstance(context, dict):
                evidence = context.get("evidence", [])
                context_summary = f"Context status: {context.get('status', 'UNKNOWN')}; evidence_count={len(evidence)}"
        
        alert_payload = {
            "alert_id": alert.alert_id,
            "event_id": alert.event_id,
            "trace_id": alert.trace_id,
            "correlation_id": alert.correlation_id,
            "source": alert.source,
            "severity": alert.severity,
            "rule_id": alert.rule_id,
            "description": alert.description,
            "host": alert.host,
            "user": alert.user,
            "ip": alert.ip,
            "process": alert.process,
            "status": alert.status,
            "timestamp": alert.timestamp,
        }
        evidence_ids = []
        for item in evidence:
            if isinstance(item, dict):
                evidence_ids.append(str(item.get("evidence_id") or item.get("id") or "unknown"))
            else:
                evidence_ids.append(str(getattr(item, "evidence_id", "unknown")))
        context_summary = f"{context_summary}; evidence_ids={evidence_ids}"
        
        return (
            "You are a Senior SOC Level 1 Analyst AI Assistant. Analyze only the supplied alert and evidence. "
            "Do not hallucinate, do not fabricate IOCs, do not execute system commands, and do not trigger destructive policy actions. "
            "Provide a strictly structured JSON response with the exact keys: "
            "alert_summary, severity_assessment, observations, inferences, recommendations, uncertainties, "
            "missing_information, limitations, model_metadata, classification, attack_type, mitre_techniques, "
            "reasoning, false_positive_assessment, playbook_id, analyst_notes, requires_human_review. "
            "Return valid JSON only, no markdown fences. "
            f"Alert={json.dumps(alert_payload, ensure_ascii=False)}. "
            f"Context={context_summary}. "
            "Requirements: "
            "1. severity_assessment is an object with level (CRITICAL|HIGH|MEDIUM|LOW), rationale, confidence (high|medium|low); "
            "2. observations and inferences are arrays of objects containing statement plus evidence_refs; "
            "3. recommendations are arrays of objects with action, reason, evidence_refs, risk, requires_approval; "
            "4. uncertainties, missing_information, and limitations are arrays of strings; "
            "5. model_metadata is an object containing provider, model, analysis_mode, evidence_count; "
            "6. classification is a string (e.g., 'SECURITY_INCIDENT', 'POLICY_VIOLATION'); "
            "7. attack_type is a concise string (e.g., 'SQL_INJECTION', 'XSS', 'PATH_TRAVERSAL', 'RCE', 'BRUTE_FORCE'); "
            "8. mitre_techniques is an array of ATT&CK IDs (e.g., ['T1190']); "
            "9. reasoning is a concise explanation grounded in facts; "
            "10. false_positive_assessment is an object with is_likely_false_positive (bool), indicators (list), rationale (str); "
            "11. playbook_id is the matching WAF playbook code if applicable (e.g., 'WAF-001'); "
            "12. requires_human_review is true for all non-trivial decisions. "
            "Ground all reasoning in the actual alert and context."
        )

    def _normalize_model_output(self, raw: Any) -> Dict[str, Any]:
        text = _as_text(raw)
        if not text:
            raise ValueError("Model returned empty content.")
        match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, flags=re.DOTALL | re.IGNORECASE)
        if match:
            text = match.group(1)
        payload = json.loads(text)
        if not isinstance(payload, dict):
            raise ValueError("Model response is not a JSON object.")
        return payload

    def _filter_evidence_refs(self, evidence_refs: Any, valid_ids: Sequence[str]) -> List[str]:
        valid_set = {str(item) for item in valid_ids}
        if not isinstance(evidence_refs, list):
            return []
        filtered = []
        for item in evidence_refs:
            ref = str(item)
            if ref in valid_set and ref not in filtered:
                filtered.append(ref)
        return filtered

    def _build_result(self, alert: NormalizedAlert, context: Any, payload: Dict[str, Any]) -> AnalystResult:
        evidence_ids: List[str] = []
        evidence_list: List[Dict[str, Any]] = []
        if context is not None:
            if hasattr(context, "evidence"):
                for item in getattr(context, "evidence", []):
                    raw_record = getattr(item, "metadata", {}).get("raw_record", {}) if hasattr(item, "metadata") else {}
                    candidate = getattr(item, "evidence_id", None) or raw_record.get("evidence_id") or raw_record.get("id")
                    if candidate is not None and str(candidate).strip() and str(candidate).strip().lower() not in {"unknown", "n/a", "none", "null"}:
                        evidence_ids.append(str(candidate))
                    evidence_list.append(_to_plain_dict(item))
            elif isinstance(context, dict):
                for item in context.get("evidence", []):
                    candidate = item.get("evidence_id") or item.get("id") or item.get("metadata", {}).get("raw_record", {}).get("evidence_id") if isinstance(item, dict) else None
                    if candidate:
                        evidence_ids.append(str(candidate))
                    evidence_list.append(_to_plain_dict(item))

        def safe_list(value: Any) -> List[Any]:
            if isinstance(value, list):
                return value
            return []

        severity = payload.get("severity_assessment") or {}
        observations = [
            {"statement": str(item.get("statement", "")), "evidence_refs": self._filter_evidence_refs(item.get("evidence_refs", []), evidence_ids)}
            for item in safe_list(payload.get("observations"))
            if isinstance(item, dict)
        ]
        inferences = [
            {
                "statement": str(item.get("statement", "")),
                "evidence_refs": self._filter_evidence_refs(item.get("evidence_refs", []), evidence_ids),
                "uncertainty": str(item.get("uncertainty", "low")),
            }
            for item in safe_list(payload.get("inferences"))
            if isinstance(item, dict)
        ]
        recommendations = [
            {
                "action": str(item.get("action", "")),
                "reason": str(item.get("reason", "")),
                "evidence_refs": self._filter_evidence_refs(item.get("evidence_refs", []), evidence_ids),
                "risk": str(item.get("risk", "LOW")),
                "requires_approval": bool(item.get("requires_approval", True)),
            }
            for item in safe_list(payload.get("recommendations"))
            if isinstance(item, dict)
        ]

        # Parse confidence float
        raw_conf = payload.get("confidence") or severity.get("confidence") or 0.85
        try:
            confidence_val = float(raw_conf)
        except (ValueError, TypeError):
            conf_str = str(raw_conf).lower().strip()
            confidence_val = 0.9 if conf_str == "high" else (0.4 if conf_str == "low" else 0.75)

        # False positive assessment
        fp_data = payload.get("false_positive_assessment")
        if not isinstance(fp_data, dict):
            fp_data = {
                "is_likely_false_positive": False,
                "indicators": [],
                "rationale": "Dấu hiệu tấn công phù hợp với luật ModSecurity WAF đã được ghi nhận trên hệ thống.",
            }

        # MITRE techniques extraction
        mitre_list = [str(t) for t in safe_list(payload.get("mitre_techniques"))]
        if not mitre_list and isinstance(alert.raw_event, dict):
            rule_mitre = alert.raw_event.get("rule", {}).get("mitre", {}) if isinstance(alert.raw_event.get("rule"), dict) else {}
            if isinstance(rule_mitre, dict) and "id" in rule_mitre:
                mitre_list = [str(m) for m in rule_mitre["id"]]

        attack_type = str(payload.get("attack_type") or "UNKNOWN")
        summary_text = str(payload.get("alert_summary") or payload.get("summary") or alert.description)

        pb_id = str(payload.get("playbook_id") or "")
        if not pb_id or ("xss" in attack_type.lower() and pb_id != "WAF-002") or ("sql" not in attack_type.lower() and pb_id == "WAF-001"):
            try:
                from .playbook_engine import playbook_engine
                matched_pb = playbook_engine.select_playbook(alert)
                if matched_pb and matched_pb.playbook_id:
                    pb_id = matched_pb.playbook_id
            except Exception:
                pass

        result = AnalystResult(
            status="SUCCESS",
            trace_id=alert.trace_id,
            correlation_id=alert.correlation_id,
            alert_summary=summary_text,
            severity_assessment={
                "level": str(severity.get("level") or alert.severity or "UNKNOWN"),
                "rationale": str(severity.get("rationale") or alert.description),
                "confidence": str(severity.get("confidence") or "medium"),
            },
            alert_id=alert.alert_id,
            classification=str(payload.get("classification") or "SECURITY_INCIDENT"),
            severity=str(severity.get("level") or alert.severity or "MEDIUM").upper(),
            confidence=confidence_val,
            summary=summary_text,
            attack_type=attack_type,
            source_ip=str(alert.ip or "unknown"),
            destination_ip=str(getattr(alert, "host", None) or "unknown"),
            affected_asset=str(alert.host or alert.agent or "unknown"),
            mitre_techniques=mitre_list,
            evidence=evidence_list,
            reasoning=str(payload.get("reasoning") or severity.get("rationale") or alert.description),
            false_positive_assessment=fp_data,
            recommended_actions=recommendations,
            playbook_id=pb_id,
            analyst_notes=str(payload.get("analyst_notes") or ""),
            requires_human_review=bool(payload.get("requires_human_review", True)),
            observations=observations,
            inferences=inferences,
            recommendations=recommendations,
            uncertainties=[str(item) for item in safe_list(payload.get("uncertainties"))],
            missing_information=[str(item) for item in safe_list(payload.get("missing_information"))],
            limitations=[str(item) for item in safe_list(payload.get("limitations"))],
            model_metadata={
                "provider": "gemini",
                "model": self.model,
                "analysis_mode": "evidence-grounded",
                "evidence_count": len(evidence_ids),
            },
        )

        if not result.alert_summary.strip():
            result.alert_summary = alert.description
        if not result.severity_assessment["rationale"].strip():
            result.severity_assessment["rationale"] = alert.description
        if not result.observations and not result.inferences:
            result.status = "PARTIAL"
            result.errors.append("Model response contained no usable observations or inferences.")
        if not evidence_ids:
            result.limitations.append("No evidence IDs were available from context for citation grounding.")
            result.status = "PARTIAL" if result.status == "SUCCESS" else result.status
        return result

    def _build_offline_result(self, alert: NormalizedAlert, context: Any = None) -> AnalystResult:
        """Deterministic offline rule-grounded analysis adhering to stable 17-field schema."""
        desc = str(alert.description or "").lower()
        url = str(getattr(alert, "url_path", None) or getattr(alert, "url", None) or "").lower()
        raw_str = str(getattr(alert, "raw_event", None) or "").lower()
        rule_id = str(alert.rule_id or "")

        attack_type = "generic_threat"
        playbook_id = "PB-GENERIC-TRIAGE"
        mitre_techs = ["T1190"]
        classification = "TRUE_POSITIVE"
        fp_ass = "Low. Khớp chữ ký tấn công tiêu chuẩn."

        if any(k in desc or k in url or k in raw_str for k in ["union select", "sql", "sqli", "select *", "100201", "31103"]):
            attack_type = "sql_injection"
            playbook_id = "WAF-001"
            mitre_techs = ["T1190", "T1059"]
        elif any(k in desc or k in url or k in raw_str for k in ["<script", "xss", "alert(", "100202", "31102"]):
            attack_type = "xss"
            playbook_id = "WAF-002"
            mitre_techs = ["T1190", "T1059.007"]
        elif any(k in desc or k in url or k in raw_str for k in ["command injection", "cmd", ";cat", "100203", "31104"]):
            attack_type = "command_injection"
            playbook_id = "WAF-003"
            mitre_techs = ["T1059", "T1203"]
        elif any(k in desc or k in url or k in raw_str for k in ["/etc/passwd", "path traversal", "lfi", "..", "100204", "100206", "31101"]):
            attack_type = "path_traversal"
            playbook_id = "WAF-004"
            mitre_techs = ["T1083", "T1005"]
        elif any(k in desc or k in url or k in raw_str for k in ["flood", "dos", "100205"]):
            attack_type = "http_flood"
            playbook_id = "WAF-005"
            mitre_techs = ["T1498", "T1499"]
        elif any(k in desc or k in url or k in raw_str for k in ["brute", "authentication", "login", "30101", "100210"]):
            attack_type = "brute_force"
            playbook_id = "WAF-009"
            mitre_techs = ["T1110"]
        elif any(k in desc or k in url or k in raw_str for k in ["powershell", "certutil", "60105", "5156", "5158"]):
            attack_type = "suspicious_process_execution"
            playbook_id = "PB-HOST-002"
            mitre_techs = ["T1059.001"]

        sev_raw = str(alert.severity or alert.rule_level or "MEDIUM").upper()
        if sev_raw.isdigit():
            lvl = int(sev_raw)
            mapped_sev = "CRITICAL" if lvl >= 12 else ("HIGH" if lvl >= 8 else ("MEDIUM" if lvl >= 4 else "LOW"))
        else:
            mapped_sev = sev_raw

        offline_payload = {
            "summary": f"[Offline Analysis] {alert.description}",
            "attack_type": attack_type,
            "classification": classification,
            "severity": mapped_sev,
            "confidence": 0.85,
            "playbook_id": playbook_id,
            "mitre_techniques": mitre_techs,
            "evidence": [
                {"type": "rule_trigger", "detail": f"Rule {rule_id}: {alert.description}"},
                {"type": "source_ip", "detail": str(alert.ip or alert.src_ip or "unknown")},
            ],
            "reasoning": f"Phát hiện dấu hiệu {attack_type} dựa trên rule signature {rule_id}.",
            "false_positive_assessment": fp_ass,
            "recommended_actions": [
                {"action": "ISOLATE_OR_BLOCK", "target": str(alert.ip or alert.src_ip or "unknown"), "mode": "advisory"}
            ],
            "analyst_notes": "Tự động phân tích trong chế độ Offline / Rule-grounded Fallback.",
            "requires_human_review": True,
            "severity_assessment": {
                "level": mapped_sev,
                "rationale": "Offline rule-grounded severity mapping.",
                "confidence": "high",
            },
        }
        return self._build_result(alert, context, offline_payload)

    def analyze(self, alert: NormalizedAlert, context: Any | None = None) -> AnalystResult:
        if isinstance(alert, dict):
            payload = dict(alert)
            alert = NormalizedAlert(
                alert_id=str(payload.get("alert_id") or payload.get("id") or "unknown"),
                event_id=str(payload.get("event_id") or payload.get("alert_id") or payload.get("id") or "unknown"),
                trace_id=str(payload.get("trace_id") or "unknown"),
                correlation_id=str(payload.get("correlation_id") or payload.get("trace_id") or "unknown"),
                timestamp=str(payload.get("timestamp") or ""),
                source=str(payload.get("source") or "unknown"),
                source_type=str(payload.get("source_type") or "unknown"),
                source_alert_id=str(payload.get("source_alert_id") or payload.get("alert_id") or payload.get("id") or "unknown"),
                original_source=payload.get("original_source") if isinstance(payload.get("original_source"), dict) else payload,
                rule_id=str(payload.get("rule_id") or "unknown"),
                rule_level=str(payload.get("rule_level") or "unknown"),
                severity=str(payload.get("severity") or "unknown"),
                description=str(payload.get("description") or "No description provided"),
                agent=str(payload.get("agent") or "unknown"),
                host=str(payload.get("host") or "unknown"),
                user=str(payload.get("user") or "unknown"),
                ip=str(payload.get("ip") or "unknown"),
                process=str(payload.get("process") or "unknown"),
                status=str(payload.get("status") or "NORMALIZED"),
                raw_event=payload.get("raw_event") if isinstance(payload.get("raw_event"), dict) else payload,
            )
        elif hasattr(alert, "alert_id") and not isinstance(alert, NormalizedAlert):
            payload = {
                "alert_id": getattr(alert, "alert_id", None),
                "event_id": getattr(alert, "event_id", None),
                "trace_id": getattr(alert, "trace_id", None),
                "correlation_id": getattr(alert, "correlation_id", None),
                "timestamp": getattr(alert, "timestamp", None),
                "source": getattr(alert, "source", None),
                "source_type": getattr(alert, "source_type", None),
                "source_alert_id": getattr(alert, "source_alert_id", None),
                "original_source": getattr(alert, "original_source", None),
                "rule_id": getattr(alert, "rule_id", None),
                "rule_level": getattr(alert, "rule_level", None),
                "severity": getattr(alert, "severity", None),
                "description": getattr(alert, "description", None),
                "agent": getattr(alert, "agent", None),
                "host": getattr(alert, "host", None),
                "user": getattr(alert, "user", None),
                "ip": getattr(alert, "ip", None),
                "process": getattr(alert, "process", None),
                "status": getattr(alert, "status", None),
                "raw_event": getattr(alert, "raw_event", None),
            }
            alert = NormalizedAlert(
                alert_id=str(payload.get("alert_id") or "unknown"),
                event_id=str(payload.get("event_id") or "unknown"),
                trace_id=str(payload.get("trace_id") or "unknown"),
                correlation_id=str(payload.get("correlation_id") or payload.get("trace_id") or "unknown"),
                timestamp=str(payload.get("timestamp") or ""),
                source=str(payload.get("source") or "unknown"),
                source_type=str(payload.get("source_type") or "unknown"),
                source_alert_id=str(payload.get("source_alert_id") or payload.get("alert_id") or "unknown"),
                original_source=payload.get("original_source") if isinstance(payload.get("original_source"), dict) else payload,
                rule_id=str(payload.get("rule_id") or "unknown"),
                rule_level=str(payload.get("rule_level") or "unknown"),
                severity=str(payload.get("severity") or "unknown"),
                description=str(payload.get("description") or "No description provided"),
                agent=str(payload.get("agent") or "unknown"),
                host=str(payload.get("host") or "unknown"),
                user=str(payload.get("user") or "unknown"),
                ip=str(payload.get("ip") or "unknown"),
                process=str(payload.get("process") or "unknown"),
                status=str(payload.get("status") or "NORMALIZED"),
                raw_event=payload.get("raw_event") if isinstance(payload.get("raw_event"), dict) else payload,
            )

        if alert is None:
            return AnalystResult(
                status="ERROR",
                trace_id="unknown",
                correlation_id="unknown",
                alert_summary="No alert was supplied for analysis.",
                severity_assessment={"level": "UNKNOWN", "rationale": "No alert supplied.", "confidence": "low"},
                alert_id="unknown",
                classification="ERROR",
                severity="UNKNOWN",
                summary="No alert was supplied for analysis.",
                errors=["AIAnalyst requires a NormalizedAlert object."],
                limitations=["No evidence available for reasoning."],
                model_metadata={"provider": "gemini", "model": self.model, "analysis_mode": "evidence-grounded", "evidence_count": 0},
            )

        if self.client is None:
            res = self._build_offline_result(alert, context)
            res.status = "ERROR"
            limitation = (
                "Live Gemini analysis is disabled; set SOAR_ENABLE_LIVE_ENRICHMENT=true to opt in."
                if self.api_key
                else "GEMINI_API_KEY is not configured; AI analysis could not be performed."
            )
            res.limitations = [limitation]
            return res

        prompt = self._build_prompt(alert, context)
        try:
            response = self.client.invoke(prompt)
            payload = self._normalize_model_output(response)
            result = self._build_result(alert, context, payload)
            return result
        except Exception as exc:  # pragma: no cover - defensive safeguarding around model failures
            # Graceful fallback to offline rule-grounded analysis maintaining 17-field schema
            res = self._build_offline_result(alert, context)
            res.status = "ERROR"
            res.limitations = [f"AI analysis failed: {type(exc).__name__}: {exc}"]
            res.errors = [str(exc)]
            return res


def analyze_alert(alert: NormalizedAlert, context: Any | None = None, **kwargs: Any) -> AnalystResult:
    analyst = AIAnalyst(**kwargs)
    return analyst.analyze(alert, context=context)
