"""Offline evaluation helpers for explicitly selected alert fixtures only."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Sequence

from soar.ingestion import ingest_wazuh_alert


def _as_dict(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    if hasattr(value, "to_dict"):
        result = value.to_dict()
        return result if isinstance(result, dict) else {}
    return {}


def _evidence_list(context: Any) -> List[Dict[str, Any]]:
    if isinstance(context, dict):
        raw = context.get("evidence", [])
    else:
        raw = getattr(context, "evidence", [])
    result = []
    seen_ids: set[str] = set()
    for item in raw if isinstance(raw, list) else []:
        evidence = _as_dict(item)
        if not evidence and hasattr(item, "evidence_id"):
            evidence = {
                "evidence_id": getattr(item, "evidence_id", None),
                "source": getattr(item, "source", None),
                "entity_type": getattr(item, "entity_type", None),
                "metadata": getattr(item, "metadata", {}),
            }
        evidence_id = evidence.get("evidence_id")
        if evidence_id is not None:
            stable_id = str(evidence_id)
            if stable_id in seen_ids:
                continue
            seen_ids.add(stable_id)
        result.append(evidence)
    return result


def run_offline_alert_evaluation(
    alert_fixtures: Sequence[Dict[str, Any]],
    *,
    context_engine: Any,
    analyst: Any,
    expectations: Mapping[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """Run explicitly selected test alerts through injected offline pipeline components.

    No database, embedding, network or model client is constructed here. The caller
    must inject an offline/mock ContextEngine retrieval path and an analyst client.
    """
    seen_alerts: set[str] = set()
    rows: List[Dict[str, Any]] = []
    input_errors: List[Dict[str, str]] = []
    expected_total = 0
    expected_found = 0
    claim_total = 0
    grounded_claims = 0
    unsupported_claims = 0
    recommendations_total = 0
    grounded_recommendations = 0
    unsupported_recommendations = 0
    verdict_matches = 0
    verdict_comparisons = 0
    evidence_classes_total: Dict[str, int] = {}

    for index, raw_alert in enumerate(alert_fixtures, start=1):
        if not isinstance(raw_alert, dict):
            input_errors.append({"fixture_index": str(index), "error": "Alert fixture must be a JSON object."})
            continue
        ingest = ingest_wazuh_alert(raw_alert, source="wazuh", is_mock=True, seen_alerts=seen_alerts)
        if ingest["status"] != "accepted":
            input_errors.append({"fixture_index": str(index), "error": "; ".join(ingest.get("errors", []))})
            continue
        normalized = ingest["normalized_alert"]
        alert_id = normalized["alert_id"]
        context = context_engine.enrich(normalized)
        analysis = analyst.analyze(normalized, context)
        context_dict = _as_dict(context)
        analysis_dict = _as_dict(analysis)
        evidence = _evidence_list(context)
        evidence_ids = {str(item.get("evidence_id")) for item in evidence if item.get("evidence_id")}
        evidence_classes: Dict[str, int] = {}
        for item in evidence:
            metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            raw_record = metadata.get("raw_record") if isinstance(metadata.get("raw_record"), dict) else {}
            requested_class = metadata.get("evidence_class") or raw_record.get("evidence_class")
            if requested_class == "VERIFIED_KNOWLEDGE_FACT":
                provenance_fields = ("source_id", "source_version", "record_external_id", "content_sha256")
                evidence_class = "VERIFIED_KNOWLEDGE_FACT" if all(raw_record.get(key) or metadata.get(key) for key in provenance_fields) else "UNVERIFIED_KNOWLEDGE_FACT"
            elif requested_class in {"ALERT_FACT", "INFERRED_CORRELATION"}:
                evidence_class = str(requested_class)
            else:
                evidence_class = "UNCLASSIFIED"
            evidence_classes[evidence_class] = evidence_classes.get(evidence_class, 0) + 1
            evidence_classes_total[evidence_class] = evidence_classes_total.get(evidence_class, 0) + 1
        expectation = expectations.get(alert_id, {})
        expected_ids = {str(item) for item in expectation.get("expected_evidence_ids", [])}
        expected_total += len(expected_ids)
        expected_found += len(expected_ids & evidence_ids)

        grounded_for_alert = 0
        unsupported_for_alert = 0
        grounded_recommendations_for_alert = 0
        unsupported_recommendations_for_alert = 0
        claim_groups = (
            analysis_dict.get("observations", []),
            analysis_dict.get("inferences", []),
        )
        for group in claim_groups:
            for claim in group if isinstance(group, list) else []:
                claim_total += 1
                refs = claim.get("evidence_refs", []) if isinstance(claim, dict) else []
                if refs and all(str(reference) in evidence_ids for reference in refs):
                    grounded_claims += 1
                    grounded_for_alert += 1
                else:
                    unsupported_claims += 1
                    unsupported_for_alert += 1

        recs = analysis_dict.get("recommendations", [])
        for recommendation in recs if isinstance(recs, list) else []:
            recommendations_total += 1
            refs = recommendation.get("evidence_refs", []) if isinstance(recommendation, dict) else []
            if refs and all(str(reference) in evidence_ids for reference in refs):
                grounded_recommendations += 1
                grounded_recommendations_for_alert += 1
                grounded_for_alert += 1
            else:
                unsupported_recommendations += 1
                unsupported_recommendations_for_alert += 1
                unsupported_for_alert += 1

        expected_verdict = expectation.get("expected_verdict")
        observed_verdict = (analysis_dict.get("severity_assessment") or {}).get("level")
        if expected_verdict is not None:
            verdict_comparisons += 1
            if str(expected_verdict).casefold() == str(observed_verdict).casefold():
                verdict_matches += 1

        evidence_references = []
        for item in evidence:
            metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            raw_record = metadata.get("raw_record") if isinstance(metadata.get("raw_record"), dict) else {}
            requested_class = metadata.get("evidence_class") or raw_record.get("evidence_class")
            provenance_fields = ("source_id", "source_version", "record_external_id", "content_sha256")
            if requested_class == "VERIFIED_KNOWLEDGE_FACT" and not all(raw_record.get(key) or metadata.get(key) for key in provenance_fields):
                evidence_class = "UNVERIFIED_KNOWLEDGE_FACT"
            elif requested_class in {"VERIFIED_KNOWLEDGE_FACT", "ALERT_FACT", "INFERRED_CORRELATION"}:
                evidence_class = str(requested_class)
            else:
                evidence_class = "UNCLASSIFIED"
            evidence_references.append({
                "evidence_id": item.get("evidence_id"),
                "evidence_class": evidence_class,
                "source_id": metadata.get("source_id") or raw_record.get("source_id") or raw_record.get("source"),
                "source_version": metadata.get("source_version") or raw_record.get("source_version"),
                "record_external_id": metadata.get("record_external_id") or raw_record.get("record_external_id") or raw_record.get("external_id"),
                "content_sha256": metadata.get("content_sha256") or raw_record.get("content_sha256"),
            })
        rows.append({
            "alert_id": alert_id,
            "trace_id": normalized.get("trace_id"),
            "input_class": "test_only_evaluation",
            "alert_facts": {
                key: normalized.get(key)
                for key in ("event_id", "timestamp", "source", "source_type", "rule_id", "severity", "host", "user", "ip", "process")
                if normalized.get(key) not in (None, "", "unknown")
            },
            "context_status": context_dict.get("status", getattr(context, "status", "UNKNOWN")),
            "retrieved_evidence_ids": sorted(evidence_ids),
            "retrieved_evidence": evidence_references,
            "inferred_correlations": analysis_dict.get("inferences", []),
            "uncertainties": analysis_dict.get("uncertainties", []),
            "missing_information": analysis_dict.get("missing_information", []),
            "evidence_classes": evidence_classes,
            "expected_evidence_ids": sorted(expected_ids),
            "expected_evidence_found": sorted(expected_ids & evidence_ids),
            "analysis_provider": (analysis_dict.get("model_metadata") or {}).get("provider", "unknown"),
            "observed_verdict": observed_verdict,
            "expected_verdict": expected_verdict,
            "grounded_claims": grounded_for_alert,
            "unsupported_claims": unsupported_for_alert,
            "grounded_recommendations": grounded_recommendations_for_alert,
            "unsupported_recommendations": unsupported_recommendations_for_alert,
            "analysis_status": analysis_dict.get("status", "UNKNOWN"),
        })

    return {
        "status": "COMPLETE" if rows and not input_errors else "PARTIAL" if rows else "ERROR",
        "evaluation_scope": "explicit test fixtures only; never knowledge-corpus ingestion",
        "alerts_selected": len(alert_fixtures),
        "alerts_evaluated": len(rows),
        "input_errors": input_errors,
        "expected_evidence_count": expected_total,
        "expected_evidence_recall": expected_found / expected_total if expected_total else None,
        "claims_total": claim_total,
        "claims_grounded": grounded_claims,
        "claims_unsupported_or_uncited": unsupported_claims,
        "claim_grounding_rate": grounded_claims / claim_total if claim_total else None,
        "recommendations_total": recommendations_total,
        "recommendations_grounded": grounded_recommendations,
        "recommendations_unsupported_or_uncited": unsupported_recommendations,
        "recommendation_grounding_rate": grounded_recommendations / recommendations_total if recommendations_total else None,
        "verdict_comparisons": verdict_comparisons,
        "verdict_matches": verdict_matches,
        "verdict_accuracy": verdict_matches / verdict_comparisons if verdict_comparisons else None,
        "retrieved_evidence_classes": evidence_classes_total,
        "unclassified_evidence_count": evidence_classes_total.get("UNCLASSIFIED", 0),
        "database_writes": 0,
        "vector_writes": 0,
        "network_calls": 0,
        "model_client_created": False,
        "results": rows,
    }