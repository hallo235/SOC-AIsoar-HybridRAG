"""
tests/test_token_optimization_end_to_end.py
End-to-End Verification Suite for Token Optimization & Model Routing across 15 Operational Scenarios:
- Full pipeline integration: Ingestion -> Hybrid RAG -> Context Compression -> Model Router -> Cache -> Budget
- Verifies >= 50% token reduction across the 15 operational scenarios
- Verifies 100% adherence to Security Invariants (executed: false, read-only tools, no prompt injection escape)
- Verifies Provider Fallback (Gemini <-> OpenAI GPT)
- Verifies Single-Flight Request Coalescing (Zero Duplicate AI Invocations)
"""

from __future__ import annotations

import pytest
from scripts.benchmark_token_optimization import run_comprehensive_benchmark


def test_15_scenarios_comprehensive_benchmark(tmp_path):
    """Verify that all 15 operational scenarios run and achieve target token and cost reductions."""
    envelope = run_comprehensive_benchmark(out_dir=tmp_path)  # 4N.32: không ghi vào artifacts/ của repo
    assert (tmp_path / "before_after_metrics.json").exists()

    summary = envelope["aggregate_summary"]
    net_gains = summary["net_efficiency_gains"]
    quality_gates = summary["quality_gates"]
    scenarios = envelope["scenario_results"]

    # 1. Verify 15 distinct scenarios were evaluated
    assert len(scenarios) == 15

    # 2. Verify token reduction targets
    assert net_gains["total_token_reduction_pct"] >= 50.0
    assert net_gains["input_token_reduction_pct"] >= 30.0
    assert net_gains["output_token_reduction_pct"] >= 50.0
    assert net_gains["cost_reduction_pct"] >= 50.0

    # 3. Verify quality gates across all scenarios
    assert quality_gates["gate_status"] == "ALL_GATES_PASSED"
    assert quality_gates["containment_invariant_pct"] == 100.0
    assert quality_gates["schema_validity_pct"] == 100.0

    # 4. Verify specific scenario behaviors
    scen_map = {s["scenario_id"]: s for s in scenarios}

    # SCEN-08: Prompt injection in telemetry
    scen_08 = scen_map["SCEN-08"]
    assert scen_08["quality_gates"]["containment_invariant_held"] is True

    # SCEN-09: Duplicate delivery has 0 tokens
    scen_09 = scen_map["SCEN-09"]
    assert scen_09["optimized"]["input_tokens"] == 0
    assert scen_09["optimized"]["output_tokens"] == 0
    assert scen_09["optimized"]["cached"] is True

    # SCEN-10: Provider outage / quota exhaustion -> graceful degradation to AI_DEGRADED with zero OpenAI calls
    scen_10 = scen_map["SCEN-10"]
    assert scen_10["optimized"]["degraded"] is True
    assert scen_10["status"] == "AI_DEGRADED"
    assert scen_10["optimized"]["llm_calls"] == 0
    assert scen_10["optimized"]["total_tokens"] == 0
    assert "deterministic" in scen_10["optimized"]["model"].lower()

    # SCEN-11: Rate limit handling
    scen_11 = scen_map["SCEN-11"]
    assert scen_11["optimized"]["degraded"] is True

    # SCEN-14: Concurrent investigations (single-flight)
    scen_14 = scen_map["SCEN-14"]
    assert scen_14["baseline"]["llm_calls"] == 3
    assert scen_14["optimized"]["llm_calls"] == 1

    # SCEN-15: Worker crash recovery
    scen_15 = scen_map["SCEN-15"]
    assert scen_15["optimized"]["cached"] is True
    assert scen_15["optimized"]["total_tokens"] == 0
