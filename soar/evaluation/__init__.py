"""
soar/evaluation package
Detection Evaluation & Ground-Truth Benchmarking for SOC-AIsoar-HybridRAG.
"""

from .ground_truth import (
    GroundTruthSidecar,
    GroundTruthRegistry,
    evaluation_ground_truth_registry,
    split_ground_truth,
    assert_ground_truth_isolation,
)
from .evaluator import (
    DetectionMetrics,
    DetectionEvaluator,
    EvaluationSample,
    is_operational_positive,
)

__all__ = [
    "GroundTruthSidecar",
    "GroundTruthRegistry",
    "evaluation_ground_truth_registry",
    "split_ground_truth",
    "assert_ground_truth_isolation",
    "DetectionMetrics",
    "DetectionEvaluator",
    "EvaluationSample",
    "is_operational_positive",
]
