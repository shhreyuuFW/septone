"""Ground-truth benchmark suite and precision/recall evaluator for Septone."""

from septone.benchmark.evaluator import (
    BenchmarkError,
    evaluate_scan_result,
    load_benchmark_manifest,
    write_benchmark_report,
)
from septone.benchmark.models import (
    BenchmarkManifest,
    BenchmarkTargetSpec,
    ExpectedFindingSpec,
    ForbiddenFalsePositiveSpec,
    TargetBenchmarkScore,
)

__all__ = [
    "BenchmarkError",
    "BenchmarkManifest",
    "BenchmarkTargetSpec",
    "ExpectedFindingSpec",
    "ForbiddenFalsePositiveSpec",
    "TargetBenchmarkScore",
    "evaluate_scan_result",
    "load_benchmark_manifest",
    "write_benchmark_report",
]
