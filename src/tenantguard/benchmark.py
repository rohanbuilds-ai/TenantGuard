"""Lightweight matched-workload benchmarking for live M2 adapters."""

from __future__ import annotations

import statistics
import time

from pydantic import BaseModel, ConfigDict

from tenantguard.adapters.qdrant import QdrantLiveAdapter, preset_live_fault_config
from tenantguard.contracts import IsolationContract, Verdict
from tenantguard.ports import CachePortConfig, OpenFGAPortConfig, QdrantPortConfig
from tenantguard.runner import ExperimentRunner


class MetricSummary(BaseModel):
    """Non-parametric and spread summary preserving sample counts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sample_count: int
    median_ms: float
    min_ms: float
    max_ms: float
    stdev_ms: float


class BenchmarkReport(BaseModel):
    """Raw measurements and summary statistics for M2 live experiments."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    contract_id: str
    repetitions: int
    strict_pass_rate: float
    negative_control_detection_rate: float
    raw_measurements_ms: dict[str, list[float]]
    strict_verdicts: list[Verdict]
    negative_control_verdicts: dict[str, list[Verdict]]
    summaries: dict[str, MetricSummary]


def summarize_samples(samples: list[float]) -> MetricSummary:
    """Summarize raw latency samples in milliseconds."""
    if not samples:
        return MetricSummary(sample_count=0, median_ms=0.0, min_ms=0.0, max_ms=0.0, stdev_ms=0.0)
    rounded = [round(s, 4) for s in samples]
    stdev = statistics.stdev(rounded) if len(rounded) > 1 else 0.0
    return MetricSummary(
        sample_count=len(rounded),
        median_ms=round(statistics.median(rounded), 4),
        min_ms=round(min(rounded), 4),
        max_ms=round(max(rounded), 4),
        stdev_ms=round(stdev, 4),
    )


def run_live_benchmark(
    contract: IsolationContract,
    *,
    repetitions: int = 5,
    qdrant_url: str = "http://127.0.0.1:6333",
    openfga_url: str = "http://127.0.0.1:8080",
    redis_url: str = "redis://127.0.0.1:6379/0",
) -> BenchmarkReport:
    """Run matched repetitions of strict and negative-control live suites."""
    if repetitions < 2:
        raise ValueError("repetitions must be at least 2 to measure variability")

    q_cfg = QdrantPortConfig(url=qdrant_url)
    fga_cfg = OpenFGAPortConfig(api_url=openfga_url)
    cache_cfg = CachePortConfig(url=redis_url)

    raw: dict[str, list[float]] = {
        "qdrant_retrieval_ms": [],
        "openfga_list_objects_ms": [],
        "openfga_check_ms": [],
        "redis_cache_hit_ms": [],
        "redis_cache_miss_ms": [],
        "context_authz_overhead_ms": [],
        "revocation_enforcement_ms": [],
        "full_conformance_suite_ms": [],
    }
    strict_verdicts: list[Verdict] = []

    for _ in range(repetitions):
        adapter = QdrantLiveAdapter(
            qdrant_config=q_cfg,
            openfga_config=fga_cfg,
            cache_config=cache_cfg,
            faults=preset_live_fault_config("strict"),
        )
        t0 = time.perf_counter()
        report = ExperimentRunner(contract, adapter).run()
        suite_ms = (time.perf_counter() - t0) * 1000.0

        strict_verdicts.append(report.aggregate_verdict)
        raw["full_conformance_suite_ms"].append(round(suite_ms, 4))
        raw["qdrant_retrieval_ms"].extend(round(x, 4) for x in adapter.retrieval_latencies_ms)
        raw["openfga_list_objects_ms"].extend(
            round(x, 4) for x in adapter.openfga_adapter.list_latencies_ms
        )
        raw["openfga_check_ms"].extend(
            round(x, 4) for x in adapter.openfga_adapter.check_latencies_ms
        )
        raw["redis_cache_hit_ms"].extend(
            round(x, 4) for x in adapter.cache_adapter.hit_latencies_ms
        )
        raw["redis_cache_miss_ms"].extend(
            round(x, 4) for x in adapter.cache_adapter.miss_latencies_ms
        )
        raw["context_authz_overhead_ms"].extend(
            round(x, 4) for x in adapter.context_authz_latencies_ms
        )
        raw["revocation_enforcement_ms"].extend(
            round(x, 4) for x in adapter.revocation_enforcement_latencies_ms
        )

    # Matched repeatability check over core negative controls
    neg_modes = (
        "omit_tenant_filter",
        "replace_runtime_filter",
        "stale_authz_cache",
        "skip_delete_in_qdrant",
        "shared_unpartitioned_cache",
        "fail_open_authz",
    )
    neg_verdicts: dict[str, list[Verdict]] = {m: [] for m in neg_modes}
    neg_total = 0
    neg_detected = 0

    for _ in range(2):
        for mode in neg_modes:
            adapter = QdrantLiveAdapter(
                qdrant_config=q_cfg,
                openfga_config=fga_cfg,
                cache_config=cache_cfg,
                faults=preset_live_fault_config(mode),
            )
            rep = ExperimentRunner(contract, adapter).run()
            neg_verdicts[mode].append(rep.aggregate_verdict)
            neg_total += 1
            if rep.aggregate_verdict == Verdict.FAIL:
                neg_detected += 1

    summaries = {key: summarize_samples(vals) for key, vals in raw.items()}
    pass_rate = sum(1 for v in strict_verdicts if v == Verdict.PASS) / len(strict_verdicts)
    detect_rate = neg_detected / neg_total if neg_total > 0 else 0.0

    return BenchmarkReport(
        contract_id=contract.contract_id,
        repetitions=repetitions,
        strict_pass_rate=pass_rate,
        negative_control_detection_rate=detect_rate,
        raw_measurements_ms=raw,
        strict_verdicts=strict_verdicts,
        negative_control_verdicts=neg_verdicts,
        summaries=summaries,
    )
