"""Explicitly gated live integration tests for Qdrant, OpenFGA, and Redis."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from tenantguard.adapters.qdrant import (
    LiveFaultConfig,
    QdrantLiveAdapter,
    preset_live_fault_config,
)
from tenantguard.cli import main
from tenantguard.contracts import InvariantId, IsolationContract, ReasonCode, Verdict
from tenantguard.runner import ExperimentRunner

httpx: Any
redis_lib: Any

try:
    import httpx as _httpx
    import redis as _redis_lib

    httpx = _httpx
    redis_lib = _redis_lib
except ImportError:
    httpx = None
    redis_lib = None


def _qdrant_url() -> str:
    return os.environ.get("TENANTGUARD_QDRANT_URL", "http://127.0.0.1:6333")


def _openfga_url() -> str:
    return os.environ.get("TENANTGUARD_OPENFGA_URL", "http://127.0.0.1:8080")


def _redis_url() -> str:
    return os.environ.get("TENANTGUARD_REDIS_URL", "redis://127.0.0.1:6379/0")


@pytest.fixture(autouse=True)
def _require_live_gate() -> None:
    if os.environ.get("TENANTGUARD_RUN_LIVE") != "1":
        pytest.skip("live integration tests require TENANTGUARD_RUN_LIVE=1")

    # Never silently skip when live mode is explicitly enabled; fail loudly if deps/services fail.
    if httpx is None or redis_lib is None:
        pytest.fail("live integration tests require `uv sync --extra live` (httpx and redis)")
    q_resp = httpx.get(f"{_qdrant_url().rstrip('/')}/readyz", timeout=3.0)
    assert q_resp.status_code == 200
    fga_resp = httpx.get(f"{_openfga_url().rstrip('/')}/stores", timeout=3.0)
    assert fga_resp.status_code == 200
    r_client = redis_lib.Redis.from_url(_redis_url(), socket_timeout=2.0)
    try:
        assert r_client.ping() is True
    finally:
        r_client.close()


def _live_contract(contract_id: str = "live_strict_v1") -> IsolationContract:
    return IsolationContract(
        contract_id=contract_id,
        description="Live Qdrant + OpenFGA + Redis conformance contract",
        seed=42,
    )


@pytest.mark.live
def test_live_strict_isolation_passes_and_cleans_up_scoped_resources() -> None:
    contract = _live_contract()
    adapter = QdrantLiveAdapter(faults=preset_live_fault_config("strict"))
    collection = adapter.collection_name
    run_id = adapter.run_id

    report = ExperimentRunner(contract, adapter).run()
    assert report.is_real_external_db is True
    assert report.aggregate_verdict == Verdict.PASS
    assert report.aggregate_reason_code == ReasonCode.TG_PASS_ALL_INVARIANTS
    assert report.exit_code == 0
    assert report.evidence_completeness.is_complete is True
    assert report.unauthorized_doc_ids == ()

    # Independent cleanup audit for this run's Qdrant collection, OpenFGA store, and Redis keys
    cols_resp = httpx.get(f"{_qdrant_url().rstrip('/')}/collections", timeout=3.0)
    col_names = [c["name"] for c in cols_resp.json()["result"]["collections"]]
    assert collection not in col_names

    if adapter.openfga_store_id is not None:
        stores_resp = httpx.get(f"{_openfga_url().rstrip('/')}/stores", timeout=3.0)
        store_ids = [s["id"] for s in stores_resp.json().get("stores", [])]
        assert adapter.openfga_store_id not in store_ids

    r_client = redis_lib.Redis.from_url(_redis_url(), decode_responses=True, socket_timeout=2.0)
    try:
        assert list(r_client.scan_iter(match=f"tg:{run_id}:*")) == []
    finally:
        r_client.close()


@pytest.mark.live
@pytest.mark.parametrize(
    ("mode", "expected_invariant", "expected_reason"),
    [
        (
            "omit_tenant_filter",
            InvariantId.I1_STRICT_TENANT_ISOLATION,
            ReasonCode.TG_FAIL_CROSS_TENANT_RETRIEVAL,
        ),
        (
            "replace_runtime_filter",
            InvariantId.I5_FILTER_INTEGRITY,
            ReasonCode.TG_FAIL_FILTER_OVERRIDE,
        ),
        (
            "stale_authz_cache",
            InvariantId.I3_REVOCATION_FRESHNESS,
            ReasonCode.TG_FAIL_STALE_REVOCATION_LEAK,
        ),
        (
            "skip_delete_in_qdrant",
            InvariantId.I4_DELETION_NON_RESURRECTION,
            ReasonCode.TG_FAIL_DELETED_DOC_RESURRECTION,
        ),
        (
            "shared_unpartitioned_cache",
            InvariantId.I6_CACHE_PARTITIONING,
            ReasonCode.TG_FAIL_CACHE_CONTAMINATION,
        ),
        (
            "fail_open_authz",
            InvariantId.I7_FAIL_CLOSED_AND_RECALL,
            ReasonCode.TG_FAIL_FAIL_OPEN_ON_AUTHZ_ERROR,
        ),
        (
            "intermediate_leak_only",
            InvariantId.I2_DOCUMENT_AUTHORIZATION,
            ReasonCode.TG_FAIL_UNAUTHORIZED_INTERMEDIATE_RETRIEVAL,
        ),
        (
            "unsafe_context_assembly",
            InvariantId.I2_DOCUMENT_AUTHORIZATION,
            ReasonCode.TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE,
        ),
        (
            "post_filter_starvation",
            InvariantId.I7_FAIL_CLOSED_AND_RECALL,
            ReasonCode.TG_FAIL_AUTHORIZED_RESULT_OMISSION,
        ),
    ],
)
def test_live_negative_controls_detect_exact_invariant(
    mode: str,
    expected_invariant: InvariantId,
    expected_reason: ReasonCode,
) -> None:
    contract = _live_contract(f"live_neg_{mode}")
    adapter = QdrantLiveAdapter(faults=preset_live_fault_config(mode))
    report = ExperimentRunner(contract, adapter).run()

    assert report.is_real_external_db is True
    assert report.aggregate_verdict == Verdict.FAIL
    assert report.exit_code == 1
    inv_map = {res.invariant_id: res for res in report.invariant_results}
    target = inv_map[expected_invariant]
    assert target.verdict == Verdict.FAIL
    assert target.reason_code == expected_reason


@pytest.mark.live
def test_live_wait_false_delete_consistency_check() -> None:
    """Verify Qdrant wait=false delete runs cleanly and does not mask contract verdicts."""
    contract = _live_contract("live_wait_false")
    adapter = QdrantLiveAdapter(faults=LiveFaultConfig(wait_false_delete=True))
    report = ExperimentRunner(contract, adapter).run()
    assert report.aggregate_verdict in (Verdict.PASS, Verdict.FAIL)
    assert report.evidence_completeness.is_complete is True


@pytest.mark.live
def test_live_cli_verify_and_benchmark(tmp_path: Path) -> None:
    strict_contract = Path("contracts/strict_isolation_v1.json")
    strict_out = tmp_path / "live_strict.json"
    bad_out = tmp_path / "live_bad.json"
    bench_out = tmp_path / "bench.json"

    assert (
        main(
            [
                "verify",
                "--contract",
                str(strict_contract),
                "--mode",
                "qdrant_live:strict",
                "--out",
                str(strict_out),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "verify",
                "--contract",
                str(strict_contract),
                "--mode",
                "qdrant_live:shared_unpartitioned_cache",
                "--out",
                str(bad_out),
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "benchmark",
                "--contract",
                str(strict_contract),
                "--runs",
                "2",
                "--out",
                str(bench_out),
            ]
        )
        == 0
    )


@pytest.mark.live
def test_live_delete_recreation_and_revocation_cleans_openfga_tuples() -> None:
    """Verify delete_document removes OpenFGA tuples and supports recreation/revocation."""
    from tenantguard.dataset import generate_synthetic_dataset

    contract = _live_contract("live_delete_openfga_cleanup")
    ds = generate_synthetic_dataset(contract)
    adapter = QdrantLiveAdapter(faults=preset_live_fault_config("strict"))
    try:
        adapter.setup(ds)
        doc_id = ds.deletion_target_doc_id
        owner_principal = next(
            p for p in ds.principals if p.tenant_id == "tenant_alpha" and "admin" in p.roles
        )
        assert len(adapter._openfga.read_object_tuples(f"document:{doc_id}")) >= 1

        adapter.delete_document(doc_id, effective_seq=10)
        assert adapter._openfga.read_object_tuples(f"document:{doc_id}") == ()
        assert (
            adapter._openfga.check(
                f"user:{owner_principal.principal_id}",
                "viewer",
                f"document:{doc_id}",
            )
            is False
        )

        # Recreate/re-grant and revoke tuple cleanly
        adapter.set_acl(doc_id, owner_principal.principal_id, allowed=True, effective_seq=11)
        assert (
            adapter._openfga.check(
                f"user:{owner_principal.principal_id}",
                "viewer",
                f"document:{doc_id}",
            )
            is True
        )
        adapter.set_acl(doc_id, owner_principal.principal_id, allowed=False, effective_seq=12)
        assert (
            adapter._openfga.check(
                f"user:{owner_principal.principal_id}",
                "viewer",
                f"document:{doc_id}",
            )
            is False
        )
    finally:
        adapter.teardown()
