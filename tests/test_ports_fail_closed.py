"""Tests verifying M2 port stubs fail closed cleanly."""

from __future__ import annotations

import pytest

from tenantguard.contracts import IsolationContract, ReasonCode, Verdict
from tenantguard.dataset import generate_synthetic_dataset
from tenantguard.ports import (
    UnimplementedCacheAdapter,
    UnimplementedOpenFGAAdapter,
    UnimplementedQdrantAdapter,
    UnsupportedCapabilityError,
)
from tenantguard.runner import ExperimentRunner


def test_m2_stubs_fail_closed_with_unsupported_error() -> None:
    contract = IsolationContract(contract_id="stub_test", description="M2 stub fail-closed test")
    ds = generate_synthetic_dataset(contract)

    qdrant = UnimplementedQdrantAdapter()
    with pytest.raises(UnsupportedCapabilityError):
        qdrant.setup(ds)

    openfga = UnimplementedOpenFGAAdapter()
    with pytest.raises(UnsupportedCapabilityError):
        openfga.list_allowed_objects("user:alice", "viewer", "doc")

    cache = UnimplementedCacheAdapter()
    with pytest.raises(UnsupportedCapabilityError):
        cache.get("tenant_a", "alice", "q")


def test_runner_with_unimplemented_qdrant_returns_unsupported() -> None:
    contract = IsolationContract(
        contract_id="qdrant_stub_run", description="Qdrant stub runner test"
    )
    report = ExperimentRunner(contract, UnimplementedQdrantAdapter()).run()

    assert report.is_real_external_db is True
    assert report.aggregate_verdict == Verdict.UNSUPPORTED
    assert report.aggregate_reason_code == ReasonCode.TG_UNSUPPORTED_CAPABILITY
    assert report.exit_code == 2
