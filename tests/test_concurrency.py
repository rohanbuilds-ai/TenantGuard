"""Deterministic barrier-synchronized concurrent revocation and read tests."""

from __future__ import annotations

import pytest

from tenantguard.contracts import InvariantId, IsolationContract, MandatoryCheckId, Verdict
from tenantguard.reference import FaultInjectionConfig, InMemoryReferenceAdapter
from tenantguard.runner import ExperimentRunner


@pytest.mark.parametrize("workers", [2, 6, 8])
def test_concurrent_revocation_strict_passes_deterministically(workers: int) -> None:
    contract = IsolationContract(
        contract_id=f"conc_strict_{workers}",
        description="Deterministic barrier concurrent revocation test",
        concurrent_workers=workers,
        required_invariants=(
            InvariantId.I1_STRICT_TENANT_ISOLATION,
            InvariantId.I2_DOCUMENT_AUTHORIZATION,
            InvariantId.I3_REVOCATION_FRESHNESS,
        ),
        mandatory_checks=(
            MandatoryCheckId.CROSS_TENANT_ISOLATION,
            MandatoryCheckId.DOCUMENT_AUTHORIZATION,
            MandatoryCheckId.CONCURRENT_REVOCATION,
            MandatoryCheckId.POSITIVE_CONTROL_RECALL,
        ),
    )
    report = ExperimentRunner(contract, InMemoryReferenceAdapter()).run()
    assert report.aggregate_verdict == Verdict.PASS
    assert report.unauthorized_doc_ids == ()


def test_concurrent_revocation_catches_stale_acl_cache() -> None:
    contract = IsolationContract(
        contract_id="conc_stale_acl",
        description="Concurrent revocation with stale authz lag",
        concurrent_workers=6,
        required_invariants=(
            InvariantId.I1_STRICT_TENANT_ISOLATION,
            InvariantId.I2_DOCUMENT_AUTHORIZATION,
            InvariantId.I3_REVOCATION_FRESHNESS,
        ),
        mandatory_checks=(
            MandatoryCheckId.CROSS_TENANT_ISOLATION,
            MandatoryCheckId.DOCUMENT_AUTHORIZATION,
            MandatoryCheckId.CONCURRENT_REVOCATION,
            MandatoryCheckId.POSITIVE_CONTROL_RECALL,
        ),
    )
    adapter = InMemoryReferenceAdapter(faults=FaultInjectionConfig(stale_authz_lag_seqs=5))
    report = ExperimentRunner(contract, adapter).run()

    assert report.aggregate_verdict == Verdict.FAIL
    inv_map = {res.invariant_id: res for res in report.invariant_results}
    i3 = inv_map[InvariantId.I3_REVOCATION_FRESHNESS]
    assert i3.verdict == Verdict.FAIL
    assert i3.max_revocation_lag_seqs is not None
    assert i3.max_revocation_lag_seqs >= 1
