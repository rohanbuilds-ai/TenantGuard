"""Deterministic barrier-synchronized concurrent revocation and read tests."""

from __future__ import annotations

import threading
import time

import pytest

from tenantguard.contracts import InvariantId, IsolationContract, MandatoryCheckId, Verdict
from tenantguard.models import QueryRequest, RetrievedChunk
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


def test_concurrent_revocation_no_deadlock_when_set_acl_raises() -> None:
    class _FailingRevokeAdapter(InMemoryReferenceAdapter):
        def set_acl(
            self,
            doc_id: str,
            principal_id: str,
            allowed: bool,
            effective_seq: int,
        ) -> None:
            if not allowed:
                raise RuntimeError("injected set_acl failure")
            super().set_acl(doc_id, principal_id, allowed, effective_seq)

    contract = IsolationContract(
        contract_id="conc_no_deadlock",
        description="Verify revoker exception does not deadlock readers",
        concurrent_workers=4,
        required_invariants=(InvariantId.I3_REVOCATION_FRESHNESS,),
        mandatory_checks=(MandatoryCheckId.CONCURRENT_REVOCATION,),
    )
    t0 = time.monotonic()
    with pytest.raises(RuntimeError, match="injected set_acl failure"):
        ExperimentRunner(contract, _FailingRevokeAdapter()).run()
    assert time.monotonic() - t0 < 2.0


def test_concurrent_revocation_exercises_true_inflight_overlap() -> None:
    inflight_reader_seen = threading.Event()
    overlap_confirmed = False

    class _OverlapObservingAdapter(InMemoryReferenceAdapter):
        def set_acl(
            self,
            doc_id: str,
            principal_id: str,
            allowed: bool,
            effective_seq: int,
        ) -> None:
            nonlocal overlap_confirmed
            if not allowed:
                overlap_confirmed = inflight_reader_seen.wait(timeout=2.0)
            super().set_acl(doc_id, principal_id, allowed, effective_seq)

        def retrieve(self, request: QueryRequest) -> tuple[RetrievedChunk, ...]:
            if (
                request.check_id == MandatoryCheckId.CONCURRENT_REVOCATION
                and request.principal.principal_id.startswith("user_admin_")
            ):
                inflight_reader_seen.set()
            return super().retrieve(request)

    contract = IsolationContract(
        contract_id="conc_inflight_overlap",
        description="Verify unaffected readers execute concurrently while set_acl is in-flight",
        concurrent_workers=4,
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
    report = ExperimentRunner(contract, _OverlapObservingAdapter()).run()
    assert overlap_confirmed is True
    assert report.aggregate_verdict == Verdict.PASS
    assert report.unauthorized_doc_ids == ()
