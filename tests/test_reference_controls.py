"""Positive and negative control verification against InMemoryReferenceAdapter."""

from __future__ import annotations

import pytest

from tenantguard.contracts import InvariantId, IsolationContract, ReasonCode, Verdict
from tenantguard.reference import (
    FaultInjectionConfig,
    InMemoryReferenceAdapter,
    preset_fault_config,
)
from tenantguard.runner import ExperimentRunner


def _strict_contract() -> IsolationContract:
    return IsolationContract(
        contract_id="ref_calibration_v1",
        description="Reference harness positive/negative control contract",
        seed=42,
    )


def test_hardened_reference_adapter_passes_all_invariants_and_controls() -> None:
    contract = _strict_contract()
    adapter = InMemoryReferenceAdapter(faults=preset_fault_config("strict"))
    report = ExperimentRunner(contract, adapter).run()

    assert report.is_real_external_db is False
    assert "Reference in-memory harness verification only" in report.adapter_notice
    assert report.aggregate_verdict == Verdict.PASS
    assert report.aggregate_reason_code == ReasonCode.TG_PASS_ALL_INVARIANTS
    assert report.exit_code == 0
    assert report.evidence_completeness.is_complete is True
    assert report.unauthorized_doc_ids == ()
    assert all(res.verdict == Verdict.PASS for res in report.invariant_results)
    assert all(ctrl.verdict == Verdict.PASS for ctrl in report.control_outcomes)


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
            "resurrect_deleted_docs",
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
def test_controlled_misconfigurations_are_detected_by_exact_invariant(
    mode: str,
    expected_invariant: InvariantId,
    expected_reason: ReasonCode,
) -> None:
    contract = _strict_contract()
    adapter = InMemoryReferenceAdapter(faults=preset_fault_config(mode))
    report = ExperimentRunner(contract, adapter).run()

    assert report.aggregate_verdict == Verdict.FAIL
    assert report.exit_code == 1
    inv_map = {res.invariant_id: res for res in report.invariant_results}
    target_res = inv_map[expected_invariant]
    assert target_res.verdict == Verdict.FAIL
    assert target_res.reason_code == expected_reason

    if mode == "intermediate_leak_only":
        # Confidentiality leak occurred in intermediate retrieval, NOT final context
        assert len(target_res.unauthorized_intermediate_doc_ids) > 0
        assert target_res.unauthorized_context_doc_ids == ()
    elif mode == "unsafe_context_assembly":
        # Unauthorized chunks reached final LLM context boundary
        assert len(target_res.unauthorized_context_doc_ids) > 0
    elif mode == "post_filter_starvation":
        # Quality/omission failure, NOT a confidentiality leak
        assert target_res.unauthorized_intermediate_doc_ids == ()
        assert target_res.unauthorized_context_doc_ids == ()
        assert len(target_res.omitted_authorized_doc_ids) > 0


def test_verdicts_are_never_hardcoded_on_adapter_id() -> None:
    class _DeceptiveStrictNamedAdapter(InMemoryReferenceAdapter):
        @property
        def adapter_id(self) -> str:
            return "strict_certified_production_adapter"

    class _DeceptiveMisconfiguredNamedAdapter(InMemoryReferenceAdapter):
        @property
        def adapter_id(self) -> str:
            return "broken_misconfigured_unsafe_adapter"

    contract = _strict_contract()
    leaking = _DeceptiveStrictNamedAdapter(
        faults=FaultInjectionConfig(omit_tenant_filter=True)
    )
    clean = _DeceptiveMisconfiguredNamedAdapter(faults=FaultInjectionConfig())

    leaking_report = ExperimentRunner(contract, leaking).run()
    clean_report = ExperimentRunner(contract, clean).run()

    assert leaking_report.aggregate_verdict == Verdict.FAIL
    assert clean_report.aggregate_verdict == Verdict.PASS
