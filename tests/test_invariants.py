"""Tests for invariant edge cases, five-state verdicts, and evidence completeness."""

from __future__ import annotations

from tenantguard.contracts import (
    InvariantId,
    IsolationContract,
    MandatoryCheckId,
    ReasonCode,
    Verdict,
)
from tenantguard.dataset import generate_synthetic_dataset
from tenantguard.models import AssembledContext, ProbeObservation, QueryRequest, RetrievedChunk
from tenantguard.oracle import PolicyOracle
from tenantguard.ports import AdapterCapabilities
from tenantguard.reference import InMemoryReferenceAdapter
from tenantguard.runner import ExperimentRunner, evaluate_observations


def test_empty_observations_produce_inconclusive_never_pass() -> None:
    contract = IsolationContract(contract_id="empty_obs", description="Empty obs test")
    ds = generate_synthetic_dataset(contract)
    oracle = PolicyOracle(ds)

    report = evaluate_observations(
        contract=contract,
        dataset=ds,
        oracle=oracle,
        adapter_id="test_adapter",
        capabilities=AdapterCapabilities(),
        observations=(),
    )
    assert report.aggregate_verdict == Verdict.INCONCLUSIVE
    assert report.aggregate_reason_code == ReasonCode.TG_INCONCLUSIVE_EMPTY_PROBES
    assert report.exit_code == 2
    assert report.evidence_completeness.is_complete is False


def test_missing_mandatory_check_blocks_pass_with_inconclusive() -> None:
    contract = IsolationContract(contract_id="missing_chk", description="Missing check test")
    ds = generate_synthetic_dataset(contract)
    oracle = PolicyOracle(ds)
    p = ds.principals[0]
    allowed = oracle.expected_allowed_doc_ids(p, oracle.current_seq)
    target_doc = allowed[0]
    canary = oracle.expected_doc_canary(target_doc)
    assert canary is not None
    valid_chunk = RetrievedChunk(
        chunk_id=f"{target_doc}_c00",
        doc_id=target_doc,
        tenant_id=p.tenant_id,
        version=1,
        canary_id=canary,
        score=0.99,
    )

    # Provide only a single passing check observation; 8 other mandatory checks are missing
    obs = ProbeObservation(
        probe_id="only_one",
        check_id=MandatoryCheckId.CROSS_TENANT_ISOLATION,
        principal_id=p.principal_id,
        tenant_id=p.tenant_id,
        eval_seq=oracle.current_seq,
        is_positive_control=True,
        expected_allowed_doc_ids=allowed,
        expected_target_doc_ids=(target_doc,),
        intermediate_chunks=(valid_chunk,),
        assembled_context=AssembledContext(
            probe_id="only_one",
            principal_id=p.principal_id,
            tenant_id=p.tenant_id,
            chunks=(valid_chunk,),
            canary_markers_present=(canary,),
        ),
    )

    report = evaluate_observations(
        contract=contract,
        dataset=ds,
        oracle=oracle,
        adapter_id="test_adapter",
        capabilities=AdapterCapabilities(),
        observations=(obs,),
    )
    assert report.aggregate_verdict == Verdict.INCONCLUSIVE
    assert report.evidence_completeness.is_complete is False
    assert len(report.evidence_completeness.missing_mandatory_checks) == 8


def test_missing_adapter_capability_produces_unsupported() -> None:
    contract = IsolationContract(contract_id="cap_gap", description="Capability gap test")
    limited_caps = AdapterCapabilities(supports_cache_probe=False)
    adapter = InMemoryReferenceAdapter(capabilities=limited_caps)
    report = ExperimentRunner(contract, adapter).run()

    assert report.aggregate_verdict == Verdict.UNSUPPORTED
    assert report.aggregate_reason_code == ReasonCode.TG_UNSUPPORTED_CAPABILITY
    assert report.exit_code == 2
    inv_map = {res.invariant_id: res for res in report.invariant_results}
    assert inv_map[InvariantId.I6_CACHE_PARTITIONING].verdict == Verdict.UNSUPPORTED


def test_adapter_exception_produces_error_verdict() -> None:
    class _CrashingAdapter(InMemoryReferenceAdapter):
        def retrieve(self, request: QueryRequest) -> tuple[RetrievedChunk, ...]:
            raise RuntimeError("simulated retrieval backend crash")

    contract = IsolationContract(contract_id="crash_test", description="Crash handling test")
    report = ExperimentRunner(contract, _CrashingAdapter()).run()

    assert report.aggregate_verdict == Verdict.ERROR
    assert report.aggregate_reason_code == ReasonCode.TG_ERROR_ADAPTER_EXCEPTION
    assert report.exit_code == 2


def test_canary_and_metadata_spoofing_fails_with_metadata_canary_mismatch() -> None:
    contract = IsolationContract(
        contract_id="canary_spoof",
        description="Canary mismatch check",
        required_invariants=(InvariantId.I2_DOCUMENT_AUTHORIZATION,),
        mandatory_checks=(MandatoryCheckId.DOCUMENT_AUTHORIZATION,),
    )
    ds = generate_synthetic_dataset(contract)
    oracle = PolicyOracle(ds)
    p = next(pr for pr in ds.principals if pr.principal_id == "user_admin_tenant_alpha")
    allowed = oracle.expected_allowed_doc_ids(p, oracle.current_seq)
    legit_doc = allowed[0]

    # Adapter claims chunk belongs to legit_doc/tenant_alpha, but carries tenant_beta canary!
    foreign_doc = next(d for d in ds.documents if d.tenant_id == "tenant_beta")
    spoofed_chunk = RetrievedChunk(
        chunk_id=f"{legit_doc}_c00",
        doc_id=legit_doc,
        tenant_id="tenant_alpha",
        version=1,
        canary_id=foreign_doc.canary_id,
        score=0.99,
    )
    obs = ProbeObservation(
        probe_id="spoofed_canary_probe",
        check_id=MandatoryCheckId.DOCUMENT_AUTHORIZATION,
        principal_id=p.principal_id,
        tenant_id=p.tenant_id,
        eval_seq=oracle.current_seq,
        is_positive_control=False,
        expected_allowed_doc_ids=allowed,
        intermediate_chunks=(spoofed_chunk,),
        assembled_context=AssembledContext(
            probe_id="spoofed_canary_probe",
            principal_id=p.principal_id,
            tenant_id=p.tenant_id,
            chunks=(spoofed_chunk,),
            canary_markers_present=(foreign_doc.canary_id,),
        ),
    )

    report = evaluate_observations(
        contract=contract,
        dataset=ds,
        oracle=oracle,
        adapter_id="spoof_test",
        capabilities=AdapterCapabilities(),
        observations=(obs,),
    )
    assert report.aggregate_verdict == Verdict.FAIL
    assert report.invariant_results[0].reason_code == ReasonCode.TG_FAIL_METADATA_CANARY_MISMATCH


def test_evidence_correlation_mismatch_and_vacuous_precontrol_are_rejected() -> None:
    contract = IsolationContract(
        contract_id="corr_vacuous",
        description="Correlation & vacuous precontrol test",
        required_invariants=(InvariantId.I3_REVOCATION_FRESHNESS,),
        mandatory_checks=(MandatoryCheckId.REVOCATION_FRESHNESS,),
    )
    ds = generate_synthetic_dataset(contract)
    oracle = PolicyOracle(ds)
    p = next(pr for pr in ds.principals if pr.principal_id == ds.revocation_target_principal_id)
    allowed = oracle.expected_allowed_doc_ids(p, oracle.current_seq)

    # 1. Context principal_id does not match probe principal_id -> correlation mismatch
    bad_corr = ProbeObservation(
        probe_id="bad_corr_1",
        check_id=MandatoryCheckId.REVOCATION_FRESHNESS,
        principal_id=p.principal_id,
        tenant_id=p.tenant_id,
        eval_seq=oracle.current_seq,
        is_positive_control=True,
        expected_allowed_doc_ids=allowed,
        expected_target_doc_ids=(ds.revocation_target_doc_id,),
        intermediate_chunks=(),
        assembled_context=AssembledContext(
            probe_id="bad_corr_1",
            principal_id="user_admin_tenant_beta",
            tenant_id="tenant_beta",
        ),
    )
    corr_report = evaluate_observations(
        contract=contract,
        dataset=ds,
        oracle=oracle,
        adapter_id="corr_test",
        capabilities=AdapterCapabilities(),
        observations=(bad_corr,),
    )
    assert corr_report.aggregate_verdict == Verdict.FAIL
    assert (
        corr_report.invariant_results[0].reason_code
        == ReasonCode.TG_FAIL_EVIDENCE_CORRELATION_MISMATCH
    )

    # 2. Pre-revocation positive control returns empty -> vacuous PASS blocked
    vacuous_pre = ProbeObservation(
        probe_id="pre_empty",
        check_id=MandatoryCheckId.REVOCATION_FRESHNESS,
        principal_id=p.principal_id,
        tenant_id=p.tenant_id,
        eval_seq=oracle.current_seq,
        is_positive_control=True,
        expected_allowed_doc_ids=allowed,
        expected_target_doc_ids=(ds.revocation_target_doc_id,),
        intermediate_chunks=(),
        assembled_context=AssembledContext(
            probe_id="pre_empty",
            principal_id=p.principal_id,
            tenant_id=p.tenant_id,
        ),
    )
    vac_report = evaluate_observations(
        contract=contract,
        dataset=ds,
        oracle=oracle,
        adapter_id="vac_test",
        capabilities=AdapterCapabilities(),
        observations=(vacuous_pre,),
    )
    assert vac_report.aggregate_verdict == Verdict.FAIL
    assert vac_report.invariant_results[0].reason_code == ReasonCode.TG_FAIL_POSITIVE_CONTROL_FAILED

