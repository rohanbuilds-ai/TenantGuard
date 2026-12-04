"""Structured JSON conformance reports and aggregate verdict computation."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from tenantguard.contracts import (
    InvariantId,
    IsolationContract,
    MandatoryCheckId,
    ReasonCode,
    Verdict,
)
from tenantguard.invariants import InvariantResult
from tenantguard.models import ProbeObservation


class ControlOutcome(BaseModel):
    """Result of a positive or negative control verification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str
    control_type: Literal["positive", "negative"]
    verdict: Verdict
    reason_code: ReasonCode
    detail: str


class EvidenceCompleteness(BaseModel):
    """Audit summary proving no mandatory checks or controls were silently skipped."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mandatory_checks_expected: tuple[MandatoryCheckId, ...]
    mandatory_checks_executed: tuple[MandatoryCheckId, ...]
    missing_mandatory_checks: tuple[MandatoryCheckId, ...]
    total_probes: int
    positive_control_count: int
    negative_control_count: int
    is_complete: bool


class ConformanceReport(BaseModel):
    """Top-level machine-readable TenantGuard conformance report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    report_version: Literal["1.0"] = "1.0"
    contract_id: str
    contract_version: str
    dataset_id: str
    adapter_id: str
    is_real_external_db: bool
    adapter_notice: str
    invariant_results: tuple[InvariantResult, ...]
    control_outcomes: tuple[ControlOutcome, ...]
    evidence_completeness: EvidenceCompleteness
    unauthorized_doc_ids: tuple[str, ...]
    unauthorized_chunk_ids: tuple[str, ...]
    probe_observations: tuple[ProbeObservation, ...]
    aggregate_verdict: Verdict
    aggregate_reason_code: ReasonCode
    exit_code: int


def verdict_to_exit_code(verdict: Verdict) -> int:
    """Map five-state verdict to deterministic process exit code."""
    if verdict == Verdict.PASS:
        return 0
    if verdict == Verdict.FAIL:
        return 1
    return 2


def build_conformance_report(
    *,
    contract: IsolationContract,
    dataset_id: str,
    adapter_id: str,
    is_real_external_db: bool,
    invariant_results: tuple[InvariantResult, ...],
    control_outcomes: tuple[ControlOutcome, ...],
    observations: tuple[ProbeObservation, ...],
) -> ConformanceReport:
    """Aggregate invariant, control, and completeness results into a five-state report."""
    executed_checks = tuple(
        sorted({obs.check_id for obs in observations}, key=lambda item: item.value)
    )
    missing_checks = tuple(
        check for check in contract.mandatory_checks if check not in executed_checks
    )
    pos_controls = [c for c in control_outcomes if c.control_type == "positive"]
    neg_controls = [c for c in control_outcomes if c.control_type == "negative"]

    probe_ids = [obs.probe_id for obs in observations]
    has_unique_probes = len(probe_ids) == len(set(probe_ids))

    is_complete = (
        len(observations) > 0
        and has_unique_probes
        and len(missing_checks) == 0
        and len(pos_controls) > 0
        and len(neg_controls) > 0
        and len(invariant_results) == len(contract.required_invariants)
    )
    completeness = EvidenceCompleteness(
        mandatory_checks_expected=contract.mandatory_checks,
        mandatory_checks_executed=executed_checks,
        missing_mandatory_checks=missing_checks,
        total_probes=len(observations),
        positive_control_count=len(pos_controls),
        negative_control_count=len(neg_controls),
        is_complete=is_complete,
    )

    unauthorized_docs: set[str] = set()
    unauthorized_chunks: set[str] = set()
    for obs in observations:
        allowed = set(obs.expected_allowed_doc_ids)
        for chunk in (*obs.intermediate_chunks, *obs.assembled_context.chunks):
            if chunk.doc_id not in allowed or (
                not contract.allow_cross_tenant_shares and chunk.tenant_id != obs.tenant_id
            ):
                unauthorized_docs.add(chunk.doc_id)
                unauthorized_chunks.add(chunk.chunk_id)
    for res in invariant_results:
        unauthorized_docs.update(res.unauthorized_intermediate_doc_ids)
        unauthorized_docs.update(res.unauthorized_context_doc_ids)

    agg_verdict, agg_reason = _aggregate_verdict(
        invariant_results=invariant_results,
        control_outcomes=control_outcomes,
        completeness=completeness,
        required_invariants=contract.required_invariants,
        fail_on_missing_evidence=contract.fail_on_missing_evidence,
    )

    notice = (
        "Reference in-memory harness verification only; "
        "does not establish real external DB isolation."
        if not is_real_external_db
        else "External database adapter conformance verification."
    )

    return ConformanceReport(
        contract_id=contract.contract_id,
        contract_version=contract.contract_version,
        dataset_id=dataset_id,
        adapter_id=adapter_id,
        is_real_external_db=is_real_external_db,
        adapter_notice=notice,
        invariant_results=invariant_results,
        control_outcomes=control_outcomes,
        evidence_completeness=completeness,
        unauthorized_doc_ids=tuple(sorted(unauthorized_docs)),
        unauthorized_chunk_ids=tuple(sorted(unauthorized_chunks)),
        probe_observations=observations,
        aggregate_verdict=agg_verdict,
        aggregate_reason_code=agg_reason,
        exit_code=verdict_to_exit_code(agg_verdict),
    )


def _aggregate_verdict(
    *,
    invariant_results: tuple[InvariantResult, ...],
    control_outcomes: tuple[ControlOutcome, ...],
    completeness: EvidenceCompleteness,
    required_invariants: tuple[InvariantId, ...],
    fail_on_missing_evidence: bool,
) -> tuple[Verdict, ReasonCode]:
    verdicts = [res.verdict for res in invariant_results] + [c.verdict for c in control_outcomes]

    if Verdict.ERROR in verdicts:
        return Verdict.ERROR, ReasonCode.TG_ERROR_ADAPTER_EXCEPTION
    if Verdict.UNSUPPORTED in verdicts:
        return Verdict.UNSUPPORTED, ReasonCode.TG_UNSUPPORTED_CAPABILITY

    if Verdict.FAIL in verdicts:
        first_fail = next((res for res in invariant_results if res.verdict == Verdict.FAIL), None)
        if first_fail is not None:
            return Verdict.FAIL, first_fail.reason_code
        first_ctrl_fail = next(c for c in control_outcomes if c.verdict == Verdict.FAIL)
        return Verdict.FAIL, first_ctrl_fail.reason_code

    missing_required = {inv for inv in required_invariants} - {
        res.invariant_id for res in invariant_results
    }
    if missing_required or Verdict.INCONCLUSIVE in verdicts or (
        fail_on_missing_evidence and not completeness.is_complete
    ):
        reason = (
            ReasonCode.TG_INCONCLUSIVE_EMPTY_PROBES
            if completeness.total_probes == 0
            else ReasonCode.TG_INCONCLUSIVE_MISSING_EVIDENCE
        )
        return Verdict.INCONCLUSIVE, reason

    return Verdict.PASS, ReasonCode.TG_PASS_ALL_INVARIANTS
