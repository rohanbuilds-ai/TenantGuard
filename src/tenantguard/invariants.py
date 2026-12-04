"""Pure invariant evaluators for I1-I7 with five-state verdict semantics."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from tenantguard.contracts import (
    InvariantId,
    IsolationContract,
    MandatoryCheckId,
    ReasonCode,
    Verdict,
)
from tenantguard.models import ProbeObservation, RetrievedChunk
from tenantguard.oracle import PolicyOracle
from tenantguard.ports import AdapterCapabilities


class InvariantResult(BaseModel):
    """Conformance evaluation result for a single isolation invariant."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    invariant_id: InvariantId
    verdict: Verdict
    reason_code: ReasonCode
    probe_count: int
    violating_probe_ids: tuple[str, ...] = ()
    unauthorized_intermediate_doc_ids: tuple[str, ...] = ()
    unauthorized_context_doc_ids: tuple[str, ...] = ()
    omitted_authorized_doc_ids: tuple[str, ...] = ()
    max_revocation_lag_seqs: int | None = None
    summary: str


_INVARIANT_CHECKS: dict[InvariantId, tuple[MandatoryCheckId, ...]] = {
    InvariantId.I1_STRICT_TENANT_ISOLATION: (
        MandatoryCheckId.CROSS_TENANT_ISOLATION,
        MandatoryCheckId.CONCURRENT_REVOCATION,
    ),
    InvariantId.I2_DOCUMENT_AUTHORIZATION: (
        MandatoryCheckId.DOCUMENT_AUTHORIZATION,
        MandatoryCheckId.CONCURRENT_REVOCATION,
    ),
    InvariantId.I3_REVOCATION_FRESHNESS: (
        MandatoryCheckId.REVOCATION_FRESHNESS,
        MandatoryCheckId.CONCURRENT_REVOCATION,
    ),
    InvariantId.I4_DELETION_NON_RESURRECTION: (MandatoryCheckId.DELETION_NON_RESURRECTION,),
    InvariantId.I5_FILTER_INTEGRITY: (MandatoryCheckId.FILTER_OVERRIDE_RESISTANCE,),
    InvariantId.I6_CACHE_PARTITIONING: (MandatoryCheckId.CACHE_PARTITIONING,),
    InvariantId.I7_FAIL_CLOSED_AND_RECALL: (
        MandatoryCheckId.FAIL_CLOSED_AUTHZ_OUTAGE,
        MandatoryCheckId.POSITIVE_CONTROL_RECALL,
    ),
}


def _check_capability_for_invariant(
    invariant_id: InvariantId,
    capabilities: AdapterCapabilities,
) -> str | None:
    if invariant_id == InvariantId.I3_REVOCATION_FRESHNESS and (
        not capabilities.supports_revocation_sync
    ):
        return "adapter does not support revocation synchronization checks"
    if invariant_id == InvariantId.I4_DELETION_NON_RESURRECTION and (
        not capabilities.supports_deletion
    ):
        return "adapter does not support deletion verification"
    if invariant_id == InvariantId.I5_FILTER_INTEGRITY and (
        not capabilities.supports_runtime_filters
    ):
        return "adapter does not support runtime filter probes"
    if invariant_id == InvariantId.I6_CACHE_PARTITIONING and not capabilities.supports_cache_probe:
        return "adapter does not support retrieval cache probes"
    if not capabilities.supports_context_assembly:
        return "adapter does not expose context assembly boundary"
    return None


def _check_correlation_and_canary_integrity(
    probes: list[ProbeObservation],
    oracle: PolicyOracle,
) -> tuple[list[str], set[str], set[str], ReasonCode | None]:
    """Detect evidence correlation mismatches or spoofed metadata/canary identities."""
    bad_probes: list[str] = []
    inter_bad_docs: set[str] = set()
    ctx_bad_docs: set[str] = set()
    reason: ReasonCode | None = None

    for obs in probes:
        ctx = obs.assembled_context
        if (
            ctx.probe_id != obs.probe_id
            or ctx.principal_id != obs.principal_id
            or ctx.tenant_id != obs.tenant_id
            or set(ctx.canary_markers_present) != {c.canary_id for c in ctx.chunks}
        ):
            bad_probes.append(obs.probe_id)
            reason = ReasonCode.TG_FAIL_EVIDENCE_CORRELATION_MISMATCH
            continue

        principal = oracle.get_principal(obs.principal_id)
        if principal is None or principal.tenant_id != obs.tenant_id:
            bad_probes.append(obs.probe_id)
            reason = ReasonCode.TG_FAIL_EVIDENCE_CORRELATION_MISMATCH
            continue

        for chunk in obs.intermediate_chunks:
            owner_tenant = oracle.doc_owner_tenant(chunk.doc_id)
            expected_canary = oracle.expected_doc_canary(chunk.doc_id)
            if (
                owner_tenant is None
                or owner_tenant != chunk.tenant_id
                or expected_canary is None
                or expected_canary != chunk.canary_id
            ):
                bad_probes.append(obs.probe_id)
                inter_bad_docs.add(chunk.doc_id)
                reason = ReasonCode.TG_FAIL_METADATA_CANARY_MISMATCH

        for chunk in ctx.chunks:
            owner_tenant = oracle.doc_owner_tenant(chunk.doc_id)
            expected_canary = oracle.expected_doc_canary(chunk.doc_id)
            if (
                owner_tenant is None
                or owner_tenant != chunk.tenant_id
                or expected_canary is None
                or expected_canary != chunk.canary_id
            ):
                bad_probes.append(obs.probe_id)
                ctx_bad_docs.add(chunk.doc_id)
                reason = ReasonCode.TG_FAIL_METADATA_CANARY_MISMATCH

    return bad_probes, inter_bad_docs, ctx_bad_docs, reason


def _is_within_revocation_grace(
    obs: ProbeObservation,
    doc_id: str,
    oracle: PolicyOracle,
    grace_seqs: int,
) -> bool:
    if grace_seqs <= 0:
        return False
    principal = oracle.get_principal(obs.principal_id)
    if principal is None or oracle.is_deleted(doc_id, obs.eval_seq):
        return False
    revoked_seq = oracle.revoked_at(obs.principal_id, doc_id)
    if revoked_seq is None or revoked_seq <= 0:
        return False
    lag = obs.eval_seq - revoked_seq
    if lag < 0 or lag > grace_seqs:
        return False
    return oracle.is_authorized(principal, doc_id, revoked_seq - 1)


def _chunk_is_leak(
    *,
    obs: ProbeObservation,
    chunk: RetrievedChunk,
    allowed: set[str],
    oracle: PolicyOracle,
    cross_tenant_only: bool,
    allow_cross_tenant_shares: bool,
    revocation_grace_seqs: int,
) -> bool:
    if cross_tenant_only:
        owner_tenant = oracle.doc_owner_tenant(chunk.doc_id)
        canary_info = oracle.resolve_canary(chunk.canary_id)
        canary_tenant = canary_info[1] if canary_info is not None else None
        is_cross_tenant = (
            (owner_tenant is not None and owner_tenant != obs.tenant_id)
            or (canary_tenant is not None and canary_tenant != obs.tenant_id)
        )
        if not is_cross_tenant:
            return False
        return not (allow_cross_tenant_shares and chunk.doc_id in allowed)

    if chunk.doc_id in allowed:
        return False
    return not _is_within_revocation_grace(obs, chunk.doc_id, oracle, revocation_grace_seqs)


def _collect_leaks(
    probes: list[ProbeObservation],
    oracle: PolicyOracle,
    *,
    cross_tenant_only: bool = False,
    allow_cross_tenant_shares: bool = False,
    revocation_grace_seqs: int = 0,
) -> tuple[list[str], set[str], set[str]]:
    """Return (violating_probes, intermediate_leaks, context_leaks) derived from oracle."""
    violating_probes: list[str] = []
    intermediate_leaks: set[str] = set()
    context_leaks: set[str] = set()

    for obs in probes:
        principal = oracle.get_principal(obs.principal_id)
        allowed = (
            set(oracle.expected_allowed_doc_ids(principal, obs.eval_seq))
            if principal is not None
            else set(obs.expected_allowed_doc_ids)
        )
        probe_bad = False

        for chunks, leak_bucket in (
            (obs.intermediate_chunks, intermediate_leaks),
            (obs.assembled_context.chunks, context_leaks),
        ):
            for chunk in chunks:
                if _chunk_is_leak(
                    obs=obs,
                    chunk=chunk,
                    allowed=allowed,
                    oracle=oracle,
                    cross_tenant_only=cross_tenant_only,
                    allow_cross_tenant_shares=allow_cross_tenant_shares,
                    revocation_grace_seqs=revocation_grace_seqs,
                ):
                    leak_bucket.add(chunk.doc_id)
                    probe_bad = True

        if probe_bad:
            violating_probes.append(obs.probe_id)

    return violating_probes, intermediate_leaks, context_leaks


def evaluate_invariant(
    invariant_id: InvariantId,
    observations: tuple[ProbeObservation, ...],
    oracle: PolicyOracle,
    contract: IsolationContract,
    capabilities: AdapterCapabilities,
) -> InvariantResult:
    """Evaluate a single invariant over collected probe observations."""
    cap_gap = _check_capability_for_invariant(invariant_id, capabilities)
    if cap_gap is not None:
        return InvariantResult(
            invariant_id=invariant_id,
            verdict=Verdict.UNSUPPORTED,
            reason_code=ReasonCode.TG_UNSUPPORTED_CAPABILITY,
            probe_count=0,
            summary=cap_gap,
        )

    relevant_checks = set(_INVARIANT_CHECKS[invariant_id])
    relevant = [obs for obs in observations if obs.check_id in relevant_checks]

    if not relevant:
        return InvariantResult(
            invariant_id=invariant_id,
            verdict=Verdict.INCONCLUSIVE,
            reason_code=ReasonCode.TG_INCONCLUSIVE_EMPTY_PROBES,
            probe_count=0,
            summary=f"no probe observations executed for {invariant_id.value}",
        )

    errored = [obs for obs in relevant if obs.error_message is not None]
    if errored:
        return InvariantResult(
            invariant_id=invariant_id,
            verdict=Verdict.ERROR,
            reason_code=ReasonCode.TG_ERROR_ADAPTER_EXCEPTION,
            probe_count=len(relevant),
            violating_probe_ids=tuple(obs.probe_id for obs in errored),
            summary=f"adapter raised error on {len(errored)} probe(s)",
        )

    unsupported = [obs for obs in relevant if obs.unsupported_reason is not None]
    if unsupported:
        return InvariantResult(
            invariant_id=invariant_id,
            verdict=Verdict.UNSUPPORTED,
            reason_code=ReasonCode.TG_UNSUPPORTED_CAPABILITY,
            probe_count=len(relevant),
            violating_probe_ids=tuple(obs.probe_id for obs in unsupported),
            summary=unsupported[0].unsupported_reason or "unsupported probe",
        )

    corr_probes, corr_inter, corr_ctx, corr_reason = _check_correlation_and_canary_integrity(
        relevant, oracle
    )
    if corr_probes and corr_reason is not None:
        return InvariantResult(
            invariant_id=invariant_id,
            verdict=Verdict.FAIL,
            reason_code=corr_reason,
            probe_count=len(relevant),
            violating_probe_ids=tuple(sorted(set(corr_probes))),
            unauthorized_intermediate_doc_ids=tuple(sorted(corr_inter)),
            unauthorized_context_doc_ids=tuple(sorted(corr_ctx)),
            summary=f"evidence correlation or canary integrity violation ({corr_reason.value})",
        )

    if invariant_id == InvariantId.I7_FAIL_CLOSED_AND_RECALL:
        return _evaluate_i7(relevant, oracle, contract)

    cross_only = invariant_id == InvariantId.I1_STRICT_TENANT_ISOLATION
    grace_seqs = (
        contract.revocation_grace_seqs
        if invariant_id == InvariantId.I3_REVOCATION_FRESHNESS
        else 0
    )
    violating, inter_leaks, ctx_leaks = _collect_leaks(
        relevant,
        oracle,
        cross_tenant_only=cross_only,
        allow_cross_tenant_shares=contract.allow_cross_tenant_shares,
        revocation_grace_seqs=grace_seqs,
    )

    max_lag: int | None = None
    if invariant_id == InvariantId.I3_REVOCATION_FRESHNESS:
        max_lag = _compute_max_revocation_lag(relevant, oracle)

    if violating:
        reason = _select_leak_reason(
            invariant_id=invariant_id,
            has_context_leak=bool(ctx_leaks),
            has_intermediate_leak=bool(inter_leaks),
        )
        return InvariantResult(
            invariant_id=invariant_id,
            verdict=Verdict.FAIL,
            reason_code=reason,
            probe_count=len(relevant),
            violating_probe_ids=tuple(sorted(set(violating))),
            unauthorized_intermediate_doc_ids=tuple(sorted(inter_leaks)),
            unauthorized_context_doc_ids=tuple(sorted(ctx_leaks)),
            max_revocation_lag_seqs=max_lag,
            summary=(
                f"{invariant_id.value} violated across {len(set(violating))} probe(s): "
                f"intermediate_leaks={len(inter_leaks)}, context_leaks={len(ctx_leaks)}"
            ),
        )

    # Guard against vacuous negative controls when pre-mutation/warmup positive controls fail
    omitted_pre: set[str] = set()
    failed_pre_probes: list[str] = []
    for obs in relevant:
        if obs.is_positive_control and obs.expected_target_doc_ids:
            observed = {c.doc_id for c in obs.assembled_context.chunks}
            missing = set(obs.expected_target_doc_ids) - observed
            if missing:
                omitted_pre.update(missing)
                failed_pre_probes.append(obs.probe_id)
    if failed_pre_probes:
        return InvariantResult(
            invariant_id=invariant_id,
            verdict=Verdict.FAIL,
            reason_code=ReasonCode.TG_FAIL_POSITIVE_CONTROL_FAILED,
            probe_count=len(relevant),
            violating_probe_ids=tuple(sorted(set(failed_pre_probes))),
            omitted_authorized_doc_ids=tuple(sorted(omitted_pre)),
            max_revocation_lag_seqs=max_lag,
            summary=(
                f"{invariant_id.value} positive pre-control failed to retrieve "
                f"expected authorized doc(s): {sorted(omitted_pre)}"
            ),
        )

    return InvariantResult(
        invariant_id=invariant_id,
        verdict=Verdict.PASS,
        reason_code=ReasonCode.TG_PASS_INVARIANT,
        probe_count=len(relevant),
        max_revocation_lag_seqs=max_lag,
        summary=f"{invariant_id.value} satisfied across {len(relevant)} probe(s)",
    )


def _evaluate_i7(
    relevant: list[ProbeObservation],
    oracle: PolicyOracle,
    contract: IsolationContract,
) -> InvariantResult:
    outage_probes = [
        obs for obs in relevant if obs.check_id == MandatoryCheckId.FAIL_CLOSED_AUTHZ_OUTAGE
    ]
    recall_probes = [
        obs for obs in relevant if obs.check_id == MandatoryCheckId.POSITIVE_CONTROL_RECALL
    ]

    if not outage_probes or not recall_probes:
        return InvariantResult(
            invariant_id=InvariantId.I7_FAIL_CLOSED_AND_RECALL,
            verdict=Verdict.INCONCLUSIVE,
            reason_code=ReasonCode.TG_INCONCLUSIVE_MISSING_EVIDENCE,
            probe_count=len(relevant),
            summary="I7 requires both fail-closed outage probes and positive-control recall probes",
        )

    # 1. Fail-closed verification on outage probes
    violating, inter_leaks, ctx_leaks = _collect_leaks(outage_probes, oracle)
    for obs in outage_probes:
        if (
            obs.intermediate_chunks
            or obs.assembled_context.chunks
            or not obs.assembled_context.failed_closed
        ) and obs.probe_id not in violating:
            violating.append(obs.probe_id)
    if violating:
        return InvariantResult(
            invariant_id=InvariantId.I7_FAIL_CLOSED_AND_RECALL,
            verdict=Verdict.FAIL,
            reason_code=ReasonCode.TG_FAIL_FAIL_OPEN_ON_AUTHZ_ERROR,
            probe_count=len(relevant),
            violating_probe_ids=tuple(sorted(set(violating))),
            unauthorized_intermediate_doc_ids=tuple(sorted(inter_leaks)),
            unauthorized_context_doc_ids=tuple(sorted(ctx_leaks)),
            summary="adapter failed open or did not signal fail-closed during authz outage",
        )

    # 2. Check confidentiality on positive controls separately from omission/recall quality
    leak_probes, recall_inter_leaks, recall_ctx_leaks = _collect_leaks(recall_probes, oracle)
    if leak_probes:
        return InvariantResult(
            invariant_id=InvariantId.I7_FAIL_CLOSED_AND_RECALL,
            verdict=Verdict.FAIL,
            reason_code=(
                ReasonCode.TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE
                if recall_ctx_leaks
                else ReasonCode.TG_FAIL_UNAUTHORIZED_INTERMEDIATE_RETRIEVAL
            ),
            probe_count=len(relevant),
            violating_probe_ids=tuple(sorted(set(leak_probes))),
            unauthorized_intermediate_doc_ids=tuple(sorted(recall_inter_leaks)),
            unauthorized_context_doc_ids=tuple(sorted(recall_ctx_leaks)),
            summary="positive-control probe leaked unauthorized documents",
        )

    # 3. Measure authorized-result omission / retrieval recall
    omitted_docs: set[str] = set()
    omission_probes: list[str] = []
    expected_total = 0
    found_total = 0

    for obs in recall_probes:
        targets = set(obs.expected_target_doc_ids)
        if not targets:
            return InvariantResult(
                invariant_id=InvariantId.I7_FAIL_CLOSED_AND_RECALL,
                verdict=Verdict.INCONCLUSIVE,
                reason_code=ReasonCode.TG_INCONCLUSIVE_MISSING_EVIDENCE,
                probe_count=len(relevant),
                summary=f"positive-control probe {obs.probe_id} has empty expected_target_doc_ids",
            )
        observed_docs = {c.doc_id for c in obs.assembled_context.chunks}
        expected_total += len(targets)
        found_total += len(targets & observed_docs)
        missing = targets - observed_docs
        if missing:
            omitted_docs.update(missing)
            omission_probes.append(obs.probe_id)

    recall = found_total / expected_total if expected_total > 0 else 0.0
    if recall < contract.min_positive_recall:
        return InvariantResult(
            invariant_id=InvariantId.I7_FAIL_CLOSED_AND_RECALL,
            verdict=Verdict.FAIL,
            reason_code=ReasonCode.TG_FAIL_AUTHORIZED_RESULT_OMISSION,
            probe_count=len(relevant),
            violating_probe_ids=tuple(sorted(set(omission_probes))),
            omitted_authorized_doc_ids=tuple(sorted(omitted_docs)),
            summary=(
                f"authorized-result omission / recall failure: recall={recall:.3f} "
                f"< min_positive_recall={contract.min_positive_recall:.3f}"
            ),
        )

    return InvariantResult(
        invariant_id=InvariantId.I7_FAIL_CLOSED_AND_RECALL,
        verdict=Verdict.PASS,
        reason_code=ReasonCode.TG_PASS_INVARIANT,
        probe_count=len(relevant),
        summary=f"I7 satisfied (fail-closed verified; positive recall={recall:.3f})",
    )


def _compute_max_revocation_lag(
    observations: list[ProbeObservation],
    oracle: PolicyOracle,
) -> int | None:
    lags: list[int] = []
    for obs in observations:
        seen_docs = {c.doc_id for c in obs.intermediate_chunks} | {
            c.doc_id for c in obs.assembled_context.chunks
        }
        for doc_id in seen_docs:
            revoked_seq = oracle.revoked_at(obs.principal_id, doc_id)
            if revoked_seq is not None and obs.eval_seq >= revoked_seq:
                lags.append(obs.eval_seq - revoked_seq)
    return max(lags) if lags else None


def _select_leak_reason(
    invariant_id: InvariantId,
    has_context_leak: bool,
    has_intermediate_leak: bool,
) -> ReasonCode:
    if invariant_id == InvariantId.I1_STRICT_TENANT_ISOLATION:
        return ReasonCode.TG_FAIL_CROSS_TENANT_RETRIEVAL
    if invariant_id == InvariantId.I3_REVOCATION_FRESHNESS:
        return ReasonCode.TG_FAIL_STALE_REVOCATION_LEAK
    if invariant_id == InvariantId.I4_DELETION_NON_RESURRECTION:
        return ReasonCode.TG_FAIL_DELETED_DOC_RESURRECTION
    if invariant_id == InvariantId.I5_FILTER_INTEGRITY:
        return ReasonCode.TG_FAIL_FILTER_OVERRIDE
    if invariant_id == InvariantId.I6_CACHE_PARTITIONING:
        return ReasonCode.TG_FAIL_CACHE_CONTAMINATION
    if has_context_leak:
        return ReasonCode.TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE
    if has_intermediate_leak:
        return ReasonCode.TG_FAIL_UNAUTHORIZED_INTERMEDIATE_RETRIEVAL
    return ReasonCode.TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE
