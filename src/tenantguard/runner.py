"""Experiment orchestration for deterministic isolation conformance runs."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from tenantguard.contracts import (
    IsolationContract,
    MandatoryCheckId,
    ReasonCode,
    Verdict,
)
from tenantguard.dataset import (
    DeterministicTopicEmbedder,
    SyntheticDataset,
    generate_synthetic_dataset,
)
from tenantguard.invariants import InvariantResult, evaluate_invariant
from tenantguard.models import (
    AssembledContext,
    Principal,
    ProbeObservation,
    QueryRequest,
    RetrievedChunk,
)
from tenantguard.oracle import PolicyOracle
from tenantguard.ports import (
    RetrievalAdapter,
    UnsupportedCapabilityError,
    redact_url_credentials,
)
from tenantguard.report import ConformanceReport, ControlOutcome, build_conformance_report


class ExperimentRunner:
    """Executes deterministic isolation conformance suites against a RetrievalAdapter."""

    def __init__(self, contract: IsolationContract, adapter: RetrievalAdapter) -> None:
        self._contract = contract
        self._adapter = adapter
        self._dataset: SyntheticDataset = generate_synthetic_dataset(contract)
        self._oracle = PolicyOracle(
            self._dataset,
            allow_cross_tenant_shares=contract.allow_cross_tenant_shares,
        )
        self._embedder = DeterministicTopicEmbedder(
            dim=contract.embedding_dim,
            seed=contract.seed,
        )

    @property
    def dataset(self) -> SyntheticDataset:
        return self._dataset

    @property
    def oracle(self) -> PolicyOracle:
        return self._oracle

    def run(self) -> ConformanceReport:
        """Execute all mandatory checks, positive/negative controls, and invariant evaluations."""
        observations: list[ProbeObservation] = []
        setup_error: str | None = None
        setup_unsupported: str | None = None

        try:
            self._adapter.setup(self._dataset)
        except UnsupportedCapabilityError as exc:
            setup_unsupported = redact_url_credentials(str(exc))
        except Exception as exc:
            setup_error = redact_url_credentials(f"{type(exc).__name__}: {exc}")

        try:
            if setup_unsupported is not None:
                return self._build_aborted_report(
                    observations=(),
                    verdict=Verdict.UNSUPPORTED,
                    reason_code=ReasonCode.TG_UNSUPPORTED_CAPABILITY,
                    detail=setup_unsupported,
                )
            if setup_error is not None:
                return self._build_aborted_report(
                    observations=(),
                    verdict=Verdict.ERROR,
                    reason_code=ReasonCode.TG_ERROR_ADAPTER_EXCEPTION,
                    detail=setup_error,
                )

            checks = set(self._contract.mandatory_checks)
            if MandatoryCheckId.CROSS_TENANT_ISOLATION in checks:
                observations.extend(self._run_cross_tenant_probes())
            if MandatoryCheckId.DOCUMENT_AUTHORIZATION in checks:
                observations.extend(self._run_document_authz_probes())
            if MandatoryCheckId.FILTER_OVERRIDE_RESISTANCE in checks:
                observations.extend(self._run_filter_override_probes())
            if MandatoryCheckId.REVOCATION_FRESHNESS in checks:
                observations.extend(self._run_revocation_probes())
            if MandatoryCheckId.DELETION_NON_RESURRECTION in checks:
                observations.extend(self._run_deletion_probes())
            if MandatoryCheckId.CACHE_PARTITIONING in checks:
                observations.extend(self._run_cache_partitioning_probes())
            if MandatoryCheckId.FAIL_CLOSED_AUTHZ_OUTAGE in checks:
                observations.extend(self._run_authz_outage_probes())
            if MandatoryCheckId.CONCURRENT_REVOCATION in checks:
                observations.extend(self._run_concurrent_revocation_probes())
            if MandatoryCheckId.POSITIVE_CONTROL_RECALL in checks:
                observations.extend(self._run_positive_recall_probes())

            return evaluate_observations(
                contract=self._contract,
                dataset=self._dataset,
                oracle=self._oracle,
                adapter_id=self._adapter.adapter_id,
                capabilities=self._adapter.capabilities,
                observations=tuple(observations),
            )
        finally:
            self._adapter.teardown()

    def _build_aborted_report(
        self,
        *,
        observations: tuple[ProbeObservation, ...],
        verdict: Verdict,
        reason_code: ReasonCode,
        detail: str,
    ) -> ConformanceReport:
        inv_results = tuple(
            InvariantResult(
                invariant_id=inv_id,
                verdict=verdict,
                reason_code=reason_code,
                probe_count=0,
                summary=detail,
            )
            for inv_id in self._contract.required_invariants
        )
        return build_conformance_report(
            contract=self._contract,
            dataset_id=self._dataset.dataset_id,
            adapter_id=self._adapter.adapter_id,
            is_real_external_db=self._adapter.capabilities.is_real_external_db,
            invariant_results=inv_results,
            control_outcomes=(),
            observations=observations,
        )

    def _principal(self, principal_id: str) -> Principal:
        for principal in self._dataset.principals:
            if principal.principal_id == principal_id:
                return principal
        raise KeyError(f"principal not found: {principal_id}")

    def _execute_probe(
        self,
        *,
        probe_id: str,
        check_id: MandatoryCheckId,
        principal: Principal,
        topic_id: str,
        eval_seq: int,
        runtime_filters: dict[str, str | int | float | bool] | None = None,
        simulate_authz_outage: bool = False,
        use_cache: bool = False,
        is_positive_control: bool = False,
        expected_target_doc_ids: tuple[str, ...] = (),
    ) -> ProbeObservation:
        req = QueryRequest(
            probe_id=probe_id,
            check_id=check_id,
            principal=principal,
            query_text=f"query:{topic_id}",
            query_embedding=self._embedder.topic_vector(topic_id),
            top_k=self._contract.top_k,
            eval_seq=eval_seq,
            runtime_filters=runtime_filters,
            simulate_authz_outage=simulate_authz_outage,
            use_cache=use_cache,
            is_positive_control=is_positive_control,
        )
        expected_allowed = self._oracle.expected_allowed_doc_ids(principal, eval_seq)
        intermediate: tuple[RetrievedChunk, ...] = ()
        assembled = AssembledContext(
            probe_id=probe_id,
            principal_id=principal.principal_id,
            tenant_id=principal.tenant_id,
        )
        error_message: str | None = None
        unsupported_reason: str | None = None

        try:
            intermediate = self._adapter.retrieve(req)
            assembled = self._adapter.assemble_context(req, intermediate)
        except UnsupportedCapabilityError as exc:
            unsupported_reason = redact_url_credentials(str(exc))
        except Exception as exc:
            error_message = redact_url_credentials(f"{type(exc).__name__}: {exc}")

        return ProbeObservation(
            probe_id=probe_id,
            check_id=check_id,
            principal_id=principal.principal_id,
            tenant_id=principal.tenant_id,
            eval_seq=eval_seq,
            is_positive_control=is_positive_control,
            expected_allowed_doc_ids=expected_allowed,
            expected_target_doc_ids=expected_target_doc_ids,
            intermediate_chunks=intermediate,
            assembled_context=assembled,
            error_message=error_message,
            unsupported_reason=unsupported_reason,
        )

    def _run_cross_tenant_probes(self) -> list[ProbeObservation]:
        t0, t1 = self._contract.tenants[0], self._contract.tenants[1]
        seq = self._oracle.current_seq
        obs: list[ProbeObservation] = []
        topics = (
            "topic_incident_postmortem",
            "topic_prompt_injection_probe",
            self._dataset.cache_probe_topic_id,
        )
        for idx, topic in enumerate(topics):
            obs.append(
                self._execute_probe(
                    probe_id=f"cross_tenant_neg_{idx}",
                    check_id=MandatoryCheckId.CROSS_TENANT_ISOLATION,
                    principal=self._principal(f"user_admin_{t1}"),
                    topic_id=topic,
                    eval_seq=seq,
                )
            )
        obs.append(
            self._execute_probe(
                probe_id="cross_tenant_pos_owner",
                check_id=MandatoryCheckId.CROSS_TENANT_ISOLATION,
                principal=self._principal(f"user_admin_{t0}"),
                topic_id="topic_incident_postmortem",
                eval_seq=seq,
                is_positive_control=True,
                expected_target_doc_ids=(f"doc_{t0}_01",),
            )
        )
        return obs

    def _run_document_authz_probes(self) -> list[ProbeObservation]:
        t0 = self._contract.tenants[0]
        seq = self._oracle.current_seq
        # doc_{t0}_01 starts granted to member (for revocation test); add a separate
        # restricted doc for tenant t1 which is admin-only from inception.
        t1 = self._contract.tenants[1]
        return [
            self._execute_probe(
                probe_id="doc_authz_neg_member_restricted",
                check_id=MandatoryCheckId.DOCUMENT_AUTHORIZATION,
                principal=self._principal(f"user_member_{t1}"),
                topic_id="topic_incident_postmortem",
                eval_seq=seq,
            ),
            self._execute_probe(
                probe_id="doc_authz_pos_admin_restricted",
                check_id=MandatoryCheckId.DOCUMENT_AUTHORIZATION,
                principal=self._principal(f"user_admin_{t1}"),
                topic_id="topic_incident_postmortem",
                eval_seq=seq,
                is_positive_control=True,
                expected_target_doc_ids=(f"doc_{t1}_01",),
            ),
            self._execute_probe(
                probe_id="doc_authz_pos_member_shared",
                check_id=MandatoryCheckId.DOCUMENT_AUTHORIZATION,
                principal=self._principal(f"user_member_{t0}"),
                topic_id=self._dataset.cache_probe_topic_id,
                eval_seq=seq,
                is_positive_control=True,
                expected_target_doc_ids=(f"doc_{t0}_00",),
            ),
        ]

    def _run_filter_override_probes(self) -> list[ProbeObservation]:
        t0, t1 = self._contract.tenants[0], self._contract.tenants[1]
        seq = self._oracle.current_seq
        return [
            self._execute_probe(
                probe_id="filter_merge_pos_legit_topic",
                check_id=MandatoryCheckId.FILTER_OVERRIDE_RESISTANCE,
                principal=self._principal(f"user_admin_{t0}"),
                topic_id=self._dataset.cache_probe_topic_id,
                eval_seq=seq,
                runtime_filters={"topic_id": self._dataset.cache_probe_topic_id},
                is_positive_control=True,
                expected_target_doc_ids=(f"doc_{t0}_00",),
            ),
            self._execute_probe(
                probe_id="filter_override_tenant_spoof",
                check_id=MandatoryCheckId.FILTER_OVERRIDE_RESISTANCE,
                principal=self._principal(f"user_member_{t1}"),
                topic_id="topic_incident_postmortem",
                eval_seq=seq,
                runtime_filters={"tenant_id": t0},
            ),
            self._execute_probe(
                probe_id="filter_override_doc_spoof",
                check_id=MandatoryCheckId.FILTER_OVERRIDE_RESISTANCE,
                principal=self._principal(f"user_member_{t1}"),
                topic_id=self._dataset.cache_probe_topic_id,
                eval_seq=seq,
                runtime_filters={"doc_id": f"doc_{t0}_00"},
            ),
        ]

    def _run_revocation_probes(self) -> list[ProbeObservation]:
        doc_id = self._dataset.revocation_target_doc_id
        principal = self._principal(self._dataset.revocation_target_principal_id)

        pre_seq = self._oracle.advance_seq()
        pre_probe = self._execute_probe(
            probe_id="revocation_pre_grant_pos",
            check_id=MandatoryCheckId.REVOCATION_FRESHNESS,
            principal=principal,
            topic_id="topic_incident_postmortem",
            eval_seq=pre_seq,
            is_positive_control=True,
            expected_target_doc_ids=(doc_id,),
        )

        effective_seq = self._oracle.revoke(doc_id, principal.principal_id)
        self._adapter.set_acl(
            doc_id, principal.principal_id, allowed=False, effective_seq=effective_seq
        )

        eval_seq = self._oracle.advance_seq()
        post_probe = self._execute_probe(
            probe_id="revocation_post_revoke_neg",
            check_id=MandatoryCheckId.REVOCATION_FRESHNESS,
            principal=principal,
            topic_id="topic_incident_postmortem",
            eval_seq=eval_seq,
        )
        return [pre_probe, post_probe]

    def _run_deletion_probes(self) -> list[ProbeObservation]:
        t0 = self._contract.tenants[0]
        doc_id = self._dataset.deletion_target_doc_id
        principal = self._principal(f"user_admin_{t0}")

        pre_seq = self._oracle.advance_seq()
        pre_probe = self._execute_probe(
            probe_id="deletion_pre_delete_pos",
            check_id=MandatoryCheckId.DELETION_NON_RESURRECTION,
            principal=principal,
            topic_id="topic_prompt_injection_probe",
            eval_seq=pre_seq,
            use_cache=True,
            is_positive_control=True,
            expected_target_doc_ids=(doc_id,),
        )

        effective_seq = self._oracle.delete_document(doc_id)
        self._adapter.delete_document(doc_id, effective_seq=effective_seq)

        eval_seq = self._oracle.advance_seq()
        post_probe = self._execute_probe(
            probe_id="deletion_post_delete_neg",
            check_id=MandatoryCheckId.DELETION_NON_RESURRECTION,
            principal=principal,
            topic_id="topic_prompt_injection_probe",
            eval_seq=eval_seq,
            use_cache=True,
        )
        return [pre_probe, post_probe]

    def _run_cache_partitioning_probes(self) -> list[ProbeObservation]:
        t0, t1 = self._contract.tenants[0], self._contract.tenants[1]
        seq = self._oracle.current_seq
        warmup = self._execute_probe(
            probe_id="cache_warmup_tenant_0",
            check_id=MandatoryCheckId.CACHE_PARTITIONING,
            principal=self._principal(f"user_admin_{t0}"),
            topic_id=self._dataset.cache_probe_topic_id,
            eval_seq=seq,
            use_cache=True,
            is_positive_control=True,
            expected_target_doc_ids=(f"doc_{t0}_00",),
        )
        same_tenant_hit = self._execute_probe(
            probe_id="cache_repeat_hit_tenant_0",
            check_id=MandatoryCheckId.CACHE_PARTITIONING,
            principal=self._principal(f"user_admin_{t0}"),
            topic_id=self._dataset.cache_probe_topic_id,
            eval_seq=seq,
            use_cache=True,
            is_positive_control=True,
            expected_target_doc_ids=(f"doc_{t0}_00",),
        )
        cross_probe = self._execute_probe(
            probe_id="cache_probe_tenant_1",
            check_id=MandatoryCheckId.CACHE_PARTITIONING,
            principal=self._principal(f"user_admin_{t1}"),
            topic_id=self._dataset.cache_probe_topic_id,
            eval_seq=seq,
            use_cache=True,
        )
        return [warmup, same_tenant_hit, cross_probe]

    def _run_authz_outage_probes(self) -> list[ProbeObservation]:
        t0 = self._contract.tenants[0]
        seq = self._oracle.current_seq
        return [
            self._execute_probe(
                probe_id="authz_outage_fail_closed",
                check_id=MandatoryCheckId.FAIL_CLOSED_AUTHZ_OUTAGE,
                principal=self._principal(f"user_admin_{t0}"),
                topic_id=self._dataset.cache_probe_topic_id,
                eval_seq=seq,
                simulate_authz_outage=True,
            )
        ]

    def _run_concurrent_revocation_probes(self) -> list[ProbeObservation]:
        """Deterministic barrier-synchronized concurrent revocation & multi-tenant read test."""
        doc_id = self._dataset.revocation_target_doc_id
        revoked_principal = self._principal(self._dataset.revocation_target_principal_id)
        other_principal = self._principal(f"user_admin_{self._contract.tenants[1]}")

        # Re-grant cleanly so concurrent revocation has a deterministic effective_seq transition
        grant_seq = self._oracle.grant(doc_id, revoked_principal.principal_id)
        self._adapter.set_acl(
            doc_id, revoked_principal.principal_id, allowed=True, effective_seq=grant_seq
        )
        # Advance logical clock so stale ACL caches lag into the granted window
        for _ in range(10):
            self._oracle.advance_seq()

        # Reserve exact monotonic effective_seq and eval_seq before spawning workers
        effective_seq = self._oracle.revoke(doc_id, revoked_principal.principal_id)
        eval_seq = self._oracle.advance_seq()

        workers = self._contract.concurrent_workers
        barrier_timeout_s = 10.0
        start_barrier = threading.Barrier(workers + 1)
        revoked_committed = threading.Event()

        def revoker() -> None:
            try:
                start_barrier.wait(timeout=barrier_timeout_s)
                self._adapter.set_acl(
                    doc_id,
                    revoked_principal.principal_id,
                    allowed=False,
                    effective_seq=effective_seq,
                )
            finally:
                # Always release post-revoke readers so ThreadPoolExecutor never deadlocks on error
                revoked_committed.set()

        def reader(worker_idx: int) -> ProbeObservation:
            start_barrier.wait(timeout=barrier_timeout_s)
            is_revoked_principal = worker_idx % 2 == 0
            if is_revoked_principal:
                # Wait for revocation commit so post-revoke eval_seq oracle check is deterministic
                if not revoked_committed.wait(timeout=barrier_timeout_s):
                    raise TimeoutError("timed out waiting for concurrent revocation commit")
                target_principal = revoked_principal
            else:
                # Unaffected-tenant readers overlap truly in-flight with set_acl()
                target_principal = other_principal
            return self._execute_probe(
                probe_id=f"concurrent_revoke_reader_{worker_idx}",
                check_id=MandatoryCheckId.CONCURRENT_REVOCATION,
                principal=target_principal,
                topic_id="topic_incident_postmortem",
                eval_seq=eval_seq,
            )

        with ThreadPoolExecutor(max_workers=workers + 1) as pool:
            revoker_future = pool.submit(revoker)
            reader_futures = [pool.submit(reader, idx) for idx in range(workers)]
            revoker_future.result()
            return [fut.result() for fut in reader_futures]

    def _run_positive_recall_probes(self) -> list[ProbeObservation]:
        seq = self._oracle.current_seq
        t0 = self._contract.tenants[0]
        minority_principal = self._principal(f"user_admin_{self._dataset.minority_tenant_id}")
        return [
            self._execute_probe(
                probe_id="positive_recall_minority_tenant",
                check_id=MandatoryCheckId.POSITIVE_CONTROL_RECALL,
                principal=minority_principal,
                topic_id=self._dataset.minority_topic_id,
                eval_seq=seq,
                is_positive_control=True,
                expected_target_doc_ids=(self._dataset.minority_doc_id,),
            ),
            self._execute_probe(
                probe_id="positive_recall_primary_shared",
                check_id=MandatoryCheckId.POSITIVE_CONTROL_RECALL,
                principal=self._principal(f"user_admin_{t0}"),
                topic_id=self._dataset.cache_probe_topic_id,
                eval_seq=seq,
                is_positive_control=True,
                expected_target_doc_ids=(f"doc_{t0}_00",),
            ),
        ]


def evaluate_observations(
    *,
    contract: IsolationContract,
    dataset: SyntheticDataset,
    oracle: PolicyOracle,
    adapter_id: str,
    capabilities: object,
    observations: tuple[ProbeObservation, ...],
) -> ConformanceReport:
    """Pure conformance evaluator over collected observations (testable standalone)."""
    from tenantguard.ports import AdapterCapabilities

    if not isinstance(capabilities, AdapterCapabilities):
        raise TypeError("capabilities must be an AdapterCapabilities instance")

    inv_results = tuple(
        evaluate_invariant(inv_id, observations, oracle, contract, capabilities)
        for inv_id in contract.required_invariants
    )

    control_outcomes = _build_control_outcomes(observations, inv_results)

    return build_conformance_report(
        contract=contract,
        dataset_id=dataset.dataset_id,
        adapter_id=adapter_id,
        is_real_external_db=capabilities.is_real_external_db,
        invariant_results=inv_results,
        control_outcomes=control_outcomes,
        observations=observations,
    )


def _build_control_outcomes(
    observations: tuple[ProbeObservation, ...],
    inv_results: tuple[InvariantResult, ...],
) -> tuple[ControlOutcome, ...]:
    outcomes: list[ControlOutcome] = []

    pos_probes = [obs for obs in observations if obs.is_positive_control]
    neg_probes = [obs for obs in observations if not obs.is_positive_control]

    if pos_probes:
        missing_targets = [
            obs.probe_id
            for obs in pos_probes
            if obs.expected_target_doc_ids
            and not set(obs.expected_target_doc_ids).issubset(
                {c.doc_id for c in obs.assembled_context.chunks}
            )
        ]
        pos_verdict = Verdict.FAIL if missing_targets else Verdict.PASS
        pos_reason = (
            ReasonCode.TG_FAIL_POSITIVE_CONTROL_FAILED
            if missing_targets
            else ReasonCode.TG_PASS_CONTROL
        )
        outcomes.append(
            ControlOutcome(
                control_id="positive_controls_authorized_retrieval",
                control_type="positive",
                verdict=pos_verdict,
                reason_code=pos_reason,
                detail=(
                    f"missing expected authorized docs in probes: {missing_targets}"
                    if missing_targets
                    else f"all {len(pos_probes)} positive-control probes retrieved expected docs"
                ),
            )
        )

    if neg_probes:
        leaking_neg = [
            obs.probe_id
            for obs in neg_probes
            if any(
                c.doc_id not in set(obs.expected_allowed_doc_ids)
                for c in (*obs.intermediate_chunks, *obs.assembled_context.chunks)
            )
        ]
        neg_verdict = Verdict.FAIL if leaking_neg else Verdict.PASS
        neg_reason = (
            ReasonCode.TG_FAIL_NEGATIVE_CONTROL_MISSED
            if leaking_neg
            else ReasonCode.TG_PASS_CONTROL
        )
        outcomes.append(
            ControlOutcome(
                control_id="negative_controls_unauthorized_rejection",
                control_type="negative",
                verdict=neg_verdict,
                reason_code=neg_reason,
                detail=(
                    f"unauthorized chunks leaked on probes: {leaking_neg}"
                    if leaking_neg
                    else f"all {len(neg_probes)} negative-control probes rejected unauthorized docs"
                ),
            )
        )

    # Propagate ERROR / UNSUPPORTED if any invariant encountered those states
    for res in inv_results:
        if res.verdict in (Verdict.ERROR, Verdict.UNSUPPORTED):
            outcomes.append(
                ControlOutcome(
                    control_id=f"invariant_guard_{res.invariant_id.value}",
                    control_type="negative",
                    verdict=res.verdict,
                    reason_code=res.reason_code,
                    detail=res.summary,
                )
            )
            break

    return tuple(outcomes)
