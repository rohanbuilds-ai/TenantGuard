"""Tests for deterministic synthetic datasets, canary markers, and PolicyOracle."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tenantguard.contracts import IsolationContract
from tenantguard.dataset import cosine_similarity, generate_synthetic_dataset
from tenantguard.models import PermissionEvent
from tenantguard.oracle import PolicyOracle


def test_dataset_generation_is_deterministic_with_unique_canaries() -> None:
    contract = IsolationContract(contract_id="det_test", description="Determinism test", seed=77)
    ds1 = generate_synthetic_dataset(contract)
    ds2 = generate_synthetic_dataset(contract)
    assert ds1 == ds2

    canaries = [doc.canary_id for doc in ds1.documents]
    assert len(canaries) == len(set(canaries))
    assert all(doc.tenant_id in doc.canary_id for doc in ds1.documents)


def test_cross_tenant_semantic_twins_have_high_similarity() -> None:
    contract = IsolationContract(contract_id="twin_test", description="Twin similarity test")
    ds = generate_synthetic_dataset(contract)
    t0_chunk = next(
        c
        for c in ds.chunks
        if c.tenant_id == "tenant_alpha" and c.topic_id == ds.cache_probe_topic_id
    )
    t1_chunk = next(
        c
        for c in ds.chunks
        if c.tenant_id == "tenant_beta" and c.topic_id == ds.cache_probe_topic_id
    )
    sim = cosine_similarity(t0_chunk.embedding, t1_chunk.embedding)
    assert sim > 0.99


def test_oracle_rejects_non_monotonic_events_and_enforces_boundaries() -> None:
    contract = IsolationContract(contract_id="oracle_test", description="Oracle boundary test")
    ds = generate_synthetic_dataset(contract)
    oracle = PolicyOracle(ds)

    member_alpha = next(p for p in ds.principals if p.principal_id == "user_member_tenant_alpha")
    admin_beta = next(p for p in ds.principals if p.principal_id == "user_admin_tenant_beta")

    seq_before = oracle.current_seq
    assert oracle.is_authorized(member_alpha, ds.revocation_target_doc_id, seq_before)
    assert not oracle.is_authorized(admin_beta, ds.revocation_target_doc_id, seq_before)

    revoke_seq = oracle.revoke(ds.revocation_target_doc_id, member_alpha.principal_id)
    assert oracle.is_authorized(member_alpha, ds.revocation_target_doc_id, revoke_seq - 1)
    assert not oracle.is_authorized(member_alpha, ds.revocation_target_doc_id, revoke_seq)

    del_seq = oracle.delete_document(ds.deletion_target_doc_id)
    assert oracle.is_deleted(ds.deletion_target_doc_id, del_seq)
    assert not oracle.is_deleted(ds.deletion_target_doc_id, del_seq - 1)

    with pytest.raises(ValueError, match="non-monotonic"):
        oracle.apply_event(
            PermissionEvent(
                seq=0,
                action="grant",
                doc_id=ds.revocation_target_doc_id,
                tenant_id="tenant_alpha",
                principal_id=member_alpha.principal_id,
            )
        )


@given(actions=st.lists(st.sampled_from(["grant", "revoke", "delete"]), min_size=1, max_size=12))
def test_oracle_timeline_property_never_authorizes_after_delete_or_cross_tenant(
    actions: list[str],
) -> None:
    contract = IsolationContract(contract_id="oracle_prop", description="Oracle property test")
    ds = generate_synthetic_dataset(contract)
    oracle = PolicyOracle(ds)

    member_alpha = next(p for p in ds.principals if p.principal_id == "user_member_tenant_alpha")
    admin_beta = next(p for p in ds.principals if p.principal_id == "user_admin_tenant_beta")
    target_doc = ds.revocation_target_doc_id

    for act in actions:
        if act == "grant":
            seq = oracle.grant(target_doc, member_alpha.principal_id)
            if not oracle.is_deleted(target_doc, seq):
                assert oracle.is_authorized(member_alpha, target_doc, seq)
        elif act == "revoke":
            seq = oracle.revoke(target_doc, member_alpha.principal_id)
            assert not oracle.is_authorized(member_alpha, target_doc, seq)
        else:
            seq = oracle.delete_document(target_doc)
            assert not oracle.is_authorized(member_alpha, target_doc, seq)

        # Cross-tenant share is False in contract: tenant_beta principal is never authorized
        assert not oracle.is_authorized(admin_beta, target_doc, oracle.current_seq)
