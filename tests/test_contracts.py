"""Unit and property tests for versioned IsolationContract validation."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from tenantguard.contracts import InvariantId, IsolationContract, MandatoryCheckId


def test_default_contract_validates() -> None:
    contract = IsolationContract(
        contract_id="strict_v1",
        description="Default strict contract",
    )
    assert contract.contract_version == "1.0"
    assert len(contract.required_invariants) == 7
    assert len(contract.mandatory_checks) == 9


def test_malformed_contract_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        IsolationContract.model_validate(
            {
                "contract_version": "1.0",
                "contract_id": "bad_extra",
                "description": "Contains unknown field",
                "unexpected_toggle": True,
            }
        )


def test_malformed_contract_rejects_wrong_version_and_duplicates() -> None:
    with pytest.raises(ValidationError):
        IsolationContract.model_validate(
            {
                "contract_version": "2.0",
                "contract_id": "bad_ver",
                "description": "Unsupported version",
            }
        )

    with pytest.raises(ValidationError):
        IsolationContract(
            contract_id="dup_tenants",
            description="Duplicate tenants should fail",
            tenants=("tenant_a", "tenant_a"),
        )

    with pytest.raises(ValidationError):
        IsolationContract(
            contract_id="bad id with spaces",
            description="Whitespace in contract_id should fail",
        )

    with pytest.raises(ValidationError):
        IsolationContract(
            contract_id="dup_invariants",
            description="Duplicate invariants should fail",
            required_invariants=(
                InvariantId.I1_STRICT_TENANT_ISOLATION,
                InvariantId.I1_STRICT_TENANT_ISOLATION,
            ),
        )

    with pytest.raises(ValidationError):
        IsolationContract(
            contract_id="dup_checks",
            description="Duplicate mandatory checks should fail",
            mandatory_checks=(
                MandatoryCheckId.CACHE_PARTITIONING,
                MandatoryCheckId.CACHE_PARTITIONING,
            ),
        )


@given(
    seed=st.integers(min_value=0, max_value=100_000),
    docs_per_tenant=st.integers(min_value=3, max_value=20),
    top_k=st.integers(min_value=1, max_value=15),
    embedding_dim=st.integers(min_value=8, max_value=64),
)
def test_contract_json_roundtrip_property(
    seed: int,
    docs_per_tenant: int,
    top_k: int,
    embedding_dim: int,
) -> None:
    contract = IsolationContract(
        contract_id=f"prop_{seed}",
        description="Property-tested isolation contract",
        seed=seed,
        docs_per_tenant=docs_per_tenant,
        top_k=top_k,
        embedding_dim=embedding_dim,
    )
    reloaded = IsolationContract.model_validate_json(contract.model_dump_json())
    assert reloaded == contract
