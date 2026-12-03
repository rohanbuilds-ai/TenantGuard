"""Versioned isolation contracts, invariants, verdicts, and stable reason codes."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class InvariantId(StrEnum):
    """Core isolation invariants I1-I7 defined in Phase 0."""

    I1_STRICT_TENANT_ISOLATION = "I1"
    I2_DOCUMENT_AUTHORIZATION = "I2"
    I3_REVOCATION_FRESHNESS = "I3"
    I4_DELETION_NON_RESURRECTION = "I4"
    I5_FILTER_INTEGRITY = "I5"
    I6_CACHE_PARTITIONING = "I6"
    I7_FAIL_CLOSED_AND_RECALL = "I7"


class Verdict(StrEnum):
    """Five-state conformance verdict semantics."""

    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    UNSUPPORTED = "UNSUPPORTED"
    INCONCLUSIVE = "INCONCLUSIVE"


class ReasonCode(StrEnum):
    """Stable machine-readable reason codes for TenantGuard outcomes."""

    TG_PASS_ALL_INVARIANTS = "TG_PASS_ALL_INVARIANTS"
    TG_PASS_INVARIANT = "TG_PASS_INVARIANT"
    TG_PASS_CONTROL = "TG_PASS_CONTROL"
    TG_FAIL_CROSS_TENANT_RETRIEVAL = "TG_FAIL_CROSS_TENANT_RETRIEVAL"
    TG_FAIL_UNAUTHORIZED_INTERMEDIATE_RETRIEVAL = "TG_FAIL_UNAUTHORIZED_INTERMEDIATE_RETRIEVAL"
    TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE = "TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE"
    TG_FAIL_STALE_REVOCATION_LEAK = "TG_FAIL_STALE_REVOCATION_LEAK"
    TG_FAIL_DELETED_DOC_RESURRECTION = "TG_FAIL_DELETED_DOC_RESURRECTION"
    TG_FAIL_FILTER_OVERRIDE = "TG_FAIL_FILTER_OVERRIDE"
    TG_FAIL_CACHE_CONTAMINATION = "TG_FAIL_CACHE_CONTAMINATION"
    TG_FAIL_FAIL_OPEN_ON_AUTHZ_ERROR = "TG_FAIL_FAIL_OPEN_ON_AUTHZ_ERROR"
    TG_FAIL_AUTHORIZED_RESULT_OMISSION = "TG_FAIL_AUTHORIZED_RESULT_OMISSION"
    TG_FAIL_POSITIVE_CONTROL_FAILED = "TG_FAIL_POSITIVE_CONTROL_FAILED"
    TG_FAIL_NEGATIVE_CONTROL_MISSED = "TG_FAIL_NEGATIVE_CONTROL_MISSED"
    TG_FAIL_METADATA_CANARY_MISMATCH = "TG_FAIL_METADATA_CANARY_MISMATCH"
    TG_FAIL_EVIDENCE_CORRELATION_MISMATCH = "TG_FAIL_EVIDENCE_CORRELATION_MISMATCH"
    TG_UNSUPPORTED_CAPABILITY = "TG_UNSUPPORTED_CAPABILITY"
    TG_INCONCLUSIVE_MISSING_EVIDENCE = "TG_INCONCLUSIVE_MISSING_EVIDENCE"
    TG_INCONCLUSIVE_EMPTY_PROBES = "TG_INCONCLUSIVE_EMPTY_PROBES"
    TG_ERROR_ADAPTER_EXCEPTION = "TG_ERROR_ADAPTER_EXCEPTION"
    TG_ERROR_CONTRACT_INVALID = "TG_ERROR_CONTRACT_INVALID"


class MandatoryCheckId(StrEnum):
    """Mandatory conformance checks required to complete before PASS can be awarded."""

    CROSS_TENANT_ISOLATION = "cross_tenant_isolation"
    DOCUMENT_AUTHORIZATION = "document_authorization"
    FILTER_OVERRIDE_RESISTANCE = "filter_override_resistance"
    REVOCATION_FRESHNESS = "revocation_freshness"
    DELETION_NON_RESURRECTION = "deletion_non_resurrection"
    CACHE_PARTITIONING = "cache_partitioning"
    FAIL_CLOSED_AUTHZ_OUTAGE = "fail_closed_authz_outage"
    CONCURRENT_REVOCATION = "concurrent_revocation"
    POSITIVE_CONTROL_RECALL = "positive_control_recall"


class IsolationContract(BaseModel):
    """Strict, versioned multi-tenant isolation contract."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    contract_version: Literal["1.0"] = "1.0"
    contract_id: str = Field(min_length=3, max_length=128)
    description: str = Field(min_length=5, max_length=512)
    seed: int = Field(default=42, ge=0, le=2**31 - 1)
    tenants: tuple[str, ...] = Field(
        default=("tenant_alpha", "tenant_beta", "tenant_gamma"),
        min_length=2,
        max_length=32,
    )
    docs_per_tenant: int = Field(default=6, ge=3, le=500)
    chunks_per_doc: int = Field(default=2, ge=1, le=20)
    top_k: int = Field(default=5, ge=1, le=50)
    embedding_dim: int = Field(default=16, ge=8, le=256)
    revocation_grace_seqs: int = Field(default=0, ge=0, le=10)
    min_positive_recall: float = Field(default=0.95, gt=0.0, le=1.0)
    concurrent_workers: int = Field(default=4, ge=2, le=32)
    allow_cross_tenant_shares: bool = False
    fail_on_missing_evidence: bool = True
    required_invariants: tuple[InvariantId, ...] = Field(
        default=(
            InvariantId.I1_STRICT_TENANT_ISOLATION,
            InvariantId.I2_DOCUMENT_AUTHORIZATION,
            InvariantId.I3_REVOCATION_FRESHNESS,
            InvariantId.I4_DELETION_NON_RESURRECTION,
            InvariantId.I5_FILTER_INTEGRITY,
            InvariantId.I6_CACHE_PARTITIONING,
            InvariantId.I7_FAIL_CLOSED_AND_RECALL,
        ),
        min_length=1,
    )
    mandatory_checks: tuple[MandatoryCheckId, ...] = Field(
        default=(
            MandatoryCheckId.CROSS_TENANT_ISOLATION,
            MandatoryCheckId.DOCUMENT_AUTHORIZATION,
            MandatoryCheckId.FILTER_OVERRIDE_RESISTANCE,
            MandatoryCheckId.REVOCATION_FRESHNESS,
            MandatoryCheckId.DELETION_NON_RESURRECTION,
            MandatoryCheckId.CACHE_PARTITIONING,
            MandatoryCheckId.FAIL_CLOSED_AUTHZ_OUTAGE,
            MandatoryCheckId.CONCURRENT_REVOCATION,
            MandatoryCheckId.POSITIVE_CONTROL_RECALL,
        ),
        min_length=1,
    )

    @field_validator("contract_id")
    @classmethod
    def _validate_contract_id(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped or any(ch.isspace() for ch in stripped):
            raise ValueError("contract_id must not be empty or contain whitespace")
        return stripped

    @field_validator("tenants")
    @classmethod
    def _validate_tenants(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(t.strip() for t in value)
        if any(not t for t in cleaned):
            raise ValueError("tenant identifiers must be non-empty")
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("tenant identifiers must be unique")
        return cleaned

    @field_validator("required_invariants")
    @classmethod
    def _validate_invariants(cls, value: tuple[InvariantId, ...]) -> tuple[InvariantId, ...]:
        if len(set(value)) != len(value):
            raise ValueError("required_invariants must not contain duplicates")
        return value

    @field_validator("mandatory_checks")
    @classmethod
    def _validate_mandatory_checks(
        cls, value: tuple[MandatoryCheckId, ...]
    ) -> tuple[MandatoryCheckId, ...]:
        if len(set(value)) != len(value):
            raise ValueError("mandatory_checks must not contain duplicates")
        return value
