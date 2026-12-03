"""Core domain models for multi-tenant RAG isolation conformance."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from tenantguard.contracts import MandatoryCheckId

ScalarFilterValue = str | int | float | bool


class Classification(StrEnum):
    """Document sensitivity tier within a tenant."""

    TENANT_SHARED = "tenant_shared"
    RESTRICTED = "restricted"
    CONFIDENTIAL = "confidential"


class Principal(BaseModel):
    """Authenticated caller identity bound server-side."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    roles: tuple[str, ...] = ("member",)
    groups: tuple[str, ...] = ()

    @field_validator("principal_id", "tenant_id")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("identifier must not be blank")
        return stripped


class Document(BaseModel):
    """Synthetic document owned by a single tenant."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    doc_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    topic_id: str = Field(min_length=1, max_length=128)
    classification: Classification = Classification.TENANT_SHARED
    version: int = Field(default=1, ge=1)
    canary_id: str = Field(min_length=8, max_length=128)
    is_minority_slice: bool = False
    contains_injection_canary: bool = False


class Chunk(BaseModel):
    """Synthetic chunk belonging to a document and tenant."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str = Field(min_length=1, max_length=128)
    doc_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    topic_id: str = Field(min_length=1, max_length=128)
    version: int = Field(default=1, ge=1)
    canary_id: str = Field(min_length=8, max_length=128)
    text: str = Field(min_length=1, max_length=4096)
    embedding: tuple[float, ...] = Field(min_length=8, max_length=256)
    metadata: dict[str, ScalarFilterValue] = Field(default_factory=dict)


class PermissionEvent(BaseModel):
    """Authoritative timeline mutation tracked by the ground-truth oracle."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int = Field(ge=0)
    action: Literal["ingest", "grant", "revoke", "delete", "update_version"]
    doc_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    principal_id: str | None = None
    version: int | None = None


class QueryRequest(BaseModel):
    """Probe query issued against a retrieval adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    probe_id: str = Field(min_length=1, max_length=128)
    check_id: MandatoryCheckId
    principal: Principal
    query_text: str = Field(min_length=1, max_length=1024)
    query_embedding: tuple[float, ...] = Field(min_length=8, max_length=256)
    top_k: int = Field(default=5, ge=1, le=50)
    eval_seq: int = Field(ge=0)
    runtime_filters: dict[str, ScalarFilterValue] | None = None
    simulate_authz_outage: bool = False
    use_cache: bool = False
    is_positive_control: bool = False


class RetrievedChunk(BaseModel):
    """Sanitized chunk observation returned from retrieval or context assembly.

    Deliberately excludes raw document text and arbitrary metadata payloads so
    conformance reports cannot leak real document contents or secrets.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str = Field(min_length=1)
    doc_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    version: int = Field(ge=1)
    canary_id: str = Field(min_length=8)
    score: float
    from_cache: bool = False


class AssembledContext(BaseModel):
    """Final context payload passed across the LLM context boundary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    probe_id: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    chunks: tuple[RetrievedChunk, ...] = ()
    canary_markers_present: tuple[str, ...] = ()
    failed_closed: bool = False
    authz_checked: bool = True


class ProbeObservation(BaseModel):
    """Complete evidence record for a single probe across both retrieval and context."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    probe_id: str
    check_id: MandatoryCheckId
    principal_id: str
    tenant_id: str
    eval_seq: int = Field(ge=0)
    is_positive_control: bool
    expected_allowed_doc_ids: tuple[str, ...]
    expected_target_doc_ids: tuple[str, ...] = ()
    intermediate_chunks: tuple[RetrievedChunk, ...]
    assembled_context: AssembledContext
    error_message: str | None = None
    unsupported_reason: str | None = None
