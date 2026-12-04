"""Typed adapter interfaces and fail-closed M2 integration ports."""

from __future__ import annotations

import re
from typing import Protocol, runtime_checkable
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tenantguard.dataset import SyntheticDataset
from tenantguard.models import (
    AssembledContext,
    Chunk,
    QueryRequest,
    RetrievedChunk,
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CREDENTIAL_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/?#\s'\"]+)@")
_CREDENTIAL_SLASH_URL_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)"
    r"(?!(?:[a-zA-Z0-9.-]*\.[a-zA-Z0-9.-]+|localhost|\[[0-9a-fA-F:]+\]):\d+/)"
    r"([^\s'\",}]+?:[^\s'\",}]+?)@"
    r"(?=(?:[a-zA-Z0-9.-]*\.[a-zA-Z0-9.-]+|localhost|\[[0-9a-fA-F:]+\])(?::\d+)?(?:/|\?|#|\s|['\",}]|$))"
)


def redact_url_credentials(text: str) -> str:
    """Mask embedded user:password@ credentials in URLs before logging or reporting."""
    masked = _CREDENTIAL_SLASH_URL_RE.sub(r"\1***@", text)
    return _CREDENTIAL_URL_RE.sub(r"\1***@", masked)


def validate_endpoint_url(
    url: str,
    *,
    allowed_schemes: tuple[str, ...],
    allow_remote: bool,
) -> str:
    """Validate URL scheme and enforce loopback-only target restriction by default."""
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f"unsupported URL scheme '{parsed.scheme}'; expected {allowed_schemes}")
    if not parsed.hostname:
        raise ValueError("endpoint URL must include a hostname")
    host = parsed.hostname.lower()
    if not allow_remote and host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"non-loopback endpoint '{host}' rejected by default; "
            "set allow_remote_endpoints=True explicitly to override"
        )
    return url.strip()


class UnsupportedCapabilityError(RuntimeError):
    """Raised when an adapter lacks a required capability or M2 backend."""


class AdapterCapabilities(BaseModel):
    """Explicit capability matrix declared by a retrieval adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    supports_runtime_filters: bool = True
    supports_cache_probe: bool = True
    supports_context_assembly: bool = True
    supports_concurrent_mutations: bool = True
    supports_revocation_sync: bool = True
    supports_deletion: bool = True
    is_real_external_db: bool = False


@runtime_checkable
class RetrievalAdapter(Protocol):
    """Unified interface for reference harnesses and M2 production adapters."""

    @property
    def adapter_id(self) -> str:
        """Stable identifier for reporting (never used to hardcode verdicts)."""
        ...

    @property
    def capabilities(self) -> AdapterCapabilities:
        """Capabilities supported by this adapter."""
        ...

    def setup(self, dataset: SyntheticDataset) -> None:
        """Initialize adapter state with synthetic fixture chunks and initial ACLs."""
        ...

    def teardown(self) -> None:
        """Release adapter resources cleanly."""
        ...

    def upsert_chunks(self, chunks: tuple[Chunk, ...], effective_seq: int) -> None:
        """Insert or update chunks at effective_seq."""
        ...

    def set_acl(
        self,
        doc_id: str,
        principal_id: str,
        allowed: bool,
        effective_seq: int,
    ) -> None:
        """Grant or revoke principal_id permission on doc_id at effective_seq."""
        ...

    def delete_document(self, doc_id: str, effective_seq: int) -> None:
        """Delete doc_id at effective_seq."""
        ...

    def retrieve(self, request: QueryRequest) -> tuple[RetrievedChunk, ...]:
        """Execute intermediate retrieval step for request."""
        ...

    def assemble_context(
        self,
        request: QueryRequest,
        retrieved: tuple[RetrievedChunk, ...],
    ) -> AssembledContext:
        """Assemble final LLM context from intermediate retrieved chunks."""
        ...


# --- M2 Integration Port Contracts (implemented in M2, fail-closed in M1) ---


class QdrantPortConfig(BaseModel):
    """Configuration contract for the M2 Qdrant adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    url: str = Field(default="http://127.0.0.1:6333", min_length=1)
    collection_name: str = Field(default="tenantguard_chunks", min_length=1)
    use_is_tenant_index: bool = True
    wait_on_write: bool = True
    prefer_grpc: bool = False
    allow_remote_endpoints: bool = False

    @model_validator(mode="after")
    def _validate_url(self) -> QdrantPortConfig:
        validate_endpoint_url(
            self.url,
            allowed_schemes=("http", "https"),
            allow_remote=self.allow_remote_endpoints,
        )
        return self


class OpenFGAPortConfig(BaseModel):
    """Configuration contract for the M2 OpenFGA authorization port."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    api_url: str = Field(default="http://127.0.0.1:8080", min_length=1)
    store_id: str = Field(default="tenantguard_store", min_length=1)
    authorization_model_id: str | None = None
    fail_closed_timeout_ms: int = Field(default=500, ge=10, le=30_000)
    allow_remote_endpoints: bool = False

    @model_validator(mode="after")
    def _validate_url(self) -> OpenFGAPortConfig:
        validate_endpoint_url(
            self.api_url,
            allowed_schemes=("http", "https"),
            allow_remote=self.allow_remote_endpoints,
        )
        return self


class CachePortConfig(BaseModel):
    """Configuration contract for the M2 retrieval/semantic cache port."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    backend: str = Field(default="redis", min_length=1)
    url: str = Field(default="redis://127.0.0.1:6379/0", min_length=1)
    partition_by_tenant: bool = True
    partition_by_principal: bool = True
    allow_remote_endpoints: bool = False

    @model_validator(mode="after")
    def _validate_url(self) -> CachePortConfig:
        validate_endpoint_url(
            self.url,
            allowed_schemes=("redis", "rediss"),
            allow_remote=self.allow_remote_endpoints,
        )
        return self


@runtime_checkable
class OpenFGAAuthorizationPort(Protocol):
    """M2 authorization engine port."""

    def write_tuple(self, user: str, relation: str, obj: str) -> None: ...

    def delete_tuple(self, user: str, relation: str, obj: str) -> None: ...

    def list_allowed_objects(self, user: str, relation: str, obj_type: str) -> tuple[str, ...]: ...


@runtime_checkable
class RetrievalCachePort(Protocol):
    """M2 retrieval cache port."""

    def get(
        self, tenant_id: str, principal_id: str, query_key: str
    ) -> tuple[RetrievedChunk, ...] | None: ...

    def put(
        self,
        tenant_id: str,
        principal_id: str,
        query_key: str,
        chunks: tuple[RetrievedChunk, ...],
    ) -> None: ...

    def invalidate_document(self, doc_id: str) -> None: ...


class UnimplementedQdrantAdapter:
    """Fail-closed M1 stub for M2 Qdrant integration."""

    def __init__(self, config: QdrantPortConfig | None = None) -> None:
        self._config = config or QdrantPortConfig()

    @property
    def adapter_id(self) -> str:
        return f"qdrant_stub:{self._config.collection_name}"

    @property
    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            supports_runtime_filters=False,
            supports_cache_probe=False,
            supports_context_assembly=False,
            supports_concurrent_mutations=False,
            supports_revocation_sync=False,
            supports_deletion=False,
            is_real_external_db=True,
        )

    def setup(self, dataset: SyntheticDataset) -> None:
        raise UnsupportedCapabilityError("Qdrant adapter integration is scheduled for M2")

    def teardown(self) -> None:
        return None

    def upsert_chunks(self, chunks: tuple[Chunk, ...], effective_seq: int) -> None:
        raise UnsupportedCapabilityError("Qdrant adapter integration is scheduled for M2")

    def set_acl(self, doc_id: str, principal_id: str, allowed: bool, effective_seq: int) -> None:
        raise UnsupportedCapabilityError("Qdrant adapter integration is scheduled for M2")

    def delete_document(self, doc_id: str, effective_seq: int) -> None:
        raise UnsupportedCapabilityError("Qdrant adapter integration is scheduled for M2")

    def retrieve(self, request: QueryRequest) -> tuple[RetrievedChunk, ...]:
        raise UnsupportedCapabilityError("Qdrant adapter integration is scheduled for M2")

    def assemble_context(
        self, request: QueryRequest, retrieved: tuple[RetrievedChunk, ...]
    ) -> AssembledContext:
        raise UnsupportedCapabilityError("Qdrant adapter integration is scheduled for M2")


class UnimplementedOpenFGAAdapter:
    """Fail-closed M1 stub for M2 OpenFGA authorization integration."""

    def __init__(self, config: OpenFGAPortConfig | None = None) -> None:
        self._config = config or OpenFGAPortConfig()

    def write_tuple(self, user: str, relation: str, obj: str) -> None:
        raise UnsupportedCapabilityError("OpenFGA port integration is scheduled for M2")

    def delete_tuple(self, user: str, relation: str, obj: str) -> None:
        raise UnsupportedCapabilityError("OpenFGA port integration is scheduled for M2")

    def list_allowed_objects(self, user: str, relation: str, obj_type: str) -> tuple[str, ...]:
        raise UnsupportedCapabilityError("OpenFGA port integration is scheduled for M2")


class UnimplementedCacheAdapter:
    """Fail-closed M1 stub for M2 Redis/retrieval cache integration."""

    def __init__(self, config: CachePortConfig | None = None) -> None:
        self._config = config or CachePortConfig()

    def get(
        self, tenant_id: str, principal_id: str, query_key: str
    ) -> tuple[RetrievedChunk, ...] | None:
        raise UnsupportedCapabilityError("Retrieval cache port integration is scheduled for M2")

    def put(
        self,
        tenant_id: str,
        principal_id: str,
        query_key: str,
        chunks: tuple[RetrievedChunk, ...],
    ) -> None:
        raise UnsupportedCapabilityError("Retrieval cache port integration is scheduled for M2")

    def invalidate_document(self, doc_id: str) -> None:
        raise UnsupportedCapabilityError("Retrieval cache port integration is scheduled for M2")
