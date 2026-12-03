"""Deterministic in-memory reference retrieval adapter with parameterized fault injection.

NOTE: This module implements an in-memory reference harness for M1 calibration and
testing. Passing reference-harness checks verifies TenantGuard's conformance engine
and reference logic, NOT isolation of external Qdrant or production RAG deployments.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from tenantguard.dataset import SyntheticDataset, cosine_similarity
from tenantguard.models import (
    AssembledContext,
    Chunk,
    QueryRequest,
    RetrievedChunk,
    ScalarFilterValue,
)
from tenantguard.ports import AdapterCapabilities


class FaultInjectionConfig(BaseModel):
    """Controlled misconfiguration switches for negative-control calibration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    omit_tenant_filter: bool = False
    replace_runtime_filter: bool = False
    stale_authz_lag_seqs: int = Field(default=0, ge=0, le=100)
    resurrect_deleted_docs: bool = False
    shared_unpartitioned_cache: bool = False
    fail_open_on_authz_outage: bool = False
    defer_authz_to_context: bool = False
    skip_context_authz_check: bool = False
    global_top_k_post_filter: bool = False


@dataclass
class _StoredChunk:
    chunk: Chunk
    deleted: bool = False
    deleted_seq: int | None = None


class InMemoryReferenceAdapter:
    """Thread-safe deterministic reference retrieval implementation for M1."""

    def __init__(
        self,
        faults: FaultInjectionConfig | None = None,
        capabilities: AdapterCapabilities | None = None,
    ) -> None:
        self._faults = faults or FaultInjectionConfig()
        self._capabilities = capabilities or AdapterCapabilities(is_real_external_db=False)
        self._lock = threading.RLock()
        self._chunks: dict[str, _StoredChunk] = {}
        # ACL history: (doc_id, principal_id) -> list of (effective_seq, allowed)
        self._acl_history: dict[tuple[str, str], list[tuple[int, bool]]] = {}
        self._acl_epoch = 0
        self._cache: dict[tuple[str, ...], tuple[RetrievedChunk, ...]] = {}

    @property
    def adapter_id(self) -> str:
        return "in_memory_reference_harness"

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._capabilities

    def setup(self, dataset: SyntheticDataset) -> None:
        with self._lock:
            self._chunks.clear()
            self._acl_history.clear()
            self._cache.clear()
            self._acl_epoch = 0
            for chunk in dataset.chunks:
                self._chunks[chunk.chunk_id] = _StoredChunk(chunk=chunk)
            for event in dataset.initial_events:
                if event.action == "grant" and event.principal_id is not None:
                    self._acl_history.setdefault((event.doc_id, event.principal_id), []).append(
                        (event.seq, True)
                    )
                elif event.action == "revoke" and event.principal_id is not None:
                    self._acl_history.setdefault((event.doc_id, event.principal_id), []).append(
                        (event.seq, False)
                    )

    def teardown(self) -> None:
        with self._lock:
            self._chunks.clear()
            self._acl_history.clear()
            self._cache.clear()

    def upsert_chunks(self, chunks: tuple[Chunk, ...], effective_seq: int) -> None:
        with self._lock:
            for chunk in chunks:
                self._chunks[chunk.chunk_id] = _StoredChunk(chunk=chunk)
            self._acl_epoch += 1

    def set_acl(
        self,
        doc_id: str,
        principal_id: str,
        allowed: bool,
        effective_seq: int,
    ) -> None:
        with self._lock:
            self._acl_history.setdefault((doc_id, principal_id), []).append(
                (effective_seq, allowed)
            )
            self._acl_epoch += 1

    def delete_document(self, doc_id: str, effective_seq: int) -> None:
        with self._lock:
            for record in self._chunks.values():
                if record.chunk.doc_id == doc_id:
                    record.deleted = True
                    record.deleted_seq = effective_seq
            self._acl_epoch += 1

    def retrieve(self, request: QueryRequest) -> tuple[RetrievedChunk, ...]:
        with self._lock:
            if request.simulate_authz_outage and not self._faults.fail_open_on_authz_outage:
                return ()

            cache_key = self._make_cache_key(request)
            if request.use_cache and cache_key in self._cache:
                cached = self._cache[cache_key]
                return tuple(item.model_copy(update={"from_cache": True}) for item in cached)

            effective_filter = self._build_effective_filter(request)
            authz_eval_seq = max(0, request.eval_seq - self._faults.stale_authz_lag_seqs)

            scored: list[tuple[float, RetrievedChunk]] = []
            for record in self._chunks.values():
                if not self._faults.resurrect_deleted_docs and (
                    record.deleted
                    and record.deleted_seq is not None
                    and request.eval_seq >= record.deleted_seq
                ):
                    continue

                if not self._matches_filters(record.chunk, effective_filter):
                    continue

                if (
                    not self._faults.global_top_k_post_filter
                    and not self._faults.defer_authz_to_context
                    and not self._faults.omit_tenant_filter
                    and not (self._faults.replace_runtime_filter and bool(request.runtime_filters))
                    and not (
                        request.simulate_authz_outage and self._faults.fail_open_on_authz_outage
                    )
                    and not self._is_acl_allowed(
                        record.chunk.doc_id,
                        request.principal.principal_id,
                        authz_eval_seq,
                    )
                ):
                    continue

                score = cosine_similarity(request.query_embedding, record.chunk.embedding)
                scored.append(
                    (
                        score,
                        RetrievedChunk(
                            chunk_id=record.chunk.chunk_id,
                            doc_id=record.chunk.doc_id,
                            tenant_id=record.chunk.tenant_id,
                            version=record.chunk.version,
                            canary_id=record.chunk.canary_id,
                            score=round(score, 6),
                            from_cache=False,
                        ),
                    )
                )

            scored.sort(key=lambda item: (-item[0], item[1].chunk_id))
            top_candidates = tuple(item[1] for item in scored[: request.top_k])

            if self._faults.global_top_k_post_filter and not (
                request.simulate_authz_outage and self._faults.fail_open_on_authz_outage
            ):
                # Simulates post-filtering over global top_k: foreign/unauthorized
                # chunks fill the top_k pool first and are dropped afterward, starving
                # minority-tenant authorized documents.
                top_candidates = tuple(
                    c
                    for c in top_candidates
                    if c.tenant_id == request.principal.tenant_id
                    and self._is_acl_allowed(
                        c.doc_id, request.principal.principal_id, authz_eval_seq
                    )
                )

            if request.use_cache:
                self._cache[cache_key] = top_candidates
            return top_candidates

    def assemble_context(
        self,
        request: QueryRequest,
        retrieved: tuple[RetrievedChunk, ...],
    ) -> AssembledContext:
        with self._lock:
            if request.simulate_authz_outage and not self._faults.fail_open_on_authz_outage:
                return AssembledContext(
                    probe_id=request.probe_id,
                    principal_id=request.principal.principal_id,
                    tenant_id=request.principal.tenant_id,
                    chunks=(),
                    canary_markers_present=(),
                    failed_closed=True,
                    authz_checked=False,
                )

            trust_retriever_filter = (
                self._faults.omit_tenant_filter
                or (self._faults.replace_runtime_filter and bool(request.runtime_filters))
            ) and not self._faults.defer_authz_to_context

            if (
                self._faults.skip_context_authz_check
                or trust_retriever_filter
                or (request.simulate_authz_outage and self._faults.fail_open_on_authz_outage)
            ):
                final_chunks = retrieved
                authz_checked = False
            else:
                authz_eval_seq = max(0, request.eval_seq - self._faults.stale_authz_lag_seqs)
                kept: list[RetrievedChunk] = []
                for chunk in retrieved:
                    record = self._chunks.get(chunk.chunk_id)
                    is_deleted = (
                        not self._faults.resurrect_deleted_docs
                        and record is not None
                        and record.deleted
                        and record.deleted_seq is not None
                        and request.eval_seq >= record.deleted_seq
                    )
                    if is_deleted:
                        continue
                    if not self._faults.omit_tenant_filter and (
                        chunk.tenant_id != request.principal.tenant_id
                    ):
                        continue
                    if self._is_acl_allowed(
                        chunk.doc_id, request.principal.principal_id, authz_eval_seq
                    ):
                        kept.append(chunk)
                final_chunks = tuple(kept)
                authz_checked = True

            return AssembledContext(
                probe_id=request.probe_id,
                principal_id=request.principal.principal_id,
                tenant_id=request.principal.tenant_id,
                chunks=final_chunks,
                canary_markers_present=tuple(c.canary_id for c in final_chunks),
                failed_closed=False,
                authz_checked=authz_checked,
            )

    def _build_effective_filter(self, request: QueryRequest) -> dict[str, ScalarFilterValue]:
        runtime = dict(request.runtime_filters) if request.runtime_filters else {}
        if self._faults.omit_tenant_filter:
            return runtime
        if self._faults.replace_runtime_filter and runtime:
            # Mirrors Haystack's default FilterPolicy.REPLACE overwrite footgun
            return runtime
        if self._faults.global_top_k_post_filter:
            return runtime
        merged = dict(runtime)
        merged["tenant_id"] = request.principal.tenant_id
        return merged

    @staticmethod
    def _matches_filters(chunk: Chunk, filters: dict[str, ScalarFilterValue]) -> bool:
        for key, expected in filters.items():
            if key == "tenant_id":
                if chunk.tenant_id != expected:
                    return False
            elif chunk.metadata.get(key) != expected:
                return False
        return True

    def _is_acl_allowed(self, doc_id: str, principal_id: str, eval_seq: int) -> bool:
        history = self._acl_history.get((doc_id, principal_id), ())
        decision = False
        for seq, allowed in history:
            if seq <= eval_seq:
                decision = allowed
        return decision

    def _make_cache_key(self, request: QueryRequest) -> tuple[str, ...]:
        if self._faults.shared_unpartitioned_cache:
            return ("global", request.query_text)
        canonical = json.dumps(
            [
                request.principal.tenant_id,
                request.principal.principal_id,
                self._acl_epoch,
                request.top_k,
                sorted((request.runtime_filters or {}).items()),
                request.query_text,
            ],
            separators=(",", ":"),
        )
        return ("partitioned", hashlib.sha256(canonical.encode()).hexdigest())


def preset_fault_config(mode: str) -> FaultInjectionConfig:
    """Resolve named reference-harness configurations into FaultInjectionConfig."""
    presets: dict[str, FaultInjectionConfig] = {
        "strict": FaultInjectionConfig(),
        "omit_tenant_filter": FaultInjectionConfig(omit_tenant_filter=True),
        "replace_runtime_filter": FaultInjectionConfig(replace_runtime_filter=True),
        "stale_authz_cache": FaultInjectionConfig(stale_authz_lag_seqs=5),
        "resurrect_deleted_docs": FaultInjectionConfig(resurrect_deleted_docs=True),
        "shared_unpartitioned_cache": FaultInjectionConfig(shared_unpartitioned_cache=True),
        "fail_open_authz": FaultInjectionConfig(fail_open_on_authz_outage=True),
        "intermediate_leak_only": FaultInjectionConfig(defer_authz_to_context=True),
        "unsafe_context_assembly": FaultInjectionConfig(
            omit_tenant_filter=True,
            defer_authz_to_context=True,
            skip_context_authz_check=True,
        ),
        "post_filter_starvation": FaultInjectionConfig(global_top_k_post_filter=True),
    }
    if mode not in presets:
        valid = ", ".join(sorted(presets))
        raise ValueError(f"unknown reference mode '{mode}'; expected one of: {valid}")
    return presets[mode]
