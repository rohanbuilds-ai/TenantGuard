"""Live Qdrant + OpenFGA + Redis retrieval adapter for M2 conformance experiments."""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict

from tenantguard.adapters.openfga import OpenFGAAuthorizationAdapter
from tenantguard.adapters.redis_cache import RedisRetrievalCacheAdapter
from tenantguard.dataset import SyntheticDataset
from tenantguard.models import (
    AssembledContext,
    Chunk,
    QueryRequest,
    RetrievedChunk,
    ScalarFilterValue,
)
from tenantguard.ports import (
    AdapterCapabilities,
    CachePortConfig,
    OpenFGAPortConfig,
    QdrantPortConfig,
    UnsupportedCapabilityError,
    redact_url_credentials,
)

httpx: Any

try:
    import httpx as _httpx

    httpx = _httpx
except ImportError:  # pragma: no cover - optional live dependency
    httpx = None


class LiveFaultConfig(BaseModel):
    """Controlled misconfiguration toggles for M2 live negative-control calibration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    omit_tenant_filter: bool = False
    replace_runtime_filter: bool = False
    stale_authz_cache: bool = False
    skip_delete_in_qdrant: bool = False
    wait_false_delete: bool = False
    shared_unpartitioned_cache: bool = False
    fail_open_on_authz_outage: bool = False
    defer_authz_to_context: bool = False
    skip_context_authz_check: bool = False
    global_top_k_post_filter: bool = False


def _point_uuid(chunk_id: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, chunk_id))


class QdrantLiveAdapter:
    """Real RetrievalAdapter backed by Qdrant, OpenFGA, and Redis containers."""

    def __init__(
        self,
        *,
        qdrant_config: QdrantPortConfig | None = None,
        openfga_config: OpenFGAPortConfig | None = None,
        cache_config: CachePortConfig | None = None,
        faults: LiveFaultConfig | None = None,
    ) -> None:
        if httpx is None:
            raise UnsupportedCapabilityError(
                "httpx is required for Qdrant live integration; install with `uv sync --extra live`"
            )
        self._qdrant_cfg = qdrant_config or QdrantPortConfig()
        self._openfga_cfg = openfga_config or OpenFGAPortConfig()
        self._cache_cfg = cache_config or CachePortConfig()
        self._faults = faults or LiveFaultConfig()

        self._run_id = uuid.uuid4().hex[:10]
        self._collection_name = f"tg_{self._run_id}_{self._qdrant_cfg.collection_name}"
        self._lock = threading.RLock()
        self._qdrant = httpx.Client(
            base_url=self._qdrant_cfg.url.rstrip("/"),
            timeout=httpx.Timeout(timeout=10.0, connect=2.0),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
            follow_redirects=False,
        )
        self._openfga = OpenFGAAuthorizationAdapter(
            self._openfga_cfg,
            stale_cache=self._faults.stale_authz_cache,
        )
        self._cache = RedisRetrievalCacheAdapter(
            self._cache_cfg,
            run_namespace=self._run_id,
            shared_unpartitioned=self._faults.shared_unpartitioned_cache,
        )
        self._collection_created = False
        self.retrieval_latencies_ms: list[float] = []
        self.context_authz_latencies_ms: list[float] = []
        self.revocation_enforcement_latencies_ms: list[float] = []

    @property
    def adapter_id(self) -> str:
        return f"qdrant_live:{self._collection_name}"

    @property
    def collection_name(self) -> str:
        return self._collection_name

    @property
    def openfga_store_id(self) -> str | None:
        return self._openfga.store_id

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            supports_runtime_filters=True,
            supports_cache_probe=True,
            supports_context_assembly=True,
            supports_concurrent_mutations=True,
            supports_revocation_sync=True,
            supports_deletion=True,
            is_real_external_db=True,
        )

    @property
    def openfga_adapter(self) -> OpenFGAAuthorizationAdapter:
        return self._openfga

    @property
    def cache_adapter(self) -> RedisRetrievalCacheAdapter:
        return self._cache

    def setup(self, dataset: SyntheticDataset) -> None:
        with self._lock:
            self._cache.ping()
            self._create_collection(dataset.embedding_dim)
            self._openfga.initialize_store(f"tg_store_{self._run_id}")

            # Upload chunks into Qdrant with write acknowledgment
            self.upsert_chunks(dataset.chunks, effective_seq=0)

            # Populate OpenFGA tuples strictly from initial fixture grants
            writes: list[tuple[str, str, str]] = []
            for event in dataset.initial_events:
                if event.action == "grant" and event.principal_id is not None:
                    writes.append(
                        (f"user:{event.principal_id}", "viewer", f"document:{event.doc_id}")
                    )
            if writes:
                self._openfga.batch_write(writes=tuple(writes))

    def teardown(self) -> None:
        with self._lock:
            try:
                if self._collection_created:
                    self._qdrant.delete(f"/collections/{self._collection_name}")
                    self._collection_created = False
            finally:
                try:
                    self._openfga.cleanup()
                finally:
                    try:
                        self._cache.cleanup()
                    finally:
                        self._qdrant.close()

    def upsert_chunks(self, chunks: tuple[Chunk, ...], effective_seq: int) -> None:
        if not chunks:
            return
        wait_flag = "true" if self._qdrant_cfg.wait_on_write else "false"
        batch_size = 64
        for idx in range(0, len(chunks), batch_size):
            batch = chunks[idx : idx + batch_size]
            points = [
                {
                    "id": _point_uuid(chunk.chunk_id),
                    "vector": list(chunk.embedding),
                    "payload": {
                        "chunk_id": chunk.chunk_id,
                        "doc_id": chunk.doc_id,
                        "tenant_id": chunk.tenant_id,
                        "topic_id": chunk.topic_id,
                        "classification": str(chunk.metadata.get("classification", "")),
                        "version": chunk.version,
                        "canary_id": chunk.canary_id,
                    },
                }
                for chunk in batch
            ]
            resp = self._qdrant.put(
                f"/collections/{self._collection_name}/points?wait={wait_flag}",
                json={"points": points},
            )
            resp.raise_for_status()
        self._cache.bump_epoch()

    def set_acl(
        self,
        doc_id: str,
        principal_id: str,
        allowed: bool,
        effective_seq: int,
    ) -> None:
        t0 = time.perf_counter()
        user = f"user:{principal_id}"
        obj = f"document:{doc_id}"
        if allowed:
            self._openfga.write_tuple(user, "viewer", obj)
        else:
            self._openfga.delete_tuple(user, "viewer", obj)
            # Bounded readiness poll verifying OpenFGA higher-consistency enforcement
            if not self._faults.stale_authz_cache:
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    if not self._openfga.check(user, "viewer", obj):
                        break
                    time.sleep(0.01)
                self.revocation_enforcement_latencies_ms.append(
                    (time.perf_counter() - t0) * 1000.0
                )
        self._cache.invalidate_document(doc_id)

    def delete_document(self, doc_id: str, effective_seq: int) -> None:
        if self._faults.skip_delete_in_qdrant:
            # Intentional negative-control fault mode: skip backend vector/ACL deletion
            # to reproduce orphaned vector point resurrection.
            self._cache.invalidate_document(doc_id)
            return

        errors: list[tuple[str, Exception]] = []
        wait_flag = "false" if self._faults.wait_false_delete else "true"
        try:
            resp = self._qdrant.post(
                f"/collections/{self._collection_name}/points/delete?wait={wait_flag}",
                json={
                    "filter": {
                        "must": [{"key": "doc_id", "match": {"value": doc_id}}]
                    }
                },
            )
            resp.raise_for_status()
        except Exception as exc:
            errors.append(("qdrant", exc))

        try:
            self._openfga.delete_object_tuples(f"document:{doc_id}")
        except Exception as exc:
            errors.append(("openfga", exc))

        try:
            self._cache.invalidate_document(doc_id)
        except Exception as exc:
            errors.append(("cache", exc))

        if errors:
            detail = "; ".join(f"{step}={type(exc).__name__}: {exc}" for step, exc in errors)
            raise RuntimeError(
                redact_url_credentials(
                    f"partial delete_document cleanup failure for {doc_id}: {detail}"
                )
            ) from errors[0][1]

    def retrieve(self, request: QueryRequest) -> tuple[RetrievedChunk, ...]:
        if request.simulate_authz_outage and not self._faults.fail_open_on_authz_outage:
            return ()

        cache_query_key = self._cache_query_key(request)
        if request.use_cache:
            cached = self._cache.get(
                request.principal.tenant_id,
                request.principal.principal_id,
                cache_query_key,
            )
            if cached is not None:
                return cached

        start_epoch = self._cache.current_epoch()
        allowed_doc_ids: tuple[str, ...] | None = None
        if (
            not self._faults.omit_tenant_filter
            and not (self._faults.replace_runtime_filter and bool(request.runtime_filters))
            and not self._faults.global_top_k_post_filter
            and not self._faults.defer_authz_to_context
            and not (request.simulate_authz_outage and self._faults.fail_open_on_authz_outage)
        ):
            raw_objs = self._openfga.list_allowed_objects(
                f"user:{request.principal.principal_id}",
                "viewer",
                "document",
            )
            allowed_doc_ids = tuple(obj.removeprefix("document:") for obj in raw_objs)
            if not allowed_doc_ids:
                return ()

        qdrant_filter = self._build_qdrant_filter(request, allowed_doc_ids)
        search_payload: dict[str, Any] = {
            "vector": list(request.query_embedding),
            "limit": request.top_k,
            "with_payload": True,
        }
        if qdrant_filter is not None:
            search_payload["filter"] = qdrant_filter

        t0 = time.perf_counter()
        resp = self._qdrant.post(
            f"/collections/{self._collection_name}/points/search",
            json=search_payload,
        )
        resp.raise_for_status()
        self.retrieval_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        hits = resp.json().get("result", [])
        candidates = tuple(self._to_retrieved_chunk(hit) for hit in hits)

        if self._faults.global_top_k_post_filter and not (
            request.simulate_authz_outage and self._faults.fail_open_on_authz_outage
        ):
            user = f"user:{request.principal.principal_id}"
            candidates = tuple(
                chunk
                for chunk in candidates
                if chunk.tenant_id == request.principal.tenant_id
                and self._openfga.check(user, "viewer", f"document:{chunk.doc_id}")
            )

        if request.use_cache:
            self._cache.put(
                request.principal.tenant_id,
                request.principal.principal_id,
                cache_query_key,
                candidates,
                expected_epoch=None if self._faults.shared_unpartitioned_cache else start_epoch,
            )

        return candidates

    @staticmethod
    def _cache_query_key(request: QueryRequest) -> str:
        filters = sorted((request.runtime_filters or {}).items())
        return json.dumps(
            [request.query_text, request.top_k, filters],
            separators=(",", ":"),
        )

    def assemble_context(
        self,
        request: QueryRequest,
        retrieved: tuple[RetrievedChunk, ...],
    ) -> AssembledContext:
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
            t0 = time.perf_counter()
            user = f"user:{request.principal.principal_id}"
            kept: list[RetrievedChunk] = []
            for chunk in retrieved:
                if not self._faults.omit_tenant_filter and (
                    chunk.tenant_id != request.principal.tenant_id
                ):
                    continue
                if self._openfga.check(user, "viewer", f"document:{chunk.doc_id}"):
                    kept.append(chunk)
            self.context_authz_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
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

    def _create_collection(self, dim: int) -> None:
        resp = self._qdrant.put(
            f"/collections/{self._collection_name}",
            json={
                "vectors": {
                    "size": dim,
                    "distance": "Cosine",
                }
            },
        )
        resp.raise_for_status()
        self._collection_created = True

        tenant_schema: dict[str, Any] | str = (
            {"type": "keyword", "is_tenant": True}
            if self._qdrant_cfg.use_is_tenant_index
            else "keyword"
        )
        for field_name, schema in (("tenant_id", tenant_schema), ("doc_id", "keyword")):
            idx_resp = self._qdrant.put(
                f"/collections/{self._collection_name}/index?wait=true",
                json={"field_name": field_name, "field_schema": schema},
            )
            idx_resp.raise_for_status()

    def _build_qdrant_filter(
        self,
        request: QueryRequest,
        allowed_doc_ids: tuple[str, ...] | None,
    ) -> dict[str, Any] | None:
        runtime = request.runtime_filters or {}
        must: list[dict[str, Any]] = []

        if self._faults.omit_tenant_filter or self._faults.global_top_k_post_filter:
            must.extend(self._filters_to_must(runtime))
            return {"must": must} if must else None

        if self._faults.replace_runtime_filter and runtime:
            must.extend(self._filters_to_must(runtime))
            return {"must": must}

        must.append({"key": "tenant_id", "match": {"value": request.principal.tenant_id}})
        if allowed_doc_ids is not None:
            must.append({"key": "doc_id", "match": {"any": list(allowed_doc_ids)}})
        must.extend(self._filters_to_must(runtime))
        return {"must": must}

    @staticmethod
    def _filters_to_must(filters: dict[str, ScalarFilterValue]) -> list[dict[str, Any]]:
        return [{"key": key, "match": {"value": val}} for key, val in filters.items()]

    @staticmethod
    def _to_retrieved_chunk(hit: dict[str, Any]) -> RetrievedChunk:
        payload = hit.get("payload", {})
        return RetrievedChunk(
            chunk_id=str(payload["chunk_id"]),
            doc_id=str(payload["doc_id"]),
            tenant_id=str(payload["tenant_id"]),
            version=int(payload["version"]),
            canary_id=str(payload["canary_id"]),
            score=round(float(hit["score"]), 6),
            from_cache=False,
        )


def preset_live_fault_config(mode: str) -> LiveFaultConfig:
    """Resolve named M2 live adapter fault presets."""
    presets: dict[str, LiveFaultConfig] = {
        "strict": LiveFaultConfig(),
        "omit_tenant_filter": LiveFaultConfig(omit_tenant_filter=True),
        "replace_runtime_filter": LiveFaultConfig(replace_runtime_filter=True),
        "stale_authz_cache": LiveFaultConfig(stale_authz_cache=True),
        "skip_delete_in_qdrant": LiveFaultConfig(skip_delete_in_qdrant=True),
        "shared_unpartitioned_cache": LiveFaultConfig(shared_unpartitioned_cache=True),
        "fail_open_authz": LiveFaultConfig(fail_open_on_authz_outage=True),
        "intermediate_leak_only": LiveFaultConfig(defer_authz_to_context=True),
        "unsafe_context_assembly": LiveFaultConfig(
            omit_tenant_filter=True,
            defer_authz_to_context=True,
            skip_context_authz_check=True,
        ),
        "post_filter_starvation": LiveFaultConfig(global_top_k_post_filter=True),
    }
    if mode not in presets:
        valid = ", ".join(sorted(presets))
        raise ValueError(f"unknown live mode '{mode}'; expected one of: {valid}")
    return presets[mode]
