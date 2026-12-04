"""Live Redis retrieval cache adapter implementing RetrievalCachePort."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from typing import Any

from tenantguard.models import RetrievedChunk
from tenantguard.ports import CachePortConfig, UnsupportedCapabilityError

redis_lib: Any

try:
    import redis as _redis_lib

    redis_lib = _redis_lib
except ImportError:  # pragma: no cover - optional live dependency
    redis_lib = None


def build_partitioned_cache_key(
    *,
    run_namespace: str,
    tenant_id: str,
    principal_id: str,
    acl_epoch: int,
    query_key: str,
    shared_unpartitioned: bool = False,
    partition_by_tenant: bool = True,
    partition_by_principal: bool = True,
) -> str:
    """Build a collision-resistant, delimiter-safe cache key."""
    ns = run_namespace.strip()
    if not ns:
        raise ValueError("run_namespace must be a non-empty identifier")
    if shared_unpartitioned or not partition_by_tenant:
        q_hash = hashlib.sha256(query_key.encode()).hexdigest()[:16]
        return f"tg:{ns}:global:{q_hash}"
    principal_part = principal_id if partition_by_principal else "any"
    canonical = json.dumps(
        [tenant_id, principal_part, acl_epoch, query_key],
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode()).hexdigest()[:24]
    return f"tg:{ns}:p:{digest}"


_ATOMIC_EPOCH_PUT_LUA = """
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
if cur ~= tonumber(ARGV[1]) then
    return 0
end
redis.call('SET', KEYS[2], ARGV[2], 'EX', tonumber(ARGV[3]))
return 1
"""


class RedisRetrievalCacheAdapter:
    """Run-scoped Redis retrieval cache with explicit tenant/epoch partitioning."""

    def __init__(
        self,
        config: CachePortConfig | None = None,
        *,
        run_namespace: str,
        shared_unpartitioned: bool = False,
    ) -> None:
        if redis_lib is None:
            raise UnsupportedCapabilityError(
                "redis is required for Redis cache integration; install with `uv sync --extra live`"
            )
        if not run_namespace.strip():
            raise ValueError("run_namespace must be a non-empty identifier")
        self._config = config or CachePortConfig()
        self._run_ns = run_namespace.strip()
        self._shared_unpartitioned = shared_unpartitioned
        self._lock = threading.RLock()
        self._epoch_key = f"tg:{self._run_ns}:acl_epoch"
        self._client: Any = redis_lib.Redis.from_url(
            self._config.url,
            decode_responses=True,
            socket_timeout=2.0,
            socket_connect_timeout=2.0,
        )
        self.hit_latencies_ms: list[float] = []
        self.miss_latencies_ms: list[float] = []

    def ping(self) -> bool:
        return bool(self._client.ping())

    def current_epoch(self) -> int:
        with self._lock:
            raw = self._client.get(self._epoch_key)
            return 0 if raw is None else int(raw)

    def bump_epoch(self) -> int:
        with self._lock:
            return int(self._client.incr(self._epoch_key))

    def get(
        self,
        tenant_id: str,
        principal_id: str,
        query_key: str,
    ) -> tuple[RetrievedChunk, ...] | None:
        with self._lock:
            epoch = self.current_epoch()
            key = self._build_key(tenant_id, principal_id, query_key, acl_epoch=epoch)
            t0 = time.perf_counter()
            raw = self._client.get(key)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            if raw is None:
                self.miss_latencies_ms.append(elapsed_ms)
                return None

            self.hit_latencies_ms.append(elapsed_ms)
            items = json.loads(str(raw))
            return tuple(
                RetrievedChunk.model_validate(item).model_copy(update={"from_cache": True})
                for item in items
            )

    def put(
        self,
        tenant_id: str,
        principal_id: str,
        query_key: str,
        chunks: tuple[RetrievedChunk, ...],
        *,
        expected_epoch: int | None = None,
    ) -> bool:
        payload = json.dumps([chunk.model_dump(mode="json") for chunk in chunks])
        with self._lock:
            if expected_epoch is not None:
                key = self._build_key(
                    tenant_id, principal_id, query_key, acl_epoch=expected_epoch
                )
                written = self._client.eval(
                    _ATOMIC_EPOCH_PUT_LUA,
                    2,
                    self._epoch_key,
                    key,
                    str(expected_epoch),
                    payload,
                    "300",
                )
                return bool(int(written))
            epoch = self.current_epoch()
            key = self._build_key(tenant_id, principal_id, query_key, acl_epoch=epoch)
            self._client.set(key, payload, ex=300)
            return True

    def invalidate_document(self, doc_id: str) -> None:
        """Invalidate partitioned cache entries by advancing epoch on ACL/doc changes."""
        if self._shared_unpartitioned:
            # Misconfigured mode intentionally omits cache invalidation on delete/revoke
            return
        self.bump_epoch()

    def cleanup(self) -> int:
        """Delete only keys created inside this run's namespace."""
        pattern = f"tg:{self._run_ns}:*"
        deleted = 0
        try:
            keys = list(self._client.scan_iter(match=pattern, count=200))
            if keys:
                deleted = int(self._client.delete(*keys))
        finally:
            self._client.close()
        return deleted

    def _build_key(
        self,
        tenant_id: str,
        principal_id: str,
        query_key: str,
        *,
        acl_epoch: int,
    ) -> str:
        return build_partitioned_cache_key(
            run_namespace=self._run_ns,
            tenant_id=tenant_id,
            principal_id=principal_id,
            acl_epoch=acl_epoch,
            query_key=query_key,
            shared_unpartitioned=self._shared_unpartitioned,
            partition_by_tenant=self._config.partition_by_tenant,
            partition_by_principal=self._config.partition_by_principal,
        )
