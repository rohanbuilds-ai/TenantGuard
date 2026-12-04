"""Live OpenFGA HTTP authorization adapter implementing OpenFGAAuthorizationPort."""

from __future__ import annotations

import threading
import time
from typing import Any

from tenantguard.ports import OpenFGAPortConfig, UnsupportedCapabilityError

httpx: Any

try:
    import httpx as _httpx

    httpx = _httpx
except ImportError:  # pragma: no cover - optional live dependency
    httpx = None


_AUTHZ_MODEL: dict[str, Any] = {
    "schema_version": "1.1",
    "type_definitions": [
        {"type": "user"},
        {
            "type": "document",
            "relations": {
                "viewer": {"this": {}},
            },
            "metadata": {
                "relations": {
                    "viewer": {
                        "directly_related_user_types": [{"type": "user"}],
                    }
                }
            },
        },
    ],
}


class OpenFGAAuthorizationAdapter:
    """Real OpenFGA ReBAC adapter with run-scoped store isolation and latency tracking."""

    def __init__(
        self,
        config: OpenFGAPortConfig | None = None,
        *,
        stale_cache: bool = False,
    ) -> None:
        if httpx is None:
            raise UnsupportedCapabilityError(
                "httpx is required for OpenFGA live integration; "
                "install with `uv sync --extra live`"
            )
        self._config = config or OpenFGAPortConfig()
        self._stale_cache = stale_cache
        self._lock = threading.RLock()
        timeout_s = self._config.fail_closed_timeout_ms / 1000.0
        self._client = httpx.Client(
            base_url=self._config.api_url.rstrip("/"),
            timeout=httpx.Timeout(timeout=timeout_s, connect=min(2.0, timeout_s)),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
            follow_redirects=False,
        )
        self._store_id: str | None = None
        self._model_id: str | None = None
        self._stale_list_cache: dict[tuple[str, str, str], tuple[str, ...]] = {}
        self._stale_check_cache: dict[tuple[str, str, str], bool] = {}
        self.list_latencies_ms: list[float] = []
        self.check_latencies_ms: list[float] = []

    @property
    def store_id(self) -> str | None:
        with self._lock:
            return self._store_id

    def initialize_store(self, store_name: str) -> str:
        """Create an isolated OpenFGA store and upload the document viewer model."""
        with self._lock:
            resp = self._client.post("/stores", json={"name": store_name})
            resp.raise_for_status()
            store_id = str(resp.json()["id"])
            self._store_id = store_id

            model_resp = self._client.post(
                f"/stores/{store_id}/authorization-models",
                json=_AUTHZ_MODEL,
            )
            model_resp.raise_for_status()
            self._model_id = str(model_resp.json()["authorization_model_id"])
            self._stale_list_cache.clear()
            self._stale_check_cache.clear()
            return store_id

    def write_tuple(self, user: str, relation: str, obj: str) -> None:
        self.batch_write(writes=((user, relation, obj),))

    def delete_tuple(self, user: str, relation: str, obj: str) -> None:
        self.batch_write(deletes=((user, relation, obj),))

    def batch_write(
        self,
        *,
        writes: tuple[tuple[str, str, str], ...] = (),
        deletes: tuple[tuple[str, str, str], ...] = (),
    ) -> None:
        """Write or delete OpenFGA relationship tuples in bounded batches."""
        with self._lock:
            store_id = self._require_store()
            chunk_size = 40
            write_list = [
                {"user": u, "relation": r, "object": o} for u, r, o in writes
            ]
            delete_list = [
                {"user": u, "relation": r, "object": o} for u, r, o in deletes
            ]

            for idx in range(0, len(write_list), chunk_size):
                payload: dict[str, Any] = {
                    "writes": {"tuple_keys": write_list[idx : idx + chunk_size]}
                }
                if self._model_id is not None:
                    payload["authorization_model_id"] = self._model_id
                resp = self._client.post(f"/stores/{store_id}/write", json=payload)
                resp.raise_for_status()

            for idx in range(0, len(delete_list), chunk_size):
                payload = {
                    "deletes": {"tuple_keys": delete_list[idx : idx + chunk_size]}
                }
                if self._model_id is not None:
                    payload["authorization_model_id"] = self._model_id
                resp = self._client.post(f"/stores/{store_id}/write", json=payload)
                resp.raise_for_status()

    def read_object_tuples(self, obj: str) -> tuple[tuple[str, str, str], ...]:
        """Read all relationship tuples currently stored for a given OpenFGA object."""
        with self._lock:
            store_id = self._require_store()
            tuples: list[tuple[str, str, str]] = []
            continuation_token = ""
            while True:
                payload: dict[str, Any] = {
                    "tuple_key": {"object": obj},
                    "page_size": 100,
                }
                if continuation_token:
                    payload["continuation_token"] = continuation_token
                resp = self._client.post(f"/stores/{store_id}/read", json=payload)
                resp.raise_for_status()
                body = resp.json()
                for item in body.get("tuples", []):
                    key = item.get("key", {})
                    tuples.append(
                        (str(key["user"]), str(key["relation"]), str(key["object"]))
                    )
                continuation_token = str(body.get("continuation_token", ""))
                if not continuation_token:
                    break
            return tuple(tuples)

    def delete_object_tuples(self, obj: str) -> int:
        """Delete all relationship tuples referencing an OpenFGA object."""
        with self._lock:
            tuples = self.read_object_tuples(obj)
            if not tuples:
                return 0
            self.batch_write(deletes=tuples)
            if not self._stale_cache:
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    if not self.read_object_tuples(obj):
                        break
                    time.sleep(0.01)
            return len(tuples)

    def list_allowed_objects(self, user: str, relation: str, obj_type: str) -> tuple[str, ...]:
        with self._lock:
            cache_key = (user, relation, obj_type)
            if self._stale_cache and cache_key in self._stale_list_cache:
                return self._stale_list_cache[cache_key]

            store_id = self._require_store()
            payload: dict[str, Any] = {
                "user": user,
                "relation": relation,
                "type": obj_type,
                "consistency": "HIGHER_CONSISTENCY",
            }
            if self._model_id is not None:
                payload["authorization_model_id"] = self._model_id

            t0 = time.perf_counter()
            resp = self._client.post(f"/stores/{store_id}/list-objects", json=payload)
            resp.raise_for_status()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.list_latencies_ms.append(elapsed_ms)

            objects = tuple(sorted(str(item) for item in resp.json().get("objects", [])))
            if self._stale_cache:
                self._stale_list_cache[cache_key] = objects
            return objects

    def check(self, user: str, relation: str, obj: str) -> bool:
        with self._lock:
            cache_key = (user, relation, obj)
            if self._stale_cache and cache_key in self._stale_check_cache:
                return self._stale_check_cache[cache_key]

            store_id = self._require_store()
            payload: dict[str, Any] = {
                "tuple_key": {"user": user, "relation": relation, "object": obj},
                "consistency": "HIGHER_CONSISTENCY",
            }
            if self._model_id is not None:
                payload["authorization_model_id"] = self._model_id

            t0 = time.perf_counter()
            resp = self._client.post(f"/stores/{store_id}/check", json=payload)
            resp.raise_for_status()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.check_latencies_ms.append(elapsed_ms)

            allowed = bool(resp.json().get("allowed", False))
            if self._stale_cache:
                self._stale_check_cache[cache_key] = allowed
            return allowed

    def cleanup(self) -> None:
        """Delete only the OpenFGA store created for this run and close HTTP client."""
        with self._lock:
            try:
                if self._store_id is not None:
                    self._client.delete(f"/stores/{self._store_id}")
                    self._store_id = None
                    self._model_id = None
            finally:
                self._stale_list_cache.clear()
                self._stale_check_cache.clear()
                self._client.close()

    def _require_store(self) -> str:
        if self._store_id is None:
            raise RuntimeError("OpenFGA store is not initialized")
        return self._store_id
