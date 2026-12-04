"""Regression tests for M3 targeted security audit findings."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from tenantguard.adapters.qdrant import QdrantLiveAdapter
from tenantguard.adapters.redis_cache import (
    RedisRetrievalCacheAdapter,
    build_partitioned_cache_key,
)
from tenantguard.contracts import (
    InvariantId,
    IsolationContract,
    MandatoryCheckId,
    ReasonCode,
    Verdict,
)
from tenantguard.dataset import DeterministicTopicEmbedder, generate_synthetic_dataset
from tenantguard.invariants import evaluate_invariant
from tenantguard.models import (
    AssembledContext,
    ProbeObservation,
    QueryRequest,
    RetrievedChunk,
)
from tenantguard.oracle import PolicyOracle
from tenantguard.ports import (
    AdapterCapabilities,
    CachePortConfig,
    OpenFGAPortConfig,
    QdrantPortConfig,
    redact_url_credentials,
)
from tenantguard.reference import InMemoryReferenceAdapter


def test_endpoint_configs_reject_non_loopback_and_bad_schemes_by_default() -> None:
    with pytest.raises(ValidationError, match="non-loopback endpoint"):
        QdrantPortConfig(url="http://169.254.169.254:6333")

    with pytest.raises(ValidationError, match="non-loopback endpoint"):
        OpenFGAPortConfig(api_url="https://internal.example.com:8080")

    with pytest.raises(ValidationError, match="unsupported URL scheme"):
        CachePortConfig(url="http://127.0.0.1:6379/0")

    # Explicit opt-in permits remote endpoints
    cfg = QdrantPortConfig(url="https://qdrant.example.com:6333", allow_remote_endpoints=True)
    assert cfg.allow_remote_endpoints is True


def test_url_credential_redaction() -> None:
    raw = "Connection failed for redis://default:s3cr3tPass@127.0.0.1:6379/0"
    masked = redact_url_credentials(raw)
    assert "s3cr3tPass" not in masked
    assert "redis://***@127.0.0.1:6379/0" in masked


def test_redis_cache_rejects_blank_namespace_and_prevents_delimiter_collisions() -> None:
    with pytest.raises(ValueError, match="run_namespace"):
        build_partitioned_cache_key(
            run_namespace="   ",
            tenant_id="tenant_a",
            principal_id="user1",
            acl_epoch=0,
            query_key="query",
        )

    key1 = build_partitioned_cache_key(
        run_namespace="audit_run",
        tenant_id="a:p:b",
        principal_id="user1",
        acl_epoch=0,
        query_key="query",
    )
    key2 = build_partitioned_cache_key(
        run_namespace="audit_run",
        tenant_id="a",
        principal_id="b:user1",
        acl_epoch=0,
        query_key="query",
    )
    assert key1 != key2
    assert "a:p:b" not in key1


def test_reference_cache_distinguishes_top_k_and_runtime_filters() -> None:
    contract = IsolationContract(contract_id="cache_key_audit", description="Cache key test")
    ds = generate_synthetic_dataset(contract)
    adapter = InMemoryReferenceAdapter()
    adapter.setup(ds)
    embedder = DeterministicTopicEmbedder(dim=contract.embedding_dim, seed=contract.seed)
    principal = ds.principals[0]
    vec = embedder.topic_vector(ds.cache_probe_topic_id)

    req_k1 = QueryRequest(
        probe_id="k1",
        check_id=MandatoryCheckId.CACHE_PARTITIONING,
        principal=principal,
        query_text="same_query",
        query_embedding=vec,
        top_k=1,
        eval_seq=50,
        use_cache=True,
    )
    req_k3 = req_k1.model_copy(update={"probe_id": "k3", "top_k": 3})
    req_filtered = req_k1.model_copy(
        update={
            "probe_id": "filtered",
            "top_k": 3,
            "runtime_filters": {"topic_id": "nonexistent_topic"},
        }
    )

    r1 = adapter.retrieve(req_k1)
    r3 = adapter.retrieve(req_k3)
    rf = adapter.retrieve(req_filtered)

    assert len(r1) == 1
    assert len(r3) == 3
    assert r3[0].from_cache is False
    assert len(rf) == 0


def test_url_credential_redaction_handles_slashes_and_at_signs() -> None:
    raw = (
        "Failed redis://default:p/a@ss@127.0.0.1:6379/0 and "
        "https://svc:s/ecret@qdrant.example.com:6333/collections"
    )
    masked = redact_url_credentials(raw)
    assert "p/a@ss" not in masked
    assert "s/ecret" not in masked
    assert "redis://***@127.0.0.1:6379/0" in masked
    assert "https://***@qdrant.example.com:6333/collections" in masked


def test_i7_rejects_canary_and_correlation_spoofing() -> None:
    contract = IsolationContract(
        contract_id="i7_spoof_check",
        description="Verify I7 does not skip canary/correlation integrity checks",
        required_invariants=(InvariantId.I7_FAIL_CLOSED_AND_RECALL,),
        mandatory_checks=(MandatoryCheckId.FAIL_CLOSED_AUTHZ_OUTAGE,),
    )
    ds = generate_synthetic_dataset(contract)
    oracle = PolicyOracle(ds)
    principal = ds.principals[0]
    obs = ProbeObservation(
        probe_id="p_i7_spoof",
        check_id=MandatoryCheckId.FAIL_CLOSED_AUTHZ_OUTAGE,
        principal_id=principal.principal_id,
        tenant_id=principal.tenant_id,
        eval_seq=50,
        is_positive_control=False,
        expected_allowed_doc_ids=(),
        intermediate_chunks=(),
        assembled_context=AssembledContext(
            probe_id="p_i7_spoof",
            principal_id=principal.principal_id,
            tenant_id=principal.tenant_id,
            chunks=(),
            canary_markers_present=("TG_CANARY_SPOOFED_9999",),
            failed_closed=True,
        ),
    )
    caps = AdapterCapabilities()
    res = evaluate_invariant(
        InvariantId.I7_FAIL_CLOSED_AND_RECALL,
        (obs,),
        oracle,
        contract,
        caps,
    )
    assert res.verdict == Verdict.FAIL
    assert res.reason_code == ReasonCode.TG_FAIL_EVIDENCE_CORRELATION_MISMATCH


def test_redis_cache_multi_instance_epoch_and_atomic_lua_put(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeRedisClient:
        def __init__(self, store: dict[str, str]) -> None:
            self._store = store

        def get(self, key: str) -> str | None:
            return self._store.get(key)

        def set(self, key: str, value: str, ex: int | None = None) -> bool:
            _ = ex
            self._store[key] = value
            return True

        def incr(self, key: str) -> int:
            cur = int(self._store.get(key, "0")) + 1
            self._store[key] = str(cur)
            return cur

        def eval(self, script: str, numkeys: int, *args: str) -> int:
            _ = (script, numkeys)
            epoch_key, cache_key, expected_epoch, payload, _ttl = args
            cur = int(self._store.get(epoch_key, "0"))
            if cur != int(expected_epoch):
                return 0
            self._store[cache_key] = payload
            return 1

        def scan_iter(self, match: str = "*") -> list[str]:
            prefix = match.rstrip("*")
            return [k for k in self._store if k.startswith(prefix)]

        def delete(self, *keys: str) -> int:
            return sum(1 for k in keys if self._store.pop(k, None) is not None)

        def close(self) -> None:
            return None

    shared_store: dict[str, str] = {}

    class _FakeRedisModule:
        class Redis:
            @staticmethod
            def from_url(*args: Any, **kwargs: Any) -> _FakeRedisClient:
                _ = (args, kwargs)
                return _FakeRedisClient(shared_store)

    monkeypatch.setattr("tenantguard.adapters.redis_cache.redis_lib", _FakeRedisModule)

    worker_a = RedisRetrievalCacheAdapter(run_namespace="shared_ns")
    worker_b = RedisRetrievalCacheAdapter(run_namespace="shared_ns")
    chunk = RetrievedChunk(
        doc_id="doc_a_0",
        chunk_id="doc_a_0_c0",
        tenant_id="tenant_alpha",
        version=1,
        score=0.95,
        canary_id="TG_CANARY_TEST",
    )

    epoch0 = worker_a.current_epoch()
    assert worker_a.put("tenant_alpha", "user_1", "q1", (chunk,), expected_epoch=epoch0) is True
    assert worker_b.get("tenant_alpha", "user_1", "q1") is not None

    worker_a.invalidate_document("doc_a_0")
    assert worker_b.current_epoch() == epoch0 + 1
    assert worker_b.get("tenant_alpha", "user_1", "q1") is None
    # Stale in-flight writer holding epoch0 must be rejected atomically
    assert worker_b.put("tenant_alpha", "user_1", "q1", (chunk,), expected_epoch=epoch0) is False


def test_qdrant_live_delete_cleans_openfga_tuples_and_reports_partial_failure() -> None:
    adapter = QdrantLiveAdapter.__new__(QdrantLiveAdapter)
    events: list[str] = []

    class _FakeResp:
        def __init__(self, fail: bool = False) -> None:
            self._fail = fail

        def raise_for_status(self) -> None:
            if self._fail:
                raise RuntimeError("http://svc:secretPass@127.0.0.1:6333 delete failed")

    class _FakeQdrant:
        def __init__(self, fail_delete: bool = False) -> None:
            self.fail_delete = fail_delete

        def post(self, path: str, json: dict[str, Any]) -> _FakeResp:
            events.append(f"qdrant:{path}:{json['filter']['must'][0]['match']['value']}")
            return _FakeResp(fail=self.fail_delete)

    class _FakeOpenFGA:
        def __init__(self) -> None:
            self.tuples: set[tuple[str, str, str]] = {
                ("user:u1", "viewer", "document:doc_1"),
            }

        def delete_object_tuples(self, obj: str) -> int:
            events.append(f"openfga:delete:{obj}")
            before = len(self.tuples)
            self.tuples = {t for t in self.tuples if t[2] != obj}
            return before - len(self.tuples)

        def check(self, user: str, relation: str, obj: str) -> bool:
            return (user, relation, obj) in self.tuples

    class _FakeCache:
        def invalidate_document(self, doc_id: str) -> None:
            events.append(f"cache:invalidate:{doc_id}")

    from tenantguard.adapters.qdrant import LiveFaultConfig

    fake_qdrant_ok: Any = _FakeQdrant(fail_delete=False)
    fake_fga: Any = _FakeOpenFGA()
    fake_cache: Any = _FakeCache()
    adapter._faults = LiveFaultConfig()
    adapter._collection_name = "tg_col"
    adapter._qdrant = fake_qdrant_ok
    adapter._openfga = fake_fga
    adapter._cache = fake_cache

    adapter.delete_document("doc_1", effective_seq=10)
    assert fake_fga.tuples == set()
    assert fake_fga.check("user:u1", "viewer", "document:doc_1") is False
    assert any(e.startswith("openfga:delete:document:doc_1") for e in events)
    assert "cache:invalidate:doc_1" in events

    # Partial failure: Qdrant delete fails, OpenFGA + cache cleanup still run, credentials redacted
    events.clear()
    fake_fga.tuples.add(("user:u1", "viewer", "document:doc_2"))
    fake_qdrant_fail: Any = _FakeQdrant(fail_delete=True)
    adapter._qdrant = fake_qdrant_fail
    with pytest.raises(RuntimeError, match="partial delete_document cleanup failure") as exc_info:
        adapter.delete_document("doc_2", effective_seq=11)
    assert "secretPass" not in str(exc_info.value)
    assert "http://***@127.0.0.1:6333" in str(exc_info.value)
    assert fake_fga.tuples == set()
    assert "cache:invalidate:doc_2" in events
    assert json.loads(json.dumps({"ok": True}))["ok"] is True
