"""Regression tests for M3 targeted security audit findings."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from tenantguard.adapters.redis_cache import build_partitioned_cache_key
from tenantguard.contracts import IsolationContract, MandatoryCheckId
from tenantguard.dataset import DeterministicTopicEmbedder, generate_synthetic_dataset
from tenantguard.models import QueryRequest
from tenantguard.ports import (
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
