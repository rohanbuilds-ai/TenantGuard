# Changelog

All notable changes to TenantGuard are documented in this file.

## [0.1.1] - 2026-12-04

### Security & Bug Fixes
- Deleted OpenFGA relationship tuples inside `QdrantLiveAdapter.delete_document` (`read_object_tuples` + `delete_object_tuples`), preventing stale cache hits from re-authorizing deleted documents and failing loudly with redacted errors on partial cleanup failures (`adapters/qdrant.py`, `adapters/openfga.py`).
- Fixed `ExperimentRunner._run_concurrent_revocation_probes` deadlock risk (`try/finally` + barrier/event timeouts) and enabled true in-flight concurrent reader overlap during `set_acl()` (`runner.py`).
- Stored retrieval cache `acl_epoch` in Redis (`_ATOMIC_EPOCH_PUT_LUA`) instead of process-local memory so multi-worker invalidations stay synchronized (`adapters/redis_cache.py`).
- Enforced canary/correlation integrity checks before `I7` evaluation, fixed `revocation_grace_seqs` leakage filtering, respected `allow_cross_tenant_shares` in invariant evaluation, and added `OpenFGAAuthorizationAdapter` lock coverage (`invariants.py`, `report.py`, `openfga.py`).
- Hardened URL credential redaction for passwords containing `/` or `@` and applied redaction in `benchmark` CLI errors (`ports.py`, `cli.py`).
- Upgraded dev dependency `pytest` to `>=9.0.3` to remediate `PYSEC-2026-1845`.

## [0.1.0] - 2026-12-03

### Added
- **Versioned Isolation Contracts & Models:** Strict `IsolationContract` (`1.0`, `extra="forbid"`), five-state `Verdict`, stable `ReasonCode` enums, `Principal`, `Document`, `Chunk`, `PermissionEvent`, sanitized `RetrievedChunk`, `AssembledContext`, and `ProbeObservation`.
- **Deterministic Synthetic Twin Corpus & Oracle:** CPU-only `DeterministicTopicEmbedder`, cross-tenant semantic twins (`TG_CANARY_*` markers), and independent `PolicyOracle` tracking monotonic fixture sequences.
- **Invariants `I1`–`I7` & Reference Harness:** Evaluators distinguishing unauthorized intermediate retrieval from final context disclosure and confidentiality leaks from authorized-result omissions, `InMemoryReferenceAdapter`, parameterized fault-injection modes, and `threading.Barrier`-synchronized concurrent revocation checks.
- **Live M2 Integrations:** Digest-pinned rootless Docker Compose lab (`docker/compose.yaml`) and adapters for **Qdrant (`v1.20.3`)**, **OpenFGA (`v1.23.0`)**, and **Redis (`8-alpine`)** (`QdrantLiveAdapter`, `OpenFGAAuthorizationAdapter`, `RedisRetrievalCacheAdapter`).
- **CLI, Benchmarking & CI:** `tenantguard validate`, `tenantguard verify`, `tenantguard benchmark`, and GitHub Actions CI covering Linux/Windows offline suites and Linux live Docker integration tests.

### Security Hardening
- Loopback-only default endpoint validation (`allow_remote_endpoints=False`), explicit HTTP client connection/timeout/redirect limits, canonical SHA-256 cache keys with epoch race checks, canary/metadata spoofing detection, evidence correlation verification, and URL credential redaction.
