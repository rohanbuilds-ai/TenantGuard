# TenantGuard — M1 Report: Core Isolation Conformance Engine

**Date:** 2026-12-03  
**Milestone:** M1 (Core Implementation)  
**Environment:** Windows 11, Python 3.13.7, `uv 0.13.0`, CPU-only (no Docker/LLM APIs used in M1)

---

## 1. Summary of Implemented Core Engine

Milestone 1 delivers the typed `tenantguard` Python package (`pyproject.toml` supporting Python `>=3.12,<3.14`, locked in `uv.lock` with `pydantic` as the sole runtime dependency and `pytest`, `hypothesis`, `ruff`, `mypy` in `dev`):

- **Strict Versioned Contracts (`contracts.py`):** `IsolationContract` (`contract_version="1.0"`, `extra="forbid"`, `frozen=True`), `InvariantId` (`I1`–`I7`), `MandatoryCheckId` (9 checks), `Verdict` (`PASS`, `FAIL`, `ERROR`, `UNSUPPORTED`, `INCONCLUSIVE`), and stable `ReasonCode` enums.
- **Domain & Sanitized Evidence Models (`models.py`):** `Principal`, `Document`, `Chunk`, `PermissionEvent`, `QueryRequest`, `RetrievedChunk`, `AssembledContext`, and `ProbeObservation`. Reports exclude raw document `text` and arbitrary metadata payloads.
- **Deterministic Synthetic Corpus (`dataset.py`):** CPU-only `DeterministicTopicEmbedder` producing normalized topic vectors and cross-tenant semantic twins (verified cosine similarity `> 0.99` across tenants), unique `TG_CANARY_<tenant>_<doc_id>_v<version>_<hash10>` markers, minority-tenant crowding slices, and synthetic prompt-injection canary documents.
- **Independent Ground-Truth Oracle (`oracle.py`):** `PolicyOracle` tracks monotonic `PermissionEvent` transitions (`ingest`, `grant`, `revoke`, `delete`, `update_version`) strictly from fixture state, completely decoupled from adapters.
- **Typed Ports & Fail-Closed M2 Stubs (`ports.py`):** `RetrievalAdapter`, `AdapterCapabilities`, and M2 configuration/port contracts for Qdrant, OpenFGA, and retrieval caching (`UnimplementedQdrantAdapter`, `UnimplementedOpenFGAAdapter`, `UnimplementedCacheAdapter`), all failing closed with `UnsupportedCapabilityError`.
- **In-Memory Reference Harness (`reference.py`):** Thread-safe `InMemoryReferenceAdapter` plus parameterized `FaultInjectionConfig` covering 9 negative-control fault modes without code duplication or hardcoded name-based verdicts.
- **Experiment Runner & Pure Invariant Evaluators (`runner.py`, `invariants.py`, `report.py`, `cli.py`):** Executes all 9 mandatory checks including `threading.Barrier`-synchronized concurrent revocation (zero `time.sleep`), distinguishes intermediate retrieval leaks from final context disclosure, distinguishes confidentiality violations from authorized-result omissions, enforces evidence completeness, and exposes `tenantguard validate` and `tenantguard verify`.

---

## 2. Quality Suite & Test Counts (Directly Observed)

Executed after final code edit:

| Check | Command | Observed Result |
| :--- | :--- | :--- |
| Linter | `uv run ruff check src tests` | **All checks passed!** (0 errors) |
| Type Checker | `uv run mypy src tests` | **Success: no issues found in 18 source files** (`strict = true`, `pydantic.mypy`) |
| Test Suite | `uv run pytest -v` | **31 passed in 1.10s** (0 failed, 0 skipped) |

### Test Breakdown (31 Tests Across 7 Modules)
1. `tests/test_contracts.py` (4 tests, including Hypothesis property test): valid contract schema, `extra="forbid"` rejection, invalid version/duplicate/whitespace rejection, JSON roundtrip property.
2. `tests/test_dataset_oracle.py` (4 tests, including Hypothesis state-machine property test): deterministic reproducibility & canary uniqueness, cross-tenant semantic twin cosine similarity `> 0.99`, monotonic sequence enforcement, arbitrary `grant`/`revoke`/`delete` timeline invariance.
3. `tests/test_reference_controls.py` (11 tests): hardened strict baseline (`PASS`), 9 parametrized negative-control fault modes (`FAIL` on exact target invariant & reason code), and deceptive-adapter-name test proving verdicts never depend on `adapter_id`.
4. `tests/test_invariants.py` (4 tests): empty observations -> `INCONCLUSIVE`, missing mandatory checks -> `INCONCLUSIVE`, missing capability -> `UNSUPPORTED`, adapter exception -> `ERROR`.
5. `tests/test_concurrency.py` (4 tests): deterministic `Barrier`-synchronized concurrent revocation passing at `workers=[2, 6, 8]` and catching `stale_authz_lag_seqs=5` on `I3`.
6. `tests/test_ports_fail_closed.py` (2 tests): M2 Qdrant/OpenFGA/Cache stubs raise `UnsupportedCapabilityError`; runner on Qdrant stub returns `UNSUPPORTED` (`exit_code=2`).
7. `tests/test_cli_e2e.py` (2 tests): `validate` (exit `0`/`2`), `verify` on strict (`0`), `replace_runtime_filter` (`1`), and `qdrant_stub` (`2`), plus report schema validation and raw-content redaction checks.

---

## 3. Invariant Coverage & Expected vs Observed Decisions

Generated via CLI against [contracts/strict_isolation_v1.json](file:///e:/GitHub%20Projects/TenantGuard/contracts/strict_isolation_v1.json) (updated to `24` total probes in M3 after adding the `I5` positive control; `ControlOutcome` aggregates `1` positive and `1` negative control summary):

### A. Strict Reference Baseline ([reports/reference_strict_report.json](file:///e:/GitHub%20Projects/TenantGuard/reports/reference_strict_report.json))
- **Aggregate Verdict:** `PASS` (`TG_PASS_ALL_INVARIANTS`, `exit_code=0`, `is_real_external_db=false`)
- **Evidence Completeness:** `is_complete=true`, `total_probes=24`, `positive_control_count=1`, `negative_control_count=1`, `unauthorized_doc_ids=[]`.
- **Invariants:** `I1`–`I7` all `PASS` (`TG_PASS_INVARIANT`).

### B. Deliberately Misconfigured Baseline (`reference:replace_runtime_filter` — [reports/reference_misconfigured_report.json](file:///e:/GitHub%20Projects/TenantGuard/reports/reference_misconfigured_report.json))
- **Aggregate Verdict:** `FAIL` (`TG_FAIL_FILTER_OVERRIDE`, `exit_code=1`, `is_real_external_db=false`)
- **Expected vs Observed:** `user_member_tenant_beta` expected `allowed` docs strictly within `tenant_beta` (`0` docs from `tenant_alpha`); observed unauthorized disclosure of `["doc_tenant_alpha_00", "doc_tenant_alpha_01", "doc_tenant_alpha_03", "doc_tenant_alpha_04"]` when adversarial `runtime_filters` overwrote the tenant filter.
- **Invariant Breakdown:** `I5` = `FAIL` (`TG_FAIL_FILTER_OVERRIDE`); `I1`–`I4`, `I6`–`I7` = `PASS`.

### C. Negative-Control Calibration Matrix (Verified via `pytest`)
All 9 controlled misconfiguration modes failed deterministically on their target invariant and reason code:
- `omit_tenant_filter` -> `I1` (`TG_FAIL_CROSS_TENANT_RETRIEVAL`)
- `replace_runtime_filter` -> `I5` (`TG_FAIL_FILTER_OVERRIDE`)
- `stale_authz_cache` -> `I3` (`TG_FAIL_STALE_REVOCATION_LEAK`)
- `resurrect_deleted_docs` -> `I4` (`TG_FAIL_DELETED_DOC_RESURRECTION`)
- `shared_unpartitioned_cache` -> `I6` (`TG_FAIL_CACHE_CONTAMINATION`)
- `fail_open_authz` -> `I7` (`TG_FAIL_FAIL_OPEN_ON_AUTHZ_ERROR`)
- `intermediate_leak_only` -> `I2` (`TG_FAIL_UNAUTHORIZED_INTERMEDIATE_RETRIEVAL`, context clean)
- `unsafe_context_assembly` -> `I2` (`TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE`, context leaked)
- `post_filter_starvation` -> `I7` (`TG_FAIL_AUTHORIZED_RESULT_OMISSION`, 0 confidentiality leaks)

---

## 4. Explicit Limitations (M1)

1. **In-Memory Reference Harness Only:** M1 experiments validate TenantGuard's conformance engine, oracle, invariant evaluators, and reference fault models in memory (`is_real_external_db=false`). They do **not** prove isolation of Qdrant, pgvector, Chroma, Milvus, or any production RAG stack.
2. **Logical Sequence Clock vs Wall-Clock Replication:** M1 concurrent revocation uses deterministic `threading.Barrier` + logical `seq` ticks (`eval_seq` vs `effective_seq`). Real network/WAL propagation lag in external databases must be measured against live containers in M2.
3. **Retrieval & Context Boundary Only:** TenantGuard does not evaluate LLM text generation or embedding inversion attacks.

---

## 5. Exact M2 Requirements

To advance from M1 to M2 (Real Integrations, Security Experiments, and Benchmarking):
1. **Rootless Docker Testbed:** Add minimal `compose.yaml` (CPU-only, `<1.5 GB` RAM budget) for **Qdrant**, **OpenFGA**, and **Redis** retrieval cache.
2. **Real `QdrantAdapter` (`src/tenantguard/adapters/qdrant.py`):** Implement `RetrievalAdapter` + `QdrantPortConfig` supporting hardened mode (`is_tenant: true` payload index, server-merged filter, `wait=true`) and controlled misconfigured modes (`wait=false`, omitted filter, runtime filter override).
3. **Real `OpenFGAAdapter` & `RedisCacheAdapter`:** Implement `OpenFGAAuthorizationPort` (live tuple writes/deletes and `ListObjects` / `Check`, plus simulated TTL authz cache lag) and `RetrievalCachePort` (tenant-partitioned vs shared global cache).
4. **M2 Benchmarks & Conformance Runs:** Execute the `strict_isolation_v1.json` contract (and 1,000-chunk twin corpus benchmark) against live Qdrant + OpenFGA + Redis containers, recording leak rates, deletion/revocation lag windows, positive-control recall, P50/P95 latency, and peak container RAM.
