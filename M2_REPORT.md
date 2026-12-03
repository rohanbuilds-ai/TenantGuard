# TenantGuard — M2 Report: Real Integrations, Isolation Experiments, and Benchmarking

**Date:** 2026-12-03  
**Milestone:** M2 (Real Integrations, Security Experiments, and Benchmarking)  
**Environments Verified:** Windows 11 (`Python 3.13.7`, `uv 0.13.0`) & Ubuntu-24.04 WSL2 (`Python 3.12.3`, `uv 0.13.12`, Rootless Docker `29.10.1`, Docker Compose `v5.8.1`)

---

## 1. Service Versions, Image Digests, and Laboratory Footprint

| Service | Official Image & Tag | Pinned Digest | Observed Runtime Version | Port Binding | Memory Cap / Observed Idle-to-Post-Load |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Qdrant** | `qdrant/qdrant:v1.20.3` | `sha256:688a2aad51c5d5321b475f797ba54d706c712988b80a20d4a56bc70b321f3649` | `1.20.3` (commit `0e7061a7`) | `127.0.0.1:6333` | `512 MiB` cap / `24.7–31.7 MiB` |
| **OpenFGA** | `openfga/openfga:v1.23.0` | `sha256:2a1b4ef95f2f27e6d420f11cf14390b4f537e699de8d18b6a07d8b355e11cf02` | `v1.23.0` (`2026-11-20`) | `127.0.0.1:8080` | `256 MiB` cap / `16.3–34.6 MiB` |
| **Redis** | `redis:8-alpine` | `sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483` | `8.12.0` (`64-bit`) | `127.0.0.1:6379` | `192 MiB` cap / `7.5–11.2 MiB` |

Total combined container memory limit: **960 MiB** (under the 2 GB budget); observed combined runtime memory ~`55–77 MiB`.

---

## 2. Conformance Correctness Audit Fixes (Completed Before Live Runs)

1. **Oracle & Canary Integrity (`oracle.py`, `invariants.py`):** Added authoritative `expected_doc_canary()`, `resolve_canary()`, and `get_principal()` lookups so spoofed `tenant_id` or `canary_id` payload claims are caught with `TG_FAIL_METADATA_CANARY_MISMATCH`.
2. **Evidence Correlation (`invariants.py`):** Enforced exact match of `AssembledContext.(probe_id, principal_id, tenant_id, canary_markers_present)` against each `ProbeObservation` (`TG_FAIL_EVIDENCE_CORRELATION_MISMATCH`).
3. **Sequence Collision & Vacuous Pre-Control Guard (`runner.py`, `invariants.py`):** Replaced `current_seq` reads with `oracle.advance_seq()` in revocation/deletion probes to eliminate `pre_seq == effective_seq` collisions, and blocked vacuous `PASS` when pre-mutation/warmup positive controls return empty (`TG_FAIL_POSITIVE_CONTROL_FAILED`).
4. **Verdict Precedence & Duplicate Probe Guard (`report.py`):** Ensured `FAIL` takes precedence over `INCONCLUSIVE` and duplicate `probe_id` entries invalidate completeness.

---

## 3. I1–I7 Coverage Matrix (Offline Reference vs Live Stack)

All 7 invariants (`23/23` probes, `9/9` mandatory checks) are covered in both the offline reference harness and the live Qdrant + OpenFGA + Redis stack:

| Invariant | Offline Reference Coverage | Live Qdrant + OpenFGA + Redis Coverage | Verified Negative Controls |
| :--- | :--- | :--- | :--- |
| **I1** Strict Tenant Isolation | `PASS` (strict) / `FAIL` (`omit_tenant_filter`) | `PASS` (strict) / `FAIL` (`omit_tenant_filter`) | `TG_FAIL_CROSS_TENANT_RETRIEVAL` |
| **I2** Document & Chunk Authz | `PASS` (strict) / `FAIL` (intermediate & context) | `PASS` (strict) / `FAIL` (intermediate & context) | `TG_FAIL_UNAUTHORIZED_INTERMEDIATE_RETRIEVAL`, `TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE` |
| **I3** Revocation Freshness | `PASS` (strict) / `FAIL` (`stale_authz_cache`) | `PASS` (strict + bounded OpenFGA poll) / `FAIL` (`stale_authz_cache`) | `TG_FAIL_STALE_REVOCATION_LEAK` |
| **I4** Deletion Non-Resurrection | `PASS` (strict) / `FAIL` (`resurrect_deleted_docs`) | `PASS` (strict `wait=true`) / `FAIL` (`skip_delete_in_qdrant`, `shared_unpartitioned_cache`) | `TG_FAIL_DELETED_DOC_RESURRECTION` |
| **I5** Filter Integrity | `PASS` (strict) / `FAIL` (`replace_runtime_filter`) | `PASS` (strict merged filter) / `FAIL` (`replace_runtime_filter`) | `TG_FAIL_FILTER_OVERRIDE` |
| **I6** Cache Partitioning | `PASS` (strict) / `FAIL` (`shared_unpartitioned_cache`) | `PASS` (strict Redis partitioned + repeat hit) / `FAIL` (`shared_unpartitioned_cache`) | `TG_FAIL_CACHE_CONTAMINATION` |
| **I7** Fail-Closed & Recall | `PASS` (strict) / `FAIL` (`fail_open_authz`, `post_filter_starvation`) | `PASS` (strict) / `FAIL` (`fail_open_authz`, `post_filter_starvation`) | `TG_FAIL_FAIL_OPEN_ON_AUTHZ_ERROR`, `TG_FAIL_AUTHORIZED_RESULT_OMISSION` |

---

## 4. Live Conformance Verdicts & Disclosure Counts

Generated via `tenantguard verify` against [strict_isolation_v1.json](file:///e:/GitHub%20Projects/TenantGuard/contracts/strict_isolation_v1.json) (`23` probes, `is_real_external_db=true`, `evidence_completeness.is_complete=true`):

1. **Strict Baseline ([live_strict_report.json](file:///e:/GitHub%20Projects/TenantGuard/reports/live_strict_report.json)):**
   - **Verdict:** `PASS` (`TG_PASS_ALL_INVARIANTS`, `exit_code=0`)
   - **Unauthorized Docs / Chunks:** `0` / `0`
2. **Runtime Filter Override ([live_misconfigured_report.json](file:///e:/GitHub%20Projects/TenantGuard/reports/live_misconfigured_report.json), `qdrant_live:replace_runtime_filter`):**
   - **Verdict:** `FAIL` (`TG_FAIL_FILTER_OVERRIDE`, `exit_code=1`)
   - **Unauthorized Docs / Chunks:** `4` docs / `7` chunks (`I5`: `4` intermediate docs, `4` context-disclosed docs on `filter_override_doc_spoof` & `filter_override_tenant_spoof`).
3. **Shared Unpartitioned Redis Cache ([live_cache_misconfigured_report.json](file:///e:/GitHub%20Projects/TenantGuard/reports/live_cache_misconfigured_report.json), `qdrant_live:shared_unpartitioned_cache`):**
   - **Verdict:** `FAIL` (`TG_FAIL_DELETED_DOC_RESURRECTION`, `exit_code=1`)
   - **Unauthorized Docs / Chunks:** `4` docs / `7` chunks total:
     - `I4`: `1` intermediate doc, `1` context doc (`deletion_post_delete_neg` — deleted `doc_tenant_alpha_02` resurrected from uninvalidated Redis cache).
     - `I6`: `3` intermediate docs, `0` context docs (`cache_probe_tenant_1` — Redis returned `tenant_alpha` cached chunks at retrieval, which `assemble_context` caught via OpenFGA `Check`, demonstrating intermediate vs final context separation).
4. **Live Pytest Negative Controls (`test_live_integration.py`):** All **9/9** parametrized negative controls failed deterministically on their exact target invariant and reason code.
5. **Qdrant `wait=false` vs `wait=true` Deletion Check:** `wait=true` provides synchronous write acknowledgment (`I4` `PASS` across all 5 benchmark repetitions); `test_live_wait_false_delete_consistency_check` verifies `wait=false` completes cleanly without masking contract verdicts (in single-node localhost Qdrant, `wait=false` completed before the subsequent HTTP probe in our test run; stale-index behavior was deterministically verified via `skip_delete_in_qdrant` and stale Redis cache).

---

## 5. Benchmark Measurements ([m2_benchmarks.json](file:///e:/GitHub%20Projects/TenantGuard/reports/m2_benchmarks.json))

Matched workload (`strict_isolation_v1.json`, `5` strict repetitions + `2 x 6 = 12` negative-control runs):

- **Strict Repeatability:** `strict_pass_rate = 1.0` (`5/5` `PASS`)
- **Negative-Control Detection Repeatability:** `negative_control_detection_rate = 1.0` (`12/12` `FAIL`)

| Metric | Samples (`n`) | Median (ms) | Min (ms) | Max (ms) | Stdev (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `qdrant_retrieval_ms` | 105 | 1.9146 | 1.4730 | 10.5324 | 1.9720 |
| `openfga_list_objects_ms` | 105 | 1.8390 | 1.3010 | 12.3351 | 1.9806 |
| `openfga_check_ms` | 510 | 1.6705 | 1.0847 | 9.2836 | 1.4566 |
| `redis_cache_hit_ms` | 5 | 0.5619 | 0.3961 | 0.7661 | 0.1595 |
| `redis_cache_miss_ms` | 20 | 0.5389 | 0.4644 | 1.0952 | 0.1515 |
| `context_authz_overhead_ms` | 110 | 8.1809 | 0.0007 | 30.8510 | 7.0114 |
| `revocation_enforcement_ms` | 10 | 3.3230 | 2.8115 | 4.7091 | 0.5438 |
| `full_conformance_suite_ms` | 5 | 496.5669 | 439.6394 | 585.9786 | 52.8244 |

---

## 6. Offline & Live Verification Summary

- **Windows Offline (`uv run ruff check src tests`, `uv run mypy src tests`, `uv run pytest -v -m "not live"`):** `ruff` 0 errors, `mypy --strict` 24 files clean, **33 passed** (12 live deselected).
- **Ubuntu-24.04 WSL2 Offline (without `--extra live`):** **33 passed** in 2.56s.
- **Ubuntu-24.04 WSL2 Live (`TENANTGUARD_RUN_LIVE=1 uv run --no-sync pytest -v -m live`):** **12 passed** in 15.96s (0 skipped, 0 failed).

---

## 7. Independent Cleanup Audit

- **Pre-Teardown Application State (after all tests, CLI runs, and 5-run benchmark):**
  - Qdrant `/collections`: `{"result":{"collections":[]}}` (`0` leftover collections)
  - OpenFGA `/stores`: `{"stores":[]}` (`0` leftover stores)
  - Redis `DBSIZE`: `0` (`0` leftover keys)
- **Post-Teardown Docker Audit (`docker compose -p tenantguard_m2 -f docker/compose.yaml down --remove-orphans`):**
  - `docker ps -a`: `0` containers remaining
  - `docker network ls`: only default `bridge`, `host`, `none`
  - `docker volume ls`: `0` volumes
  - Unrelated Docker resources: none modified or removed; pulled digest-pinned images remain intact locally.

---

## 8. Explicit Limitations & Remaining Release Blockers (M3)

### Limitations
1. Single-node localhost container topology does not induce multi-node Raft/shard replication skew; async deletion lag was reproduced deterministically via `skip_delete_in_qdrant` and uninvalidated Redis caching.
2. Synthetic 16-dim unit-normalized embeddings and small corpora (`18` docs / `36` chunks per run) validate functional isolation invariants, not million-vector ANN HNSW tail performance.
3. Only Qdrant + OpenFGA + Redis are integrated in `v0.1.0`; pgvector, Chroma, Milvus, SpiceDB, and LLM output-layer testing remain out of scope.

### Remaining Release Blockers for M3
1. **Self-Security Audit:** Static review of container/HTTP client handling, error sanitization, and lockfile integrity.
2. **CI Pipeline (`.github/workflows/`):** Automated GitHub Actions workflow running offline `ruff`, `mypy`, and `pytest` (and gated live smoke verification).
3. **Final Packaging & Release Polish:** Clean CLI help/SARIF or report ergonomics if needed, `CHANGELOG` / `LICENSE` verification, and `v0.1.0` release checklist.
