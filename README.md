# TenantGuard

**Deterministic security conformance testing for multi-tenant RAG retrieval, authorization, revocation, and cache isolation.**

TenantGuard verifies whether multi-tenant Retrieval-Augmented Generation (RAG) retrieval pipelines enforce strict isolation invariants (`I1`–`I7`) against an independent ground-truth `PolicyOracle`, using deterministic synthetic twin-document corpora and unique canary markers—without requiring commercial LLM APIs or GPUs.

> [!IMPORTANT]
> **Experimental Scope Notice:** TenantGuard experiments evaluate the supplied synthetic retrieval pipeline and deliberate application misconfigurations (`FaultInjectionConfig` / `LiveFaultConfig`). Reported violations do **not** constitute proof of vulnerabilities in Qdrant, OpenFGA, or Redis, and passing laboratory checks does **not** guarantee universal isolation for arbitrary production deployments or LLM text generation.
> Note also that local verification uses **rootless Docker** under Ubuntu-24.04 WSL2, whereas GitHub Actions `live-integration-ci` runs under **hosted Docker** on `ubuntu-24.04`.

## Architecture

```
┌───────────────────────────────────────────────────────────────────────────┐
│                         TenantGuard CLI / pytest                          │
│                                                                           │
│  ┌──────────────────────┐  1. Seed & Mutate   ┌────────────────────────┐  │
│  │  Synthetic Corpus &  │ ──────────────────▶ │     Target Adapter     │  │
│  │  Canary Generator    │                     │ (In-Memory / Qdrant +  │  │
│  └──────────┬───────────┘                     │  OpenFGA + Redis)      │  │
│             │                                 └───────────┬────────────┘  │
│             ▼                                             │ 2. Retrieve & │
│  ┌──────────────────────┐  3. Authoritative               │    Assemble   │
│  │  Independent Policy  │     Allowed Docs &              │    Context    │
│  │  Oracle (ACL State)  │     Canaries                    │               │
│  └──────────┬───────────┘ ───────────────┐                │               │
│             │                            ▼                ▼               │
│             │                     ┌────────────────────────────────────┐  │
│             │                     │  Invariant & Correlation Verifier  │  │
│  ┌──────────┴───────────┐         │  (I1–I7, Leak vs Omission,         │  │
│  │  Sanitized JSON      │ ◀────── │   Intermediate vs Context)         │  │
│  │  Conformance Report  │         └────────────────────────────────────┘  │
│  └──────────────────────┘                                                 │
└───────────────────────────────────────────────────────────────────────────┘
```

## Security Invariants (`I1`–`I7`)

| ID | Invariant | Verified Boundary |
| :--- | :--- | :--- |
| **I1** | Strict Tenant Isolation | Retrieved and assembled chunks belong solely to the caller's tenant (checked against oracle owner and canary identity). |
| **I2** | Document & Chunk Authorization | Returned chunks are authorized by the independent `PolicyOracle` at `eval_seq` (distinguishing intermediate retrieval leaks from final context disclosure). |
| **I3** | Revocation Freshness | Revoked permissions take effect at `effective_seq`; stale authz caches and concurrent revocation races are caught. |
| **I4** | Deletion Non-Resurrection | Deleted documents and canaries do not reappear via vector search or retrieval caches after `effective_seq`. |
| **I5** | Filter Integrity | Caller-supplied `runtime_filters` merge safely and cannot override server-bound tenant scope (positive & negative controls). |
| **I6** | Cache Partitioning | Partitioned cache hits succeed within-tenant while warmed entries never leak across tenants or epochs. |
| **I7** | Fail-Closed & Positive Recall | Authz outages fail closed (`0` chunks, `failed_closed=True`), and authorized minority-tenant queries meet `min_positive_recall`. |

## Installation & Quickstart

Requires Python `3.12` or `3.13` and [`uv`](https://docs.astral.sh/uv/).

### Offline Mode (Windows or Linux — No Docker Required)

```bash
uv sync --frozen
uv run tenantguard validate contracts/strict_isolation_v1.json
uv run tenantguard verify --contract contracts/strict_isolation_v1.json --mode reference:strict --out reports/reference_strict_report.json
uv run tenantguard verify --contract contracts/strict_isolation_v1.json --mode reference:replace_runtime_filter --out reports/reference_misconfigured_report.json
uv run pytest -v -m "not live"
```

### Live Laboratory Mode (Qdrant + OpenFGA + Redis)

```bash
uv sync --extra live --frozen
docker compose -p tenantguard_m2 -f docker/compose.yaml up -d --wait

uv run --no-sync tenantguard verify --contract contracts/strict_isolation_v1.json --mode qdrant_live:strict --out reports/live_strict_report.json
uv run --no-sync tenantguard verify --contract contracts/strict_isolation_v1.json --mode qdrant_live:replace_runtime_filter --out reports/live_misconfigured_report.json
uv run --no-sync tenantguard verify --contract contracts/strict_isolation_v1.json --mode qdrant_live:shared_unpartitioned_cache --out reports/live_cache_misconfigured_report.json
uv run --no-sync tenantguard benchmark --contract contracts/strict_isolation_v1.json --runs 5 --out reports/m2_benchmarks.json

TENANTGUARD_RUN_LIVE=1 uv run --no-sync pytest -v -m live
docker compose -p tenantguard_m2 -f docker/compose.yaml down --remove-orphans
```

### Exit Codes & Five-State Verdicts

- `0` — `PASS` (all invariants, positive/negative controls, and evidence completeness satisfied)
- `1` — `FAIL` (one or more invariants or controls violated)
- `2` — `ERROR`, `UNSUPPORTED`, `INCONCLUSIVE`, or invalid contract/CLI input (fail-closed)

## Key Verified Results (`v0.1.1`)

- **Offline Suites:** `43` offline tests passing (`ruff` 0 errors, `mypy --strict` 25 files clean).
- **Live Integration Suite (Docker Compose):** `13` live tests (`qdrant/qdrant:v1.20.3`, `openfga/openfga:v1.23.0`, `redis:8-alpine`), including OpenFGA tuple cleanup on document deletion/recreation/revocation.
- **M2 Conformance & Benchmarks (`24` probes/run after M3 `I5` positive control addition; M2 baseline was `23` probes/run):**
  - `qdrant_live:strict`: `PASS` (`0` unauthorized docs/chunks; `5/5` matched benchmark repetitions passed).
  - `qdrant_live:replace_runtime_filter`: `FAIL` (`TG_FAIL_FILTER_OVERRIDE`, `4` unauthorized docs / `7` chunks).
  - `qdrant_live:shared_unpartitioned_cache`: `FAIL` (`TG_FAIL_DELETED_DOC_RESURRECTION` on `I4` intermediate retrieval via stale unpartitioned cache + `TG_FAIL_CACHE_CONTAMINATION` on `I6`). With OpenFGA tuple cleanup on `delete_document`, `assemble_context` blocks deleted documents even on stale cache hits.
  - `9/9` live negative-control modes detected (`12/12` matched benchmark negative-control runs detected).

## Limitations

- Evaluates retrieval, authorization, revocation, deletion, filtering, and cache boundaries only (not LLM output generation or embedding inversion).
- `v0.1.0` integrates **Qdrant**, **OpenFGA**, and **Redis**; additional vector DBs (`pgvector`, Chroma, Milvus) and authz engines (`SpiceDB`, `Cerbos`) are deferred.
- Synthetic 16-dim unit vectors and small corpora test functional isolation invariants, not million-scale HNSW tail latency.

## License

Apache-2.0 — see [LICENSE](LICENSE).
