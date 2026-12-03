# TenantGuard Roadmap

## Completed (v0.1.0)

- **P0 — Research & Scope Selection:** Prior-art audit across vector DBs, RAG frameworks, authz engines, and AI security tools; selected Direction A (RAG Isolation Conformance Framework).
- **M1 — Core Isolation Conformance Engine:** Contracts, synthetic twin-corpus generator, independent `PolicyOracle`, `I1`–`I7` invariant evaluators, in-memory reference harness, CLI, and 33 offline tests.
- **M2 — Live Integrations & Benchmarking:** Digest-pinned Qdrant (`v1.20.3`), OpenFGA (`v1.23.0`), and Redis (`8-alpine`) laboratory, live positive/negative control experiments, and matched-workload latency/repeatability benchmarks.
- **M3 — Final Audit & v0.1.0 Release:** Targeted security audit and regression tests, dependency/license checks, GitHub Actions CI (offline matrix + live integration job), packaging verification, and public `v0.1.0` release.

## Post-v0.1.0 Candidates (Not Yet Scheduled)

- Additional vector database adapters (`pgvector` + PostgreSQL RLS, Chroma, Milvus) implementing `RetrievalAdapter`.
- Additional authorization adapters (SpiceDB with `ZedToken`, Cerbos `PlanResources`).
- SARIF report export for GitHub Code Scanning integration.
