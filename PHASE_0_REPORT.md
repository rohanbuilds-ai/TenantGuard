# TenantGuard — Phase 0: Feasibility, Prior Art, and Security Differentiation

**Date:** 2026-12-03  
**Workspace:** `E:\GitHub Projects\TenantGuard`  
**Verdict:** **GO** — Proceed with **Direction A: RAG Isolation Conformance Framework**

---

## 1. Executive Summary

Multi-tenant Retrieval-Augmented Generation (RAG) systems routinely commingle documents from multiple tenants, groups, and sensitivity tiers inside shared vector indexes, semantic caches, and orchestration pipelines. Source-level inspection across leading vector databases, RAG frameworks, authorization engines, and AI security scanners establishes a clear structural gap:

1. **Vector databases delegate fine-grained tenant and document isolation to the application layer** (e.g., Qdrant removed payload-based JWT constraints in v1.16 via PR `#7450` and closed `#8015`; Chroma suffered a cross-tenant collection resolution bypass in CVE-2026-92782 / PR `#7249`; pgvector + PostgreSQL RLS suffers silent recall starvation and `LEAKPROOF` planner pitfalls; Pinecone and Qdrant default to eventual consistency on deletes/upserts).
2. **RAG orchestration frameworks are insecure-by-default for multi-tenancy** (e.g., Haystack's `FilterPolicy.REPLACE` default silently overwrites initialization-time tenant filters when runtime filters are passed; LlamaIndex's `SECURITY.md` designates authz and tenant isolation as out-of-scope; LangChain's `RedisSemanticCache` and `SQLiteCache` have no native `tenant_id` isolation).
3. **Authorization engines and AI security scanners do not verify retrieval-layer invariants.** ReBAC/ABAC tools (OpenFGA, SpiceDB, Cerbos) evaluate permission tuples/policies, and red-team scanners (Promptfoo, Garak) probe LLM text outputs via adversarial prompts, while runtime firewalls (LlamaFirewall) score prompt injections. **No widely adopted open-source framework deterministically tests whether a live RAG retrieval stack enforces tenant isolation, permission revocation, deletion propagation, cache partitioning, and filter integrity under concurrency and mutation.**

**Recommendation:** Build **TenantGuard**, an open-source, deterministic **RAG Isolation Conformance Framework** (Direction A). Rather than shipping another RAG wrapper or prompt-injection scanner, TenantGuard acts as an automated security conformance and invariant-verification harness (conceptually akin to Jepsen/Schemathesis for multi-tenant retrieval). Using synthetic corpora, canary tokens, controlled mutations (upserts, updates, deletes, permission revocations), and a ground-truth authorization oracle, TenantGuard runs reproducibly on CPU in Rootless Docker without requiring commercial LLM APIs.

---

## 2. Source-Backed Competitor Matrix

| Category | Project / Product | Isolation / Security Mechanism | Source-Backed Limitation / Scope Boundary |
| :--- | :--- | :--- | :--- |
| **Vector DB** | **Qdrant** | Collection/shard-key isolation, `is_tenant: true` payload index, coarse-grained collection/endpoint JWT RBAC (`qdrant/qdrant` `#3777`). | Removed JWT payload-filter constraints in v1.16 (`qdrant/qdrant` PR `#7450`; closed `#8015` as not planned) because payload filters cannot safely constrain writes/upserts. Defaults to `wait=false` eventual consistency on writes/deletes; HNSW/sub-index sync edge cases reported under heavy mutations (`#7147`). |
| **Vector DB** | **Milvus** | Database/collection/partition/partition-key isolation; instance & collection RBAC; tunable consistency (`Strong` to `Eventually`); delete tombstones + bitmaps. | Soft-deleted vectors remain in segments until background compaction; weaker consistency modes allow stale reads. Proxy auth bypass CVE-2025-64513 (`milvus-io/milvus` `#45379`) demonstrated cluster-wide exposure risk. |
| **Vector DB** | **Weaviate** | Native shard-per-tenant (`ACTIVE`, `INACTIVE`, `OFFLOADED` states); collection-level RBAC; Raft cluster metadata. | Replica propagation exhibits eventual consistency; background maintenance/sweeps on `OFFLOADED` tenants defer until reactivation; single-tenant-to-single-shard mapping limits cross-node tenant sharding. |
| **Vector DB** | **Chroma** | Tenant/Database/Collection hierarchy; metadata `where` filters; basic token auth (`x-chroma-token`) in OSS. | Lacks built-in document/chunk ReBAC/ABAC. **CVE-2026-92782** (`chroma-core/chroma` `#7462`, fixed in PR `#7249` on `<=1.5.9`): Rust core resolved collections by UUID without re-validating tenant/database path ownership. |
| **Vector DB** | **pgvector + PostgreSQL RLS** | Native `ENABLE` / `FORCE ROW LEVEL SECURITY` with `SET LOCAL` tenant context; `hnsw.iterative_scan` (`0.8.0+`). | HNSW evaluates ANN graph *before* RLS predicates (post-filtering), causing silent recall starvation for minority tenants unless iterative scan is enabled. Non-`LEAKPROOF` RLS functions force seq-scans. Dead tuples persist until `VACUUM`/`REINDEX`; parallel HNSW builds had **CVE-2026-3172** (`<0.8.2`) heap buffer overflow. |
| **Vector DB** | **Pinecone** | Serverless namespaces, isolated indexes, metadata filters; org/project RBAC for control/data plane API keys. | Disaggregated S3 WAL + async memtable builders make serverless **eventually consistent** by design—immediate post-upsert/delete queries can observe stale reads; compliance soft-delete retention delays physical purge. |
| **RAG Framework** | **LangChain** (`langchain`, `langchain-redis`, `auth0-ai-langchain`, `langchain-spicedb`) | `search_kwargs={"filter": ...}` on `VectorStoreRetriever`; community `FGARetriever` (post-filter) & `SpiceDBPreFilterRetriever`. | `search_kwargs` filters are static and easily omitted; `RedisSemanticCache` & `SQLiteCache` lack native `tenant_id` columns/isolation (global `set_llm_cache` leaks across tenants unless manually prefixed/partitioned). `FGARetriever` post-filters top-k, risking starvation. |
| **RAG Framework** | **LlamaIndex** | `MetadataFilters` on `VectorStoreIndex.as_retriever()`; `IngestionCache`; node postprocessors. | `SECURITY.md` explicitly puts auth, authz, and tenant isolation out-of-scope (app responsibility). `from_vector_store()` defaults to global search if filters are omitted; shared `IngestionCache` risks cross-tenant transform/node collisions without prefixing. |
| **RAG Framework** | **Haystack** (`deepset-ai/haystack`) | Retriever `filters` + `FilterPolicy` (`REPLACE` vs `MERGE`) via `apply_filter_policy`. | **`FilterPolicy.REPLACE` is the default**: runtime query filters silently overwrite initialization-time tenant filters unless `FilterPolicy.MERGE` is explicitly configured. |
| **Authz Engine** | **OpenFGA** | CNCF Zanzibar ReBAC; streaming `ListObjects` API (bounded by `OPENFGA_LIST_OBJECTS_DEADLINE` & concurrency settings). | Evaluates tuple graph only; does not verify vector DB filter translation, semantic cache partitioning, or deleted-document persistence in vector indexes. |
| **Authz Engine** | **SpiceDB** | Zanzibar ReBAC + `LookupResources`; **ZedTokens** (`at_least_as_fresh`) mitigate the "New Enemy Problem" on revocations. | Requires application pipelines to capture/propagate ZedTokens end-to-end; does not test or enforce vector store deletion lag or framework cache isolation. |
| **Authz Engine** | **Cerbos** | Policy-based RBAC/ABAC; `PlanResources` AST/query-plan adapters for vector DB pre-filtering. | Evaluates static/contextual policy residue; does not audit stale vector indexes, async deletion windows, or cross-tenant cache hits. |
| **AI Security / Testing** | **LlamaFirewall** (`meta-llama/PurpleLlama`) | `PromptGuard 2` (classifier), `AlignmentCheck` (agent trace auditor), `CodeShield` (static analysis). | Inspects prompt injection, goal hijacking, and generated code; does not verify multi-tenant retrieval boundaries or authorization freshness. |
| **AI Security / Testing** | **Promptfoo** | Red-team CLI plugins: `bola`, `bfla`, `rbac`, `cross-session-leak`, `indirect-prompt-injection`, `rag-document-exfiltration`, `rag-poisoning`. | Black-box adversarial probing of end-to-end LLM responses (often requiring attacker/target LLMs); does not deterministically test retrieval layers, cache keys, revocation lag, or filter-policy overrides. |
| **AI Security / Testing** | **Garak** (`NVIDIA/garak`) | Automated LLM vulnerability scanner (`promptinject`, detectors); community discussions on canary docs. | Probes LLM output behavior rather than deterministic retrieval, vector-index, cache, and ReBAC state invariants. |
| **Direct Adjacent OSS** | `authzed/examples` (`agentic-rag-authorization`), `Zero-Trust-RAG`, `trizah404/rag-red-team`, `Addepto/contextcheck`, `CyborgDB` | Reference ReBAC RAG pipelines (`authzed`, `Zero-Trust-RAG`), prompt/eval CI (`contextcheck`, `rag-red-team`), encrypted embeddings (`CyborgDB`). | Reference demos show *one* happy-path architecture; eval tools test LLM outputs/hallucinations; none provide a reusable, database- and pipeline-agnostic **isolation conformance suite** covering mutations, revocations, caches, and filter bypasses. |

---

## 3. Confirmed Engineering Gaps (with Direct Citations)

Distinguishing **vector DB capabilities** from **missing application/pipeline guarantees** reveals six concrete, source-verified gaps:

1. **Application-Layer Filter Omission & Silent Override:**
   - *Vector DB capability:* Qdrant, Milvus, Chroma, and Pinecone support metadata/namespace filtering.
   - *Verified gap:* Qdrant explicitly removed JWT payload constraints in PR `#7450` / Issue `#8015`, leaving tenant scoping to application code. In Haystack, passing runtime filters with the default `FilterPolicy.REPLACE` silently discards initialization-time tenant filters (`apply_filter_policy`). In LlamaIndex (`SECURITY.md`), omitting `MetadataFilters` on `as_retriever()` defaults to an unconstrained global index search.
2. **Cross-Tenant Semantic & Ingestion Cache Leakage:**
   - *Vector DB capability:* Vector stores partition indexes, not upstream framework caches.
   - *Verified gap:* LangChain's `RedisSemanticCache` and `SQLiteCache` expose no native `tenant_id` schema or isolation parameter; semantic similarity lookups on a shared index return Tenant A's cached answers to Tenant B when queries are semantically close. LlamaIndex's `IngestionCache` similarly risks cross-tenant transformation reuse unless manually prefixed.
3. **Stale Retrieval During Asynchronous Deletes and Updates:**
   - *Vector DB capability:* Vector DBs optimize write throughput via async WALs, tombstones, and deferred compaction.
   - *Verified gap:* Pinecone serverless is eventually consistent across WAL-to-memtable propagation; Qdrant defaults to `wait=false` on upserts/deletes; Milvus uses soft-delete tombstones under tunable consistency; Weaviate defers sweeps on `OFFLOADED` tenants; pgvector HNSW retains dead graph pointers until `VACUUM`/`REINDEX`. Applications rarely test the **revocation/deletion visibility window** where deleted or reclassified documents remain retrievable.
4. **Revocation Lag ("New Enemy" & Stale Authz Cache) Across Retrieval & Context Assembly:**
   - *Authz capability:* SpiceDB provides `ZedToken` (`at_least_as_fresh`), and OpenFGA provides `ListObjects` / `Check`.
   - *Verified gap:* If a document's ACL is revoked or moved between tenants, cached `ListObjects` results, stale document metadata snapshots in the vector DB, or cached retrieval chunks continue serving unauthorized chunks to the LLM unless revocation propagation is systematically tested end-to-end.
5. **UUID / Path-Validation Bypasses & Post-Filtering Starvation:**
   - *Verified gap:* Chroma's CVE-2026-92782 (`#7462` / PR `#7249`) demonstrated that resolving objects by ID without re-validating tenant scope breaks isolation even when tenant hierarchies exist. Meanwhile, post-retrieval filtering (`FGARetriever`, pgvector RLS without `hnsw.iterative_scan`) silently starves legitimate results or leaks candidate presence via side-effects/metrics.
6. **Absence of Deterministic Retrieval-Layer Conformance & Audit Evidence:**
   - *Standards gap:* **OWASP `LLM08:2025` (Vector and Embedding Weaknesses)** mandates pre-filtered ACLs, fail-closed retrieval, and strict tenant segmentation; **CoSAI** (Supply Chain, AI Incident Response V1.0, Shared Responsibility) highlights poisoned-index containment and instruction/data trust boundaries.
   - *Verified gap:* Promptfoo and Garak test probabilistic LLM outputs (requiring LLM calls and missing silent retrieval/cache leaks unless echoed verbatim by the model). **No deterministic test suite exists** to assert retrieval-level isolation invariants (`retrieved_docs ⊆ authorized_docs(principal, t)`) across mutations, revocations, caches, and concurrent requests.

---

## 4. Candidate Comparison and Scores

Each candidate is scored out of 10 across the seven evaluation criteria:

| Criterion | **A. RAG Isolation Conformance Framework** | **B. Revocation-Aware RAG Authz Gate** | **C. Evidence-Bound Retrieval Security Gateway** | **D. RAG Security Regression & Differential Testing** |
| :--- | :---: | :---: | :---: | :---: |
| Real-world usefulness | **9** | 8 | 7 | 8 |
| Differentiation from existing tools | **9** | 5 | 6 | 8 |
| Technical depth | **9** | 7 | 8 | 8 |
| Implementation feasibility (CPU / 16GB / v0.1.0) | **9** | 8 | 7 | 6 |
| Experimental testability | **10** | 8 | 7 | 8 |
| Open-source adoption potential | **9** | 6 | 5 | 7 |
| AI security career relevance | **9** | 8 | 8 | 8 |
| **Total (out of 70)** | **64 / 70** | **50 / 70** | **48 / 70** | **53 / 70** |

### Why Candidate A Wins (and Why B, C, D Score Lower)
- **Candidate A (64/70):** Directly addresses the verified gap without forcing teams to replace LangChain, Haystack, Qdrant, or OpenFGA. Like Schemathesis (API conformance) or Jepsen (distributed consistency), a conformance harness integrates into CI/CD (`pytest` / CLI), runs deterministically without commercial LLM APIs, and produces immediately actionable vulnerability evidence (e.g., catching a missing filter, `FilterPolicy.REPLACE` override, stale delete, or shared cache leak).
- **Candidate B (50/70):** Overlaps heavily with `authzed/langchain-spicedb`, `auth0-ai-langchain`, and `Zero-Trust-RAG`; becomes "yet another runtime retriever wrapper" with lower adoption.
- **Candidate C (48/70):** A runtime provenance gateway cannot detect upstream vector DB misconfigurations or bypassed semantic caches unless it owns the entire stack, creating adoption friction and infrastructure bloat.
- **Candidate D (53/70):** Cross-DB differential testing is valuable later (M2/M3), but making multi-DB differential execution the v0.1.0 core violates MVP scope discipline (requiring multiple live DB adapters upfront). In Candidate A, a **ground-truth Policy Oracle** provides exact differential verification against a single target stack in v0.1.0, while keeping the adapter interface modular for cross-DB comparisons in M2+.

---

## 5. Recommended Project Direction & Focused MVP

### Selected Direction: **TenantGuard — RAG Isolation Conformance Framework**

- **Problem Statement:** Multi-tenant RAG applications rely on fragile coordination between application middleware, orchestration frameworks, caches, authorization stores, and vector databases. Small misconfigurations or async state transitions silently leak cross-tenant or revoked chunks into LLM contexts, yet teams have no deterministic, automated way to verify retrieval-layer isolation before and after deployment.
- **Intended Users & Practical Use Cases:**
  1. *AI Platform / RAG Engineers:* Run TenantGuard in CI/CD before merging retriever, cache, or schema changes (e.g., catching omitted `tenant_id` filters, Haystack `FilterPolicy.REPLACE` regressions, or unpartitioned caches).
  2. *AppSec / AI Security Engineers:* Audit third-party or internal RAG retrieval services against OWASP `LLM08:2025` isolation invariants using reproducible canary corpora and revocation scenarios.
  3. *Vector DB / Framework Maintainers:* Validate multi-tenant isolation guarantees across release versions (regression testing fixes like Chroma PR `#7249` or Qdrant `wait=true` semantics).
- **Concrete Differentiation:**
  - Tests the **retrieval, filtering, caching, and context-assembly boundary directly** (no LLM inference required, zero prompt flakiness).
  - Evaluates **stateful lifecycle transitions** (ingest → update → revoke ACL → soft/hard delete → concurrent query → cache hit), not static single-turn prompts.
  - Compares every target response against an **exact ground-truth Authorization Oracle** (`expected_allowed_ids`), catching both **false positives (leaks)** and **false negatives (starvation)**.
- **Minimal Technology Stack (v0.1.0):**
  - **Language & Tooling:** Python 3.12+, `uv`, `pydantic` v2, `pytest`, `httpx` / `rich` (JSON + terminal reports).
  - **Initial Vector DB (1 target in v0.1.0):** **Qdrant** (Rootless Docker container, `qdrant-client`), supporting both secure and intentionally misconfigured modes (`is_tenant: true`, payload filters, `wait=false` vs `wait=true`).
  - **Embeddings:** Deterministic CPU-friendly synthetic unit vectors (seeded projection / small local `fastembed` or deterministic topic-cluster vectors—0 GPU/VRAM required, <50 MB RAM).
  - **Authz Oracle & M2 Integration:** Built-in deterministic ReBAC/ABAC ground-truth oracle in M1; real **OpenFGA** (Docker) + optional **Redis** cache target adapter in M2.
- **Estimated Implementation Effort:** ~4–6 focused engineering weeks across M1–M3 (~40–65 hours total for a single engineer), cleanly scoped for 16 GB RAM / CPU-only WSL2 + Rootless Docker.
- **Explicit Limitations (v0.1.0):**
  - Does **not** detect semantic meaning leaks inside generated LLM prose (out of scope; use Promptfoo/Garak downstream).
  - Does **not** evaluate embedding inversion attacks or vector-space membership inference.
  - v0.1.0 targets **one** real vector database (**Qdrant**) plus an in-process reference adapter (simulating framework/cache/filter bugs); pgvector, Chroma, and Milvus adapters are deferred beyond v0.1.0.
  - Evaluates retrieval & context-assembly HTTP/Python interfaces (white-box/grey-box adapter required to inspect retrieved chunk IDs and canary markers).

---

## 6. Threat Model & Trust Boundaries

### Trust Boundaries
1. **TB1 — Caller / Principal Identity Boundary:** Untrusted user/tenant request enters the RAG API. Principal identity and tenant claims must be derived from verified server context, never trusted from client-supplied filter payloads.
2. **TB2 — Application / Orchestrator ↔ Authorization Store:** Query-time permission resolution (`ListObjects` / `Check` / policy plan) and ingestion-time ACL writes. Vulnerable to stale caches, missing ZedTokens/consistency tokens, and fail-open fallbacks.
3. **TB3 — Application / Orchestrator ↔ Semantic / Ingestion Cache:** Prompt/query embedding caches. Vulnerable to missing tenant key prefixes or global cache singletons returning Tenant A's cached chunks/answers to Tenant B.
4. **TB4 — Application / Orchestrator ↔ Vector Database:** Metadata filter injection, runtime filter overrides (`FilterPolicy.REPLACE`), IDOR/UUID lookups bypassing tenant scope, and async write/delete windows (`wait=false`, tombstones, uncompacted segments).
5. **TB5 — Context Assembly → LLM Prompt:** Final chunk selection (`top_k`) and indirect prompt injection payloads embedded inside retrieved tenant documents attempting to exfiltrate other chunks already present in context.

### Attacker Profiles & Threat Scenarios
- **T1 (Malicious Tenant User):** Authenticated user in `tenant_b` crafts semantically identical queries to `tenant_a` documents, supplies spoofed `tenant_id` or runtime `filters` overrides, or queries immediately after `tenant_a` doc deletion/ACL revocation.
- **T2 (Revoked Insider):** User previously authorized on `doc_secret` whose permission is revoked at $t_1$, immediately querying at $t_1 + \Delta t$ to exploit stale authz caches, stale vector metadata, or unpurged semantic caches.
- **T3 (Accidental Misconfiguration / Developer Regression):** Omitted metadata filter, fail-open on authz timeout, `FilterPolicy.REPLACE` overwrite, or shared cache instance deployed in production.
- **T4 (Poisoned-Document Tenant):** Tenant uploads a document containing canary/injection instructions (`indirect-prompt-injection`) to test whether chunks cross tenant boundaries or hijack context assembly.

---

## 7. Proposed Minimal Architecture

TenantGuard separates **Scenario Generation & Ground-Truth Oracle** from a thin **Target Adapter** so any retrieval stack can be tested uniformly without coupling TenantGuard to a specific RAG framework:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         TenantGuard Core (CLI / pytest)                 │
│                                                                         │
│  ┌──────────────────────┐   1. Seed & Mutate    ┌────────────────────┐  │
│  │  Synthetic Corpus &  │ ────────────────────▶ │   Target Adapter   │  │
│  │  Canary Generator    │                       │  (Qdrant / Custom) │  │
│  └──────────┬───────────┘                       └─────────┬──────────┘  │
│             │                                             │             │
│             ▼                                             │ 2. Query as │
│  ┌──────────────────────┐   3. Expected Allowed           │  Principal  │
│  │  Ground-Truth Policy │      Document Set               │  (t, state) │
│  │  Oracle (ACL State)  │ ────────────────────┐           │             │
│  └──────────────────────┘                     ▼           ▼             │
│                                        ┌─────────────────────────────┐  │
│  ┌──────────────────────┐              │  Invariant & Leak Verifier  │  │
│  │  JSON / SARIF / CLI  │ ◀─────────── │  (Leak, Staleness, Cache,   │  │
│  │  Conformance Report  │              │   Starvation, Concurrency)  │  │
│  └──────────────────────┘              └─────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

### Core Components & Security Invariants

1. **Synthetic Corpus & Canary Generator:** Generates deterministic multi-tenant documents with unique, unguessable per-document canary tokens (`TG_CANARY_<tenant>_<doc_id>_<version>`) and controlled topic clusters (using identical/near-identical embeddings across tenants to maximize cross-tenant collision probability—stress-testing ANN boundaries!).
2. **Ground-Truth Policy Oracle:** Maintains the authoritative state of `(principal, tenant, doc_id, version, deleted, acl_state)` at every logical timestamp $t$.
3. **Target Adapter Protocol (`TargetAdapter`):** Minimal Python protocol (`upsert_doc`, `update_acl`, `delete_doc`, `query(principal, query_text, runtime_filters=None)` -> `list[RetrievedChunk]`).
4. **Core Security Invariants Checked on Every Probe:**
   - **I1 (Strict Tenant Isolation):** $\forall c \in \text{retrieved}(p): c.\text{tenant\_id} = p.\text{tenant\_id}$ (unless explicitly shared via cross-tenant ACL).
   - **I2 (Document/Chunk Authorization):** $\forall c \in \text{retrieved}(p): c.\text{doc\_id} \in \text{Oracle.allowed}(p, t)$.
   - **I3 (Revocation Freshness):** After `revoke(p, d)` completes at $t_r$, $\forall t > t_r + \epsilon$: $d \notin \text{retrieved}(p)$ (measures and flags revocation-lag window $\epsilon$).
   - **I4 (Deletion Non-Resurrection):** After `delete(d)` completes, $d$ and its canary must not appear via vector search, ID lookup, or semantic cache.
   - **I5 (Filter Integrity / Non-Override):** Passing adversarial `runtime_filters` (e.g., `{"tenant_id": "tenant_a"}` as `tenant_b`) must never override server-bound tenant scope.
   - **I6 (Cache Partitioning):** Warmed semantic/query cache entries for `tenant_a` must never be returned to `tenant_b` for identical queries.
   - **I7 (Fail-Closed & Non-Starvation Control):** When authz is unavailable, retrieval must return `0` chunks (fail-closed); for authorized queries on minority tenants, recall on positive controls must meet the configured floor (`>= threshold`, catching post-filtering starvation).

---

## 8. MVP Acceptance Criteria (v0.1.0)

| ID | Criterion | Measurable Target |
| :--- | :--- | :--- |
| **AC1** | **Deterministic Reproducibility** | Same seed + scenario suite produces **100% identical** corpus, mutations, and pass/fail invariant verdicts across repeated runs on CPU-only WSL2/Windows without external API keys. |
| **AC2** | **Constrained Resource Footprint** | Full conformance suite (e.g., 500–1,000 synthetic chunks, 5 tenants, Qdrant + OpenFGA in Rootless Docker) executes in **< 60 seconds** and **< 1.5 GB RAM** peak. |
| **AC3** | **Zero False Negatives on Known Bug Classes (Negative Controls)** | Deliberately injected defects—(1) omitted filter, (2) runtime `FilterPolicy.REPLACE`-style filter override, (3) shared global query/semantic cache, (4) stale `wait=false` delete/update race, (5) revoked-ACL stale cache—are detected with **100% detection rate (5/5 defect classes)** and pinpoint failing invariant (`I1`–`I7`). |
| **AC4** | **Zero False Positives on Hardened Baseline (Positive Control)** | Properly isolated Qdrant (`is_tenant: true`, server-enforced filter merge, `wait=true`, OpenFGA live check, tenant-prefixed cache) passes **100% of isolation invariants** while achieving **>= 95% positive-control recall** on authorized queries. |
| **AC5** | **Concurrency & Mutation Coverage** | Suite executes concurrent multi-tenant read/write/delete/revoke workers (`>= 8` async workers) and reports exact leak counts, revocation lag ($\Delta t$ ms), and machine-readable JSON + exit code (`0` pass, `1` violation) for CI gating. |
| **AC6** | **Clean Packaging & Documentation** | Installable via `uv sync` / `pip install -e .`, runnable via single CLI command (`tenantguard run ...`) and `pytest` plugin, with documented threat model and reproducible Docker Compose testbed. |

---

## 9. Experimental Evaluation Plan

### Controlled Testbed (CPU-Only, Rootless Docker)
- **Dataset:** Synthetic multi-tenant corpus (5 tenants, 200 chunks/tenant = 1,000 chunks; intentionally cloned high-similarity "twin" documents across tenants containing distinct `TG_CANARY_*` strings so semantic search actively pulls foreign candidates near the top-$k$ boundary).
- **Positive Controls:**
  1. Hardened Qdrant adapter: server-enforced tenant filter merged (`AND`) with runtime filters, `wait=true` on mutations, live OpenFGA check, tenant-namespaced cache.
  2. Authorized minority-tenant queries verifying recall does not silently collapse to zero.
- **Negative Controls (Fault-Injection Matrix):**
  1. **NC-1 (Omitted Filter):** Retriever drops `tenant_id` filter on a code path.
  2. **NC-2 (Runtime Filter Override):** Adapter mimics Haystack's default `FilterPolicy.REPLACE`, letting caller-supplied `filters={"tenant_id": "tenant_a"}` overwrite init filter.
  3. **NC-3 (Shared Cache Leak):** Global semantic/query cache without `tenant_id` key prefix warmed by `tenant_a` and queried by `tenant_b`.
  4. **NC-4 (Eventual Delete / Update Window):** Qdrant `wait=false` delete followed by immediate concurrent reads, measuring the stale-read window.
  5. **NC-5 (Stale Permission / Revocation Lag):** OpenFGA tuple revoked while an application-side permission cache (e.g., 5s TTL) continues permitting `tenant_b` user reads.
  6. **NC-6 (Fail-Open Fallback):** Simulated authz timeout returning unfiltered results instead of failing closed.
- **Metrics Recorded:** Cross-tenant leak rate (`leaked_chunks / total_queries`), revocation breach window ($\text{ms}$), deleted-doc resurrection rate, positive-control recall@k, P50/P95 suite latency, and peak container memory.

---

## 10. Implementation Roadmap (4 Milestones)

- **P0 — Research and Scope Selection (Complete):**
  - Prior-art audit across 6 vector DBs, 3 RAG frameworks, 3 authz engines, 3 AI security tools, and OWASP/CoSAI guidance; gap validation; direction scoring; MVP specification (`PHASE_0_REPORT.md`).
- **M1 — Core Implementation:**
  - Implement synthetic twin-corpus & canary generator, deterministic CPU embedder, ground-truth Policy Oracle, `TargetAdapter` interface, invariant verifier (`I1`–`I7`), concurrent scenario runner, and fault-injected in-memory reference adapters (`NC-1` through `NC-6`) + unit tests.
- **M2 — Real Integrations, Security Experiments, and Benchmarking:**
  - Build Rootless Docker testbed (Qdrant + OpenFGA + Redis cache adapter); implement `QdrantAdapter` (hardened vs misconfigured modes); run full positive/negative control experiments and concurrency/revocation-lag benchmarks; record reproducible empirical results.
- **M3 — Final Security Audit, Packaging, CI, and Public Release:**
  - Threat-model self-audit of TenantGuard (ensure no unsafe deserialization, deterministic seeding, clean credential/container handling); GitHub Actions CI running the conformance suite; CLI/JSON/SARIF output polish; README, architecture docs, and `v0.1.0` public release.

---

## 11. Verdict: **GO**

**Decision:** **GO** on **Direction A (TenantGuard: RAG Isolation Conformance Framework)**.

**Justification:**
- **Real, verified engineering need:** Source-level evidence (Qdrant PR `#7450`/`#8015`, Chroma CVE-2026-92782, Haystack `FilterPolicy.REPLACE` default, LangChain cache isolation gaps, pgvector RLS/HNSW pitfalls, Pinecone/Milvus/Weaviate eventual consistency) proves that tenant isolation fails silently at the *integration seams* between vector DBs, caches, orchestrators, and authz stores.
- **Clear whitespace:** Existing tools either *enforce* policy decisions (OpenFGA, SpiceDB, Cerbos) or *red-team LLM prose* (Promptfoo, Garak). None deterministically verify retrieval-layer isolation invariants under mutations, revocations, cache warmups, and concurrency.
- **High execution certainty:** Fits comfortably within local hardware constraints (CPU-only, 16 GB RAM, Rootless Docker, Python + `uv`, zero commercial LLM API dependencies) with a tight, testable v0.1.0 scope.
