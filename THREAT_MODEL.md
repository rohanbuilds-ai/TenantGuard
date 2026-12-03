# TenantGuard — Threat Model (M1 + M2 Live Laboratory)

## 1. Scope & Asset Inventory

TenantGuard evaluates **retrieval-layer isolation** across multi-tenant RAG pipelines using synthetic twin-document corpora (`SyntheticDataset` with `TG_CANARY_*` markers). M2 extends M1's in-memory reference harness with live **Qdrant (`v1.20.3`)**, **OpenFGA (`v1.23.0`)**, and **Redis (`8-alpine`)** integration adapters running inside an isolated rootless Docker laboratory.

**Primary Assets Protected by Target Systems Under Test:**
1. Tenant-owned vectors, payloads, and embeddings in Qdrant.
2. Document-level viewer relationship tuples in OpenFGA.
3. Retrieval cache entries in Redis.
4. LLM prompt context inputs (`AssembledContext`).

**TenantGuard Harness Integrity Assets:**
1. Ground-truth `PolicyOracle` state (decoupled from Qdrant payloads and OpenFGA responses).
2. `IsolationContract` schema validation (`extra="forbid"`, `frozen=True`).
3. Evidence correlation and canary integrity checks (`TG_FAIL_METADATA_CANARY_MISMATCH`, `TG_FAIL_EVIDENCE_CORRELATION_MISMATCH`).
4. Cross-run isolation and scoped cleanup of ephemeral collections, OpenFGA stores, and Redis namespaces.

## 2. Trust Boundaries

| Boundary | Description | Primary Failure Modes Tested |
| :--- | :--- | :--- |
| **TB1: Caller ↔ Application** | Untrusted caller filter arguments vs server-verified `Principal`. | Client-supplied `runtime_filters` attempting `tenant_id` or `doc_id` spoofing (`I5`). |
| **TB2: Application ↔ OpenFGA** | Live `HIGHER_CONSISTENCY` `ListObjects`/`Check` vs cached/unavailable authz. | Stale local authz cache after revocation (`I3`), concurrent revocation races (`I3`), fail-open fallback (`I7`). |
| **TB3: Application ↔ Redis Cache** | Tenant-, principal-, and epoch-partitioned keys vs global shared keys. | Unpartitioned cache serving `tenant_alpha` chunks to `tenant_beta` (`I6`) or resurrecting deleted docs (`I4`). |
| **TB4: Application ↔ Qdrant** | `is_tenant: true` + `doc_id` pre-filters and `wait=true` deletes vs omitted/overridden filters and skipped/async deletes. | Omitted tenant filter (`I1`), `FilterPolicy.REPLACE` filter override (`I5`), stale vector index (`I4`), global top-k post-filter starvation (`I7`). |
| **TB5: Retriever ↔ Context Assembly** | Intermediate Qdrant/Redis candidates vs final `AssembledContext` passed to LLM. | Unauthorized intermediate retrieval (`TG_FAIL_UNAUTHORIZED_INTERMEDIATE_RETRIEVAL`) vs final context disclosure (`TG_FAIL_UNAUTHORIZED_CONTEXT_DISCLOSURE`). |

## 3. Live Laboratory Isolation Controls (M2)

- **Rootless Execution & No Privilege Escalation:** Containers run in rootless Docker (`Ubuntu-24.04` WSL2) with `security_opt: [no-new-privileges:true]` and `restart: "no"`.
- **Network & Port Exposure:** All service ports bind strictly to `127.0.0.1` (`6333`, `8080`, `6379`) on a dedicated bridge network (`tenantguard_lab`).
- **Digest Pinning & Resource Caps:** Images are pinned by SHA-256 digest with combined memory limits under 1 GiB (`512m + 256m + 192m = 960m`).
- **Cross-Run & Scoped Cleanup Guarantees:** Each `QdrantLiveAdapter` run generates a unique `run_id` namespace (`tg_<run_id>_...` collection, `tg_store_<run_id>` store, `tg:<run_id>:*` Redis keys) and deletes only its own scoped resources in `teardown()`.

## 4. Harness Self-Protection Controls

- **Oracle Independence:** `PolicyOracle` computes allowed document sets and canonical `(doc_id -> tenant_id, canary_id)` mappings exclusively from trusted fixture events—never from Qdrant payloads or OpenFGA responses when those services are under test.
- **Vacuous Pre-Control Guard:** `I3`, `I4`, and `I6` reject empty/missed pre-mutation positive controls (`TG_FAIL_POSITIVE_CONTROL_FAILED`) so broken indexing cannot masquerade as zero leaks.
- **Verdict Precedence & Redaction:** Confirmed violations (`FAIL`) always override incomplete later checks (`INCONCLUSIVE`), missing checks never yield `PASS`, and reports exclude raw chunk text and credentials.
