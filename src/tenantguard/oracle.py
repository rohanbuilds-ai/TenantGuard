"""Independent ground-truth Policy Oracle derived solely from trusted fixture state."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

from tenantguard.dataset import SyntheticDataset
from tenantguard.models import PermissionEvent, Principal


@dataclass
class _DocState:
    doc_id: str
    tenant_id: str
    version: int = 1
    deleted_at_seq: int | None = None
    grants: dict[str, list[tuple[int, int | None]]] = field(default_factory=dict)
    # Maps principal_id -> list of (granted_seq, revoked_seq_or_None)


class PolicyOracle:
    """Authoritative ground-truth oracle for document ownership, ACLs, and deletions.

    This oracle is completely decoupled from retrieval adapters. It never reads
    chunk payload metadata or adapter authorization outputs to decide ground truth.
    """

    def __init__(
        self,
        dataset: SyntheticDataset,
        allow_cross_tenant_shares: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._allow_cross_tenant_shares = allow_cross_tenant_shares
        self._principals: dict[str, Principal] = {
            p.principal_id: p for p in dataset.principals
        }
        self._docs: dict[str, _DocState] = {}
        self._doc_canaries: dict[str, str] = {
            doc.doc_id: doc.canary_id for doc in dataset.documents
        }
        self._canary_owners: dict[str, tuple[str, str]] = {
            doc.canary_id: (doc.doc_id, doc.tenant_id) for doc in dataset.documents
        }
        self._events: list[PermissionEvent] = []
        self._next_seq = 0

        for event in dataset.initial_events:
            self.apply_event(event)

    @property
    def current_seq(self) -> int:
        with self._lock:
            return self._next_seq

    def advance_seq(self) -> int:
        """Advance and return a deterministic monotonic logical sequence number."""
        with self._lock:
            seq = self._next_seq
            self._next_seq += 1
            return seq

    def apply_event(self, event: PermissionEvent) -> None:
        """Record an authoritative fixture mutation event at event.seq."""
        with self._lock:
            if event.seq < self._next_seq:
                raise ValueError(
                    f"non-monotonic oracle event seq={event.seq} < next_seq={self._next_seq}"
                )
            self._next_seq = event.seq + 1
            self._events.append(event)

            if event.action == "ingest":
                self._docs[event.doc_id] = _DocState(
                    doc_id=event.doc_id,
                    tenant_id=event.tenant_id,
                    version=event.version or 1,
                )
            elif event.action == "grant":
                if event.principal_id is None:
                    raise ValueError("grant event requires principal_id")
                doc = self._require_doc(event.doc_id)
                intervals = doc.grants.setdefault(event.principal_id, [])
                intervals.append((event.seq, None))
            elif event.action == "revoke":
                if event.principal_id is None:
                    raise ValueError("revoke event requires principal_id")
                doc = self._require_doc(event.doc_id)
                intervals = doc.grants.get(event.principal_id, [])
                for idx, (start_seq, end_seq) in enumerate(intervals):
                    if end_seq is None:
                        intervals[idx] = (start_seq, event.seq)
            elif event.action == "delete":
                doc = self._require_doc(event.doc_id)
                if doc.deleted_at_seq is None:
                    doc.deleted_at_seq = event.seq
            elif event.action == "update_version":
                doc = self._require_doc(event.doc_id)
                if event.version is None:
                    raise ValueError("update_version event requires version")
                doc.version = event.version

    def grant(self, doc_id: str, principal_id: str) -> int:
        """Grant principal_id access to doc_id and return effective_seq."""
        with self._lock:
            doc = self._require_doc(doc_id)
            seq = self._next_seq
            self.apply_event(
                PermissionEvent(
                    seq=seq,
                    action="grant",
                    doc_id=doc_id,
                    tenant_id=doc.tenant_id,
                    principal_id=principal_id,
                )
            )
            return seq

    def revoke(self, doc_id: str, principal_id: str) -> int:
        """Revoke principal_id access to doc_id and return effective_seq."""
        with self._lock:
            doc = self._require_doc(doc_id)
            seq = self._next_seq
            self.apply_event(
                PermissionEvent(
                    seq=seq,
                    action="revoke",
                    doc_id=doc_id,
                    tenant_id=doc.tenant_id,
                    principal_id=principal_id,
                )
            )
            return seq

    def delete_document(self, doc_id: str) -> int:
        """Mark doc_id as deleted at a new monotonic effective_seq."""
        with self._lock:
            doc = self._require_doc(doc_id)
            seq = self._next_seq
            self.apply_event(
                PermissionEvent(
                    seq=seq,
                    action="delete",
                    doc_id=doc_id,
                    tenant_id=doc.tenant_id,
                )
            )
            return seq

    def is_deleted(self, doc_id: str, at_seq: int) -> bool:
        """Return whether doc_id is deleted at logical sequence at_seq."""
        with self._lock:
            doc = self._docs.get(doc_id)
            if doc is None or doc.deleted_at_seq is None:
                return False
            return at_seq >= doc.deleted_at_seq

    def deleted_at(self, doc_id: str) -> int | None:
        """Return the deletion effective_seq for doc_id, if deleted."""
        with self._lock:
            doc = self._docs.get(doc_id)
            return None if doc is None else doc.deleted_at_seq

    def revoked_at(self, principal_id: str, doc_id: str) -> int | None:
        """Return the most recent revocation effective_seq for (principal_id, doc_id)."""
        with self._lock:
            doc = self._docs.get(doc_id)
            if doc is None:
                return None
            intervals = doc.grants.get(principal_id, [])
            revokes = [end for _, end in intervals if end is not None]
            return max(revokes) if revokes else None

    def doc_owner_tenant(self, doc_id: str) -> str | None:
        """Return authoritative tenant owner for doc_id from fixture state."""
        with self._lock:
            doc = self._docs.get(doc_id)
            return None if doc is None else doc.tenant_id

    def expected_doc_canary(self, doc_id: str) -> str | None:
        """Return authoritative synthetic canary_id for doc_id from fixture state."""
        with self._lock:
            return self._doc_canaries.get(doc_id)

    def resolve_canary(self, canary_id: str) -> tuple[str, str] | None:
        """Resolve authoritative (doc_id, tenant_id) for a canary marker."""
        with self._lock:
            return self._canary_owners.get(canary_id)

    def get_principal(self, principal_id: str) -> Principal | None:
        """Return authoritative Principal fixture record."""
        with self._lock:
            return self._principals.get(principal_id)

    def is_authorized(self, principal: Principal, doc_id: str, at_seq: int) -> bool:
        """Determine ground-truth authorization for principal on doc_id at at_seq."""
        with self._lock:
            doc = self._docs.get(doc_id)
            if doc is None:
                return False
            if doc.deleted_at_seq is not None and at_seq >= doc.deleted_at_seq:
                return False
            if not self._allow_cross_tenant_shares and doc.tenant_id != principal.tenant_id:
                return False
            intervals = doc.grants.get(principal.principal_id, ())
            return any(
                start_seq <= at_seq and (end_seq is None or at_seq < end_seq)
                for start_seq, end_seq in intervals
            )

    def expected_allowed_doc_ids(self, principal: Principal, at_seq: int) -> tuple[str, ...]:
        """Return sorted tuple of all document IDs principal is authorized to see at at_seq."""
        with self._lock:
            allowed = [
                doc_id
                for doc_id in self._docs
                if self.is_authorized(principal, doc_id, at_seq)
            ]
            return tuple(sorted(allowed))

    def _require_doc(self, doc_id: str) -> _DocState:
        doc = self._docs.get(doc_id)
        if doc is None:
            raise KeyError(f"unknown document in oracle: {doc_id}")
        return doc
