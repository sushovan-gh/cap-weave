"""Compact signed Revocation Epoch Lists (RELs) for O(depth) subtree cascade revocation."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .crypto import KeyPair, canonical_json, verify_canonical_signature

REL_DOMAIN = "capweave:rel:v1"


@dataclass(frozen=True)
class RevocationEpochList:
    """Signed snapshot of revoked delegation node IDs at a monotonic epoch."""

    epoch: int
    issued_at: float
    revoked_nodes: tuple[str, ...]
    issuer_pubkey: str
    signature: str

    def payload_dict(self) -> dict[str, Any]:
        return {
            "epoch": int(self.epoch),
            "issued_at": round(float(self.issued_at), 6),
            "issuer_pubkey": self.issuer_pubkey,
            "revoked_nodes": list(self.revoked_nodes),
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.payload_dict()
        d["signature"] = self.signature
        return d

    def wire_bytes(self) -> bytes:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RevocationEpochList":
        return cls(
            epoch=int(data["epoch"]),
            issued_at=float(data["issued_at"]),
            revoked_nodes=tuple(sorted(set(str(n) for n in data["revoked_nodes"]))),
            issuer_pubkey=str(data["issuer_pubkey"]),
            signature=str(data["signature"]),
        )

    @classmethod
    def issue(
        cls,
        issuer_keypair: KeyPair,
        epoch: int,
        revoked_nodes: Iterable[str],
        issued_at: float | None = None,
    ) -> "RevocationEpochList":
        ts = time.time() if issued_at is None else float(issued_at)
        nodes = tuple(sorted(set(str(n) for n in revoked_nodes)))
        payload = {
            "epoch": int(epoch),
            "issued_at": round(ts, 6),
            "issuer_pubkey": issuer_keypair.public_b64,
            "revoked_nodes": list(nodes),
        }
        sig = issuer_keypair.sign_canonical(REL_DOMAIN, payload)
        return cls(
            epoch=int(epoch),
            issued_at=round(ts, 6),
            revoked_nodes=nodes,
            issuer_pubkey=issuer_keypair.public_b64,
            signature=sig,
        )

    def verify(self, expected_root_pubkey: str) -> bool:
        if self.issuer_pubkey != expected_root_pubkey:
            return False
        if self.epoch < 0:
            return False
        return verify_canonical_signature(
            self.issuer_pubkey, REL_DOMAIN, self.payload_dict(), self.signature
        )

    def is_lineage_revoked(self, lineage_node_ids: Iterable[str]) -> str | None:
        """Check lineage in O(depth) time; return the revoked ancestor node_id or None."""
        revoked_set = set(self.revoked_nodes)
        for nid in lineage_node_ids:
            if nid in revoked_set:
                return nid
        return None


class RevocationAuthority:
    """Issuer-side manager that publishes monotonically increasing signed RELs."""

    def __init__(self, root_keypair: KeyPair) -> None:
        self._keypair = root_keypair
        self._epoch = 0
        self._revoked: set[str] = set()
        self._latest = RevocationEpochList.issue(root_keypair, epoch=0, revoked_nodes=())

    @property
    def latest_rel(self) -> RevocationEpochList:
        return self._latest

    @property
    def epoch(self) -> int:
        return self._epoch

    def revoke(self, *node_ids: str, issued_at: float | None = None) -> RevocationEpochList:
        """Revoke one or more delegation nodes (cascading to all descendants)."""
        self._revoked.update(node_ids)
        self._epoch += 1
        self._latest = RevocationEpochList.issue(
            self._keypair,
            epoch=self._epoch,
            revoked_nodes=self._revoked,
            issued_at=issued_at,
        )
        return self._latest
