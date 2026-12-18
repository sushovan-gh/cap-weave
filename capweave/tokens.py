"""Ed25519 signature-chained capability tokens, blinded caveats, and sender-constrained PoP."""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .crypto import (
    KeyPair,
    b64u_encode,
    canonical_json,
    random_id,
    random_nonce,
    sha256_canonical,
    sha256_hex,
    verify_canonical_signature,
)
from .policy import (
    BudgetSplitManifest,
    EffectBudget,
    PolicyViolationError,
    Role,
    Scope,
    is_valid_role_transition,
)
from .revocation import RevocationEpochList

LINK_DOMAIN = "capweave:link:v1"
POP_DOMAIN = "capweave:pop:v1"
CAVEAT_DOMAIN = "capweave:caveat:v1"


@dataclass(frozen=True)
class Caveat:
    """Structured authorization predicate evaluated at the PEP."""

    key: str
    op: str  # "eq", "in", "not_in", "startswith", "lte", "gte"
    value: Any

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "op": self.op, "value": self.value}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Caveat":
        return cls(key=str(data["key"]), op=str(data["op"]), value=data["value"])

    def evaluate(self, context: Mapping[str, Any]) -> bool:
        if self.key not in context:
            return False
        actual = context[self.key]
        if self.op == "eq":
            return actual == self.value
        if self.op == "in":
            if isinstance(actual, (list, tuple, set)):
                return all(item in self.value for item in actual)
            return actual in self.value
        if self.op == "not_in":
            if isinstance(actual, (list, tuple, set)):
                return all(item not in self.value for item in actual)
            return actual not in self.value
        if self.op == "startswith":
            return isinstance(actual, str) and isinstance(self.value, str) and actual.startswith(self.value)
        if self.op == "lte":
            return float(actual) <= float(self.value) + 1e-9
        if self.op == "gte":
            return float(actual) >= float(self.value) - 1e-9
        return False


@dataclass(frozen=True)
class BlindedCaveat:
    """Privacy-preserving salted SHA-256 commitment to a Caveat.

    Only the opaque 64-hex commitment travels inside wire/prompt tokens;
    (salt_b64, caveat) is disclosed out-of-band directly to the PEP.
    """

    commitment: str
    salt_b64: str
    caveat: Caveat

    @classmethod
    def create(cls, caveat: Caveat, salt_b64: str | None = None) -> "BlindedCaveat":
        salt = b64u_encode(secrets.token_bytes(16)) if salt_b64 is None else salt_b64
        commitment = compute_caveat_commitment(caveat, salt)
        return cls(commitment=commitment, salt_b64=salt, caveat=caveat)

    def to_disclosure_dict(self) -> dict[str, Any]:
        return {
            "caveat": self.caveat.to_dict(),
            "commitment": self.commitment,
            "salt_b64": self.salt_b64,
        }

    @classmethod
    def from_disclosure_dict(cls, data: Mapping[str, Any]) -> "BlindedCaveat":
        return cls(
            commitment=str(data["commitment"]),
            salt_b64=str(data["salt_b64"]),
            caveat=Caveat.from_dict(data["caveat"]),
        )


def compute_caveat_commitment(caveat: Caveat, salt_b64: str) -> str:
    """Compute salted SHA-256 commitment for a structured caveat."""
    payload = (
        CAVEAT_DOMAIN.encode("utf-8")
        + b"|"
        + salt_b64.encode("utf-8")
        + b"|"
        + canonical_json(caveat.to_dict())
    )
    return sha256_hex(payload)


def compute_caveat_root(commitments: Sequence[str]) -> str:
    """Compute deterministic Merkle root over sorted blinded caveat commitments."""
    if not commitments:
        return sha256_hex(b"capweave:empty_caveats:v1")
    level = sorted(set(commitments))
    while len(level) > 1:
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(sha256_hex(f"{left}|{right}".encode("utf-8")))
        level = nxt
    return level[0]


def verify_caveat_disclosures(
    required_commitments: Sequence[str],
    disclosures: Sequence[BlindedCaveat],
    context: Mapping[str, Any],
) -> tuple[bool, str]:
    """Verify every committed caveat is validly disclosed and satisfied by context."""
    if not required_commitments:
        return True, "ok"
    by_commitment: dict[str, BlindedCaveat] = {}
    for item in disclosures:
        recomputed = compute_caveat_commitment(item.caveat, item.salt_b64)
        if recomputed != item.commitment:
            return False, "caveat_commitment_mismatch"
        by_commitment[item.commitment] = item
    for req in required_commitments:
        if req not in by_commitment:
            return False, "missing_caveat_disclosure"
        if not by_commitment[req].caveat.evaluate(context):
            return False, f"caveat_predicate_failed:{by_commitment[req].caveat.key}"
    return True, "ok"


@dataclass(frozen=True)
class DelegationLink:
    """One signed hop in a CapWeave delegation chain."""

    node_id: str
    parent_node_id: str | None
    issuer_pubkey: str
    delegate_pubkey: str
    role: Role
    scope: Scope
    budget: EffectBudget
    caveat_root: str
    caveat_commitments: tuple[str, ...]
    issued_at: float
    expires_at: float
    prev_link_digest: str | None
    split_manifest_digest: str | None
    split_slot: int | None
    split_manifest: BudgetSplitManifest | None
    signature: str

    def payload_dict(self) -> dict[str, Any]:
        return {
            "budget": self.budget.to_dict(),
            "caveat_commitments": list(self.caveat_commitments),
            "caveat_root": self.caveat_root,
            "delegate_pubkey": self.delegate_pubkey,
            "expires_at": round(float(self.expires_at), 6),
            "issued_at": round(float(self.issued_at), 6),
            "issuer_pubkey": self.issuer_pubkey,
            "node_id": self.node_id,
            "parent_node_id": self.parent_node_id,
            "prev_link_digest": self.prev_link_digest,
            "role": self.role.value,
            "scope": self.scope.to_dict(),
            "split_manifest_digest": self.split_manifest_digest,
            "split_slot": self.split_slot,
        }

    def digest(self) -> str:
        return sha256_canonical(self.payload_dict())

    def to_wire_dict(self) -> dict[str, Any]:
        d = self.payload_dict()
        d["signature"] = self.signature
        if self.split_manifest is not None:
            d["split_manifest"] = self.split_manifest.to_dict()
        return d

    @classmethod
    def from_wire_dict(cls, data: Mapping[str, Any]) -> "DelegationLink":
        manifest_raw = data.get("split_manifest")
        manifest = BudgetSplitManifest.from_dict(manifest_raw) if manifest_raw is not None else None
        return cls(
            node_id=str(data["node_id"]),
            parent_node_id=None if data["parent_node_id"] is None else str(data["parent_node_id"]),
            issuer_pubkey=str(data["issuer_pubkey"]),
            delegate_pubkey=str(data["delegate_pubkey"]),
            role=Role(str(data["role"])),
            scope=Scope.from_dict(data["scope"]),
            budget=EffectBudget.from_dict(data["budget"]),
            caveat_root=str(data["caveat_root"]),
            caveat_commitments=tuple(str(c) for c in data["caveat_commitments"]),
            issued_at=float(data["issued_at"]),
            expires_at=float(data["expires_at"]),
            prev_link_digest=None if data["prev_link_digest"] is None else str(data["prev_link_digest"]),
            split_manifest_digest=(
                None if data.get("split_manifest_digest") is None else str(data["split_manifest_digest"])
            ),
            split_slot=None if data.get("split_slot") is None else int(data["split_slot"]),
            split_manifest=manifest,
            signature=str(data["signature"]),
        )


@dataclass(frozen=True)
class CapabilityToken:
    """Offline-verifiable, sender-constrained Ed25519 capability delegation chain."""

    links: tuple[DelegationLink, ...]

    @property
    def root(self) -> DelegationLink:
        return self.links[0]

    @property
    def leaf(self) -> DelegationLink:
        return self.links[-1]

    @property
    def depth(self) -> int:
        return len(self.links) - 1

    def lineage(self) -> tuple[str, ...]:
        return tuple(link.node_id for link in self.links)

    def token_digest(self) -> str:
        return sha256_canonical([link.to_wire_dict() for link in self.links])

    def to_wire_dict(self) -> dict[str, Any]:
        return {"links": [link.to_wire_dict() for link in self.links], "version": "capweave-v1"}

    def to_wire_json(self) -> str:
        return canonical_json(self.to_wire_dict()).decode("utf-8")

    def wire_bytes(self) -> bytes:
        return canonical_json(self.to_wire_dict())

    @classmethod
    def from_wire_dict(cls, data: Mapping[str, Any]) -> "CapabilityToken":
        links = tuple(DelegationLink.from_wire_dict(x) for x in data["links"])
        if not links:
            raise PolicyViolationError("capability token must contain at least one link")
        return cls(links=links)

    @classmethod
    def from_wire_json(cls, raw: str) -> "CapabilityToken":
        return cls.from_wire_dict(json.loads(raw))

    @classmethod
    def mint_root(
        cls,
        root_keypair: KeyPair,
        delegate_pubkey: str,
        role: Role,
        scope: Scope,
        budget: EffectBudget,
        ttl_seconds: float = 300.0,
        caveats: Sequence[BlindedCaveat] = (),
        node_id: str | None = None,
        issued_at: float | None = None,
    ) -> "CapabilityToken":
        if ttl_seconds <= 0:
            raise PolicyViolationError("ttl_seconds must be positive")
        now = time.time() if issued_at is None else float(issued_at)
        commitments = tuple(sorted(set(c.commitment for c in caveats)))
        nid = random_id("root") if node_id is None else node_id
        payload = {
            "budget": budget.to_dict(),
            "caveat_commitments": list(commitments),
            "caveat_root": compute_caveat_root(commitments),
            "delegate_pubkey": delegate_pubkey,
            "expires_at": round(now + ttl_seconds, 6),
            "issued_at": round(now, 6),
            "issuer_pubkey": root_keypair.public_b64,
            "node_id": nid,
            "parent_node_id": None,
            "prev_link_digest": None,
            "role": role.value,
            "scope": scope.to_dict(),
            "split_manifest_digest": None,
            "split_slot": None,
        }
        sig = root_keypair.sign_canonical(LINK_DOMAIN, payload)
        link = DelegationLink(
            node_id=nid,
            parent_node_id=None,
            issuer_pubkey=root_keypair.public_b64,
            delegate_pubkey=delegate_pubkey,
            role=role,
            scope=scope,
            budget=budget,
            caveat_root=payload["caveat_root"],
            caveat_commitments=commitments,
            issued_at=payload["issued_at"],
            expires_at=payload["expires_at"],
            prev_link_digest=None,
            split_manifest_digest=None,
            split_slot=None,
            split_manifest=None,
            signature=sig,
        )
        return cls(links=(link,))

    def attenuate(
        self,
        holder_keypair: KeyPair,
        delegate_pubkey: str,
        role: Role,
        scope: Scope,
        budget: EffectBudget,
        ttl_seconds: float | None = None,
        extra_caveats: Sequence[BlindedCaveat] = (),
        split_manifest: BudgetSplitManifest | None = None,
        split_slot: int | None = None,
        node_id: str | None = None,
        issued_at: float | None = None,
    ) -> "CapabilityToken":
        """Derive a strictly attenuated child capability token signed by the current leaf holder."""
        parent = self.leaf
        if holder_keypair.public_b64 != parent.delegate_pubkey:
            raise PolicyViolationError("holder_keypair does not match leaf delegate_pubkey")
        if not is_valid_role_transition(parent.role, role):
            raise PolicyViolationError(
                f"role transition {parent.role.value} -> {role.value} violates CISA SoD"
            )
        if not scope.is_subset_of(parent.scope):
            raise PolicyViolationError("child scope is not a monotonic refinement of parent scope")
        if not budget.is_within(parent.budget):
            raise PolicyViolationError("child budget exceeds parent budget")
        if split_manifest is not None:
            if split_slot is None or not (0 <= split_slot < len(split_manifest.allocations)):
                raise PolicyViolationError("invalid split_slot for BudgetSplitManifest")
            if not split_manifest.verify(
                parent.delegate_pubkey, parent.node_id, parent.digest(), parent.budget
            ):
                raise PolicyViolationError("invalid BudgetSplitManifest")
            if not budget.is_within(split_manifest.allocations[split_slot]):
                raise PolicyViolationError("child budget exceeds its split manifest slot allocation")

        now = time.time() if issued_at is None else float(issued_at)
        expires_at = parent.expires_at if ttl_seconds is None else min(parent.expires_at, now + ttl_seconds)
        if expires_at <= now:
            raise PolicyViolationError("child token would already be expired")

        commitments = tuple(
            sorted(set(parent.caveat_commitments).union(c.commitment for c in extra_caveats))
        )
        nid = random_id("n") if node_id is None else node_id
        manifest_digest = None if split_manifest is None else split_manifest.digest()
        payload = {
            "budget": budget.to_dict(),
            "caveat_commitments": list(commitments),
            "caveat_root": compute_caveat_root(commitments),
            "delegate_pubkey": delegate_pubkey,
            "expires_at": round(expires_at, 6),
            "issued_at": round(now, 6),
            "issuer_pubkey": holder_keypair.public_b64,
            "node_id": nid,
            "parent_node_id": parent.node_id,
            "prev_link_digest": parent.digest(),
            "role": role.value,
            "scope": scope.to_dict(),
            "split_manifest_digest": manifest_digest,
            "split_slot": split_slot,
        }
        sig = holder_keypair.sign_canonical(LINK_DOMAIN, payload)
        child_link = DelegationLink(
            node_id=nid,
            parent_node_id=parent.node_id,
            issuer_pubkey=holder_keypair.public_b64,
            delegate_pubkey=delegate_pubkey,
            role=role,
            scope=scope,
            budget=budget,
            caveat_root=payload["caveat_root"],
            caveat_commitments=commitments,
            issued_at=payload["issued_at"],
            expires_at=payload["expires_at"],
            prev_link_digest=parent.digest(),
            split_manifest_digest=manifest_digest,
            split_slot=split_slot,
            split_manifest=split_manifest,
            signature=sig,
        )
        return CapabilityToken(links=self.links + (child_link,))

    def fan_out(
        self,
        holder_keypair: KeyPair,
        children: Sequence[tuple[str, Role, Scope, EffectBudget]],
        ttl_seconds: float | None = None,
        extra_caveats: Sequence[BlindedCaveat] = (),
        issued_at: float | None = None,
    ) -> tuple[BudgetSplitManifest, list["CapabilityToken"]]:
        """Split this token across k DAG branches with cryptographic budget conservation."""
        allocations = [child[3] for child in children]
        manifest = BudgetSplitManifest.create(
            parent_node_id=self.leaf.node_id,
            parent_link_digest=self.leaf.digest(),
            parent_budget=self.leaf.budget,
            allocations=allocations,
            issuer_keypair=holder_keypair,
        )
        tokens: list[CapabilityToken] = []
        for idx, (delegate_pubkey, role, scope, budget) in enumerate(children):
            tokens.append(
                self.attenuate(
                    holder_keypair=holder_keypair,
                    delegate_pubkey=delegate_pubkey,
                    role=role,
                    scope=scope,
                    budget=budget,
                    ttl_seconds=ttl_seconds,
                    extra_caveats=extra_caveats,
                    split_manifest=manifest,
                    split_slot=idx,
                    issued_at=issued_at,
                )
            )
        return manifest, tokens


@dataclass(frozen=True)
class PoPProof:
    """Sender-constrained holder-of-key Proof-of-Possession bound to a single request."""

    token_digest: str
    method: str
    resource: str
    args_hash: str
    nonce: str
    timestamp: float
    signature: str

    def payload_dict(self) -> dict[str, Any]:
        return {
            "args_hash": self.args_hash,
            "method": self.method,
            "nonce": self.nonce,
            "resource": self.resource,
            "timestamp": round(float(self.timestamp), 6),
            "token_digest": self.token_digest,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.payload_dict()
        d["signature"] = self.signature
        return d

    def to_json(self) -> str:
        return canonical_json(self.to_dict()).decode("utf-8")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PoPProof":
        return cls(
            token_digest=str(data["token_digest"]),
            method=str(data["method"]),
            resource=str(data["resource"]),
            args_hash=str(data["args_hash"]),
            nonce=str(data["nonce"]),
            timestamp=float(data["timestamp"]),
            signature=str(data["signature"]),
        )

    @classmethod
    def from_json(cls, raw: str) -> "PoPProof":
        return cls.from_dict(json.loads(raw))

    @classmethod
    def create(
        cls,
        holder_keypair: KeyPair,
        token: CapabilityToken,
        method: str,
        resource: str,
        args: Any = None,
        nonce: str | None = None,
        timestamp: float | None = None,
    ) -> "PoPProof":
        ts = time.time() if timestamp is None else float(timestamp)
        n = random_nonce() if nonce is None else nonce
        ah = sha256_canonical(args if args is not None else {})
        td = token.token_digest()
        payload = {
            "args_hash": ah,
            "method": method,
            "nonce": n,
            "resource": resource,
            "timestamp": round(ts, 6),
            "token_digest": td,
        }
        sig = holder_keypair.sign_canonical(POP_DOMAIN, payload)
        return cls(
            token_digest=td,
            method=method,
            resource=resource,
            args_hash=ah,
            nonce=n,
            timestamp=round(ts, 6),
            signature=sig,
        )

    def verify(
        self,
        expected_holder_pubkey: str,
        expected_token_digest: str,
        expected_method: str,
        expected_resource: str,
        expected_args: Any = None,
        now: float | None = None,
        freshness_window_s: float = 30.0,
    ) -> tuple[bool, str]:
        ts_now = time.time() if now is None else float(now)
        if self.token_digest != expected_token_digest:
            return False, "pop_token_digest_mismatch"
        if self.method != expected_method:
            return False, "pop_method_mismatch"
        if self.resource != expected_resource:
            return False, "pop_resource_mismatch"
        expected_ah = sha256_canonical(expected_args if expected_args is not None else {})
        if self.args_hash != expected_ah:
            return False, "pop_args_hash_mismatch"
        if abs(ts_now - self.timestamp) > freshness_window_s:
            return False, "pop_timestamp_stale"
        if not verify_canonical_signature(
            expected_holder_pubkey, POP_DOMAIN, self.payload_dict(), self.signature
        ):
            return False, "pop_invalid_signature"
        return True, "ok"


@dataclass(frozen=True)
class ChainVerificationResult:
    valid: bool
    reason: str
    revoked_node_id: str | None = None


def verify_token_chain(
    token: CapabilityToken,
    root_pubkey: str,
    rel: RevocationEpochList | None = None,
    now: float | None = None,
) -> ChainVerificationResult:
    """Offline-verify a CapWeave delegation chain, policy lattice, split manifests, and REL."""
    if not token.links:
        return ChainVerificationResult(False, "empty_chain")

    ts_now = time.time() if now is None else float(now)

    if rel is not None:
        if not rel.verify(root_pubkey):
            return ChainVerificationResult(False, "invalid_rel_signature")
        revoked_ancestor = rel.is_lineage_revoked(token.lineage())
        if revoked_ancestor is not None:
            return ChainVerificationResult(
                False, f"revoked_ancestor:{revoked_ancestor}", revoked_node_id=revoked_ancestor
            )

    seen_nodes: set[str] = set()
    for idx, link in enumerate(token.links):
        if link.node_id in seen_nodes:
            return ChainVerificationResult(False, "delegation_cycle_detected")
        seen_nodes.add(link.node_id)

        if link.caveat_root != compute_caveat_root(link.caveat_commitments):
            return ChainVerificationResult(False, "invalid_caveat_root")

        if ts_now > link.expires_at:
            return ChainVerificationResult(False, "token_expired")
        if ts_now < link.issued_at - 1.0:
            return ChainVerificationResult(False, "token_not_yet_valid")

        if idx == 0:
            if link.issuer_pubkey != root_pubkey:
                return ChainVerificationResult(False, "untrusted_root_issuer")
            if link.parent_node_id is not None or link.prev_link_digest is not None:
                return ChainVerificationResult(False, "malformed_root_link")
        else:
            prev = token.links[idx - 1]
            if link.issuer_pubkey != prev.delegate_pubkey:
                return ChainVerificationResult(False, "broken_issuer_chain")
            if link.parent_node_id != prev.node_id:
                return ChainVerificationResult(False, "broken_parent_node_id")
            if link.prev_link_digest != prev.digest():
                return ChainVerificationResult(False, "broken_prev_link_digest")
            if link.expires_at > prev.expires_at + 1e-6:
                return ChainVerificationResult(False, "ttl_extension_forbidden")
            if link.issued_at < prev.issued_at - 1.0:
                return ChainVerificationResult(False, "child_issued_before_parent")
            if not is_valid_role_transition(prev.role, link.role):
                return ChainVerificationResult(False, "cisa_sod_role_violation")
            if not link.scope.is_subset_of(prev.scope):
                return ChainVerificationResult(False, "scope_escalation_forbidden")
            if not link.budget.is_within(prev.budget):
                return ChainVerificationResult(False, "budget_escalation_forbidden")
            if not set(prev.caveat_commitments).issubset(set(link.caveat_commitments)):
                return ChainVerificationResult(False, "caveat_stripping_forbidden")

            if link.split_manifest_digest is not None or link.split_manifest is not None:
                if link.split_manifest is None or link.split_slot is None:
                    return ChainVerificationResult(False, "incomplete_split_manifest")
                if link.split_manifest.digest() != link.split_manifest_digest:
                    return ChainVerificationResult(False, "split_manifest_digest_mismatch")
                if not link.split_manifest.verify(
                    prev.delegate_pubkey, prev.node_id, prev.digest(), prev.budget
                ):
                    return ChainVerificationResult(False, "invalid_split_manifest")
                if not (0 <= link.split_slot < len(link.split_manifest.allocations)):
                    return ChainVerificationResult(False, "invalid_split_slot")
                if not link.budget.is_within(link.split_manifest.allocations[link.split_slot]):
                    return ChainVerificationResult(False, "split_slot_budget_exceeded")

        if not verify_canonical_signature(
            link.issuer_pubkey, LINK_DOMAIN, link.payload_dict(), link.signature
        ):
            return ChainVerificationResult(False, f"invalid_link_signature:{idx}")

    return ChainVerificationResult(True, "ok")
