"""Policy lattice, CISA separation-of-duties roles, and split-safe effect budgets."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence

from .crypto import KeyPair, sha256_canonical, verify_canonical_signature

SPLIT_MANIFEST_DOMAIN = "capweave:split_manifest:v1"


class PolicyViolationError(ValueError):
    """Raised when a delegation or request violates a CapWeave policy invariant."""


class Role(str, Enum):
    """CISA-aligned agent separation-of-duties roles."""

    ORCHESTRATOR = "orchestrator"
    READER = "reader"
    ACTUATOR = "actuator"


# Allowed role transitions along delegation edges (parent_role -> allowed child roles).
ALLOWED_ROLE_TRANSITIONS: Mapping[Role, frozenset[Role]] = {
    Role.ORCHESTRATOR: frozenset({Role.ORCHESTRATOR, Role.READER, Role.ACTUATOR}),
    Role.READER: frozenset({Role.READER}),
    Role.ACTUATOR: frozenset({Role.ACTUATOR}),
}

# Allowed action classes at execution time per role.
# Orchestrators plan/delegate but cannot directly execute data-plane reads or state mutations.
# Readers can only read; Actuators can only perform bounded state-mutating actions.
ALLOWED_ROLE_ACTION_CLASSES: Mapping[Role, frozenset[str]] = {
    Role.ORCHESTRATOR: frozenset({"plan", "delegate", "meta"}),
    Role.READER: frozenset({"read"}),
    Role.ACTUATOR: frozenset({"write", "actuate"}),
}


def is_valid_role_transition(parent_role: Role, child_role: Role) -> bool:
    """Return True iff delegating from parent_role to child_role satisfies SoD."""
    return child_role in ALLOWED_ROLE_TRANSITIONS[parent_role]


def is_action_allowed_for_role(role: Role, action_class: str) -> bool:
    """Return True iff role is permitted to invoke action_class."""
    return action_class in ALLOWED_ROLE_ACTION_CLASSES[role]


def resource_refines(child_pattern: str, parent_pattern: str) -> bool:
    """Return True iff child_pattern is a subset/refinement of parent_pattern.

    Supports exact match, wildcard '*' and glob patterns (e.g., 'db://analytics/*'
    covers 'db://analytics/orders', and '*' covers everything).
    """
    if parent_pattern == "*":
        return True
    if child_pattern == parent_pattern:
        return True
    if parent_pattern.endswith("/*"):
        prefix = parent_pattern[:-1]  # keeps trailing '/'
        if child_pattern.startswith(prefix) and not child_pattern.startswith(".."):
            return True
    if parent_pattern.endswith("*"):
        prefix = parent_pattern[:-1]
        if child_pattern.startswith(prefix):
            return True
    # Only allow fnmatch when child does not introduce broader wildcards than parent
    if "*" not in child_pattern and "?" not in child_pattern:
        return fnmatch.fnmatchcase(child_pattern, parent_pattern)
    return False


@dataclass(frozen=True)
class Scope:
    """Capability scope forming a meet-semilattice under attenuation."""

    resources: tuple[str, ...]
    actions: tuple[str, ...]
    max_depth: int = 4
    allow_external_sink: bool = False

    def __post_init__(self) -> None:
        if self.max_depth < 0:
            raise PolicyViolationError("max_depth must be non-negative")
        if not self.resources:
            raise PolicyViolationError("scope must include at least one resource pattern")
        if not self.actions:
            raise PolicyViolationError("scope must include at least one action")

    def to_dict(self) -> dict[str, Any]:
        return {
            "actions": list(self.actions),
            "allow_external_sink": self.allow_external_sink,
            "max_depth": self.max_depth,
            "resources": list(self.resources),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Scope":
        return cls(
            resources=tuple(data["resources"]),
            actions=tuple(data["actions"]),
            max_depth=int(data["max_depth"]),
            allow_external_sink=bool(data.get("allow_external_sink", False)),
        )

    def is_subset_of(self, parent: "Scope") -> bool:
        """Check monotonic lattice attenuation: self <= parent."""
        if self.max_depth >= parent.max_depth:
            return False
        if self.allow_external_sink and not parent.allow_external_sink:
            return False
        if not set(self.actions).issubset(set(parent.actions)):
            return False
        for child_res in self.resources:
            if not any(resource_refines(child_res, p_res) for p_res in parent.resources):
                return False
        return True

    def permits_request(self, resource: str, action: str, external_sink: bool = False) -> bool:
        """Check whether a concrete request (resource, action) is permitted by this scope."""
        if external_sink and not self.allow_external_sink:
            return False
        if action not in self.actions:
            return False
        return any(resource_refines(resource, pat) for pat in self.resources)


@dataclass(frozen=True)
class EffectBudget:
    """Monotonic, split-safe quantitative effect budget."""

    max_rows: int = 1000
    max_writes: int = 10
    max_spend_usd: float = 10.0
    max_calls: int = 25

    def __post_init__(self) -> None:
        if (
            self.max_rows < 0
            or self.max_writes < 0
            or self.max_spend_usd < -1e-9
            or self.max_calls < 0
        ):
            raise PolicyViolationError("budget limits must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_calls": int(self.max_calls),
            "max_rows": int(self.max_rows),
            "max_spend_usd": round(float(self.max_spend_usd), 6),
            "max_writes": int(self.max_writes),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EffectBudget":
        return cls(
            max_rows=int(data["max_rows"]),
            max_writes=int(data["max_writes"]),
            max_spend_usd=float(data["max_spend_usd"]),
            max_calls=int(data["max_calls"]),
        )

    def is_within(self, parent: "EffectBudget") -> bool:
        """Return True iff every dimension of self is <= parent."""
        return (
            self.max_rows <= parent.max_rows
            and self.max_writes <= parent.max_writes
            and self.max_spend_usd <= parent.max_spend_usd + 1e-9
            and self.max_calls <= parent.max_calls
        )

    @classmethod
    def sum_all(cls, budgets: Sequence["EffectBudget"]) -> "EffectBudget":
        return cls(
            max_rows=sum(b.max_rows for b in budgets),
            max_writes=sum(b.max_writes for b in budgets),
            max_spend_usd=round(sum(b.max_spend_usd for b in budgets), 6),
            max_calls=sum(b.max_calls for b in budgets),
        )


@dataclass(frozen=True)
class EffectCost:
    """Resource cost charged by a single tool/SQL/REST invocation."""

    rows: int = 0
    writes: int = 0
    spend_usd: float = 0.0
    calls: int = 1


@dataclass(frozen=True)
class BudgetSplitManifest:
    """Signed DAG fan-out budget partition proving conservation: sum(b_i) <= B_parent."""

    parent_node_id: str
    parent_link_digest: str
    allocations: tuple[EffectBudget, ...]
    issuer_pubkey: str
    signature: str

    def payload_dict(self) -> dict[str, Any]:
        return {
            "allocations": [b.to_dict() for b in self.allocations],
            "issuer_pubkey": self.issuer_pubkey,
            "parent_link_digest": self.parent_link_digest,
            "parent_node_id": self.parent_node_id,
        }

    def digest(self) -> str:
        return sha256_canonical(self.payload_dict())

    def to_dict(self) -> dict[str, Any]:
        d = self.payload_dict()
        d["signature"] = self.signature
        return d

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BudgetSplitManifest":
        return cls(
            parent_node_id=str(data["parent_node_id"]),
            parent_link_digest=str(data["parent_link_digest"]),
            allocations=tuple(EffectBudget.from_dict(x) for x in data["allocations"]),
            issuer_pubkey=str(data["issuer_pubkey"]),
            signature=str(data["signature"]),
        )

    @classmethod
    def create(
        cls,
        parent_node_id: str,
        parent_link_digest: str,
        parent_budget: EffectBudget,
        allocations: Sequence[EffectBudget],
        issuer_keypair: KeyPair,
    ) -> "BudgetSplitManifest":
        if not allocations:
            raise PolicyViolationError("split manifest must have at least one allocation")
        total = EffectBudget.sum_all(allocations)
        if not total.is_within(parent_budget):
            raise PolicyViolationError(
                f"fan-out budget conservation violated: sum={total} exceeds parent={parent_budget}"
            )
        payload = {
            "allocations": [b.to_dict() for b in allocations],
            "issuer_pubkey": issuer_keypair.public_b64,
            "parent_link_digest": parent_link_digest,
            "parent_node_id": parent_node_id,
        }
        sig = issuer_keypair.sign_canonical(SPLIT_MANIFEST_DOMAIN, payload)
        return cls(
            parent_node_id=parent_node_id,
            parent_link_digest=parent_link_digest,
            allocations=tuple(allocations),
            issuer_pubkey=issuer_keypair.public_b64,
            signature=sig,
        )

    def verify(
        self,
        expected_issuer_pubkey: str,
        parent_node_id: str,
        parent_link_digest: str,
        parent_budget: EffectBudget,
    ) -> bool:
        if self.issuer_pubkey != expected_issuer_pubkey:
            return False
        if self.parent_node_id != parent_node_id:
            return False
        if self.parent_link_digest != parent_link_digest:
            return False
        if not self.allocations:
            return False
        if not verify_canonical_signature(
            self.issuer_pubkey, SPLIT_MANIFEST_DOMAIN, self.payload_dict(), self.signature
        ):
            return False
        return EffectBudget.sum_all(self.allocations).is_within(parent_budget)
