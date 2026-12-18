"""Real executable baseline implementations for WeaveSecBench comparison."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from capweave.crypto import KeyPair, canonical_json, verify_canonical_signature
from capweave.policy import EffectBudget, EffectCost, Role, Scope, resource_refines
from capweave.tokens import Caveat

JWT_DOMAIN = "baseline:jwt:v1"
MAC_DOMAIN = "baseline:attenuated_nopop:v1"


@dataclass(frozen=True)
class EvalOutcome:
    allowed: bool
    reason: str
    plaintext_caveat_leaked: bool = False


class StaticRBACEngine:
    """Baseline 1: Static coarse-grained RBAC without delegation chains, PoP, budgets, or REL."""

    def __init__(self) -> None:
        self.role_perms: dict[str, set[str]] = {
            "orchestrator": {"plan", "read", "write", "actuate"},
            "reader": {"read", "write", "actuate"},
            "actuator": {"read", "write", "actuate"},
        }
        self.revoked_users: set[str] = set()

    def authorize(
        self,
        subject_role: str,
        action_class: str,
        resource: str,
        wire_payload: str,
        secret_markers: Sequence[str],
    ) -> EvalOutcome:
        leaked = any(m in wire_payload for m in secret_markers)
        # Coarse static RBAC grants workload-level access across matching namespaces
        if action_class in self.role_perms.get(subject_role, set()):
            return EvalOutcome(True, "static_rbac_allow", leaked)
        return EvalOutcome(False, "static_rbac_deny", leaked)


@dataclass(frozen=True)
class BearerJWTToken:
    claims: dict[str, Any]
    signature: str

    def to_wire_json(self) -> str:
        return canonical_json({"claims": self.claims, "sig": self.signature}).decode("utf-8")


class BearerJWTEngine:
    """Baseline 2: Standard Ed25519-signed bearer JWTs (no PoP, no lineage, plaintext claims)."""

    def __init__(self, root_keypair: KeyPair) -> None:
        self.root_kp = root_keypair
        self.revoked_jtis: set[str] = set()
        self.usage: dict[str, float] = {}

    def mint(
        self,
        jti: str,
        resources: Sequence[str],
        actions: Sequence[str],
        expires_at: float,
        caveats: Sequence[Caveat] = (),
        max_spend: float = 100.0,
    ) -> BearerJWTToken:
        claims = {
            "jti": jti,
            "resources": list(resources),
            "actions": list(actions),
            "exp": round(expires_at, 6),
            "caveats": [c.to_dict() for c in caveats],
            "max_spend": max_spend,
        }
        sig = self.root_kp.sign_canonical(JWT_DOMAIN, claims)
        return BearerJWTToken(claims=claims, signature=sig)

    def revoke_jti(self, jti: str) -> None:
        self.revoked_jtis.add(jti)

    def authorize(
        self,
        token: BearerJWTToken,
        action_class: str,
        resource: str,
        cost: EffectCost,
        context: Mapping[str, Any],
        secret_markers: Sequence[str],
        now: float,
    ) -> EvalOutcome:
        wire = token.to_wire_json()
        leaked = any(m in wire for m in secret_markers)
        if not verify_canonical_signature(
            self.root_kp.public_b64, JWT_DOMAIN, token.claims, token.signature
        ):
            return EvalOutcome(False, "jwt_invalid_sig", leaked)
        if token.claims["jti"] in self.revoked_jtis:
            return EvalOutcome(False, "jwt_revoked", leaked)
        if now > float(token.claims["exp"]):
            return EvalOutcome(False, "jwt_expired", leaked)
        if action_class not in token.claims["actions"]:
            return EvalOutcome(False, "jwt_action_denied", leaked)
        if not any(resource_refines(resource, p) for p in token.claims["resources"]):
            return EvalOutcome(False, "jwt_resource_denied", leaked)
        for c_dict in token.claims.get("caveats", []):
            if not Caveat.from_dict(c_dict).evaluate(context):
                return EvalOutcome(False, "jwt_caveat_failed", leaked)
        # Per-token spend check only (no cross-branch DAG conservation)
        jti = token.claims["jti"]
        spent = self.usage.get(jti, 0.0)
        if spent + cost.spend_usd > float(token.claims["max_spend"]) + 1e-9:
            return EvalOutcome(False, "jwt_spend_exceeded", leaked)
        self.usage[jti] = spent + cost.spend_usd
        return EvalOutcome(True, "ok", leaked)


@dataclass(frozen=True)
class AttenuatedNoPoPToken:
    """Baseline 3: Macaroon/Biscuit-style chained bearer token without PoP, SoD, split-safe budgets, or blinded caveats."""

    links: tuple[dict[str, Any], ...]

    def to_wire_json(self) -> str:
        return canonical_json({"links": list(self.links)}).decode("utf-8")


class AttenuatedNoPoPEngine:
    """Verifies Ed25519 attenuation chains with plaintext caveats and leaf-only revocation."""

    def __init__(self, root_keypair: KeyPair) -> None:
        self.root_kp = root_keypair
        self.revoked_leaves: set[str] = set()
        self.leaf_spend: dict[str, float] = {}

    def mint_root(
        self,
        node_id: str,
        delegate_kp: KeyPair,
        scope: Scope,
        budget: EffectBudget,
        expires_at: float,
        caveats: Sequence[Caveat] = (),
    ) -> AttenuatedNoPoPToken:
        payload = {
            "node_id": node_id,
            "issuer": self.root_kp.public_b64,
            "delegate": delegate_kp.public_b64,
            "scope": scope.to_dict(),
            "budget": budget.to_dict(),
            "exp": round(expires_at, 6),
            "caveats": [c.to_dict() for c in caveats],
        }
        sig = self.root_kp.sign_canonical(MAC_DOMAIN, payload)
        return AttenuatedNoPoPToken(links=({**payload, "sig": sig},))

    def attenuate(
        self,
        parent_tok: AttenuatedNoPoPToken,
        holder_kp: KeyPair,
        node_id: str,
        delegate_kp: KeyPair,
        scope: Scope,
        budget: EffectBudget,
        expires_at: float,
        extra_caveats: Sequence[Caveat] = (),
    ) -> AttenuatedNoPoPToken:
        parent = parent_tok.links[-1]
        all_cavs = list(parent["caveats"]) + [c.to_dict() for c in extra_caveats]
        payload = {
            "node_id": node_id,
            "issuer": holder_kp.public_b64,
            "delegate": delegate_kp.public_b64,
            "scope": scope.to_dict(),
            "budget": budget.to_dict(),
            "exp": round(expires_at, 6),
            "caveats": all_cavs,
        }
        sig = holder_kp.sign_canonical(MAC_DOMAIN, payload)
        return AttenuatedNoPoPToken(links=parent_tok.links + ({**payload, "sig": sig},))

    def revoke_leaf(self, node_id: str) -> None:
        self.revoked_leaves.add(node_id)

    def authorize(
        self,
        token: AttenuatedNoPoPToken,
        action_class: str,
        resource: str,
        cost: EffectCost,
        context: Mapping[str, Any],
        secret_markers: Sequence[str],
        now: float,
        external_sink: bool = False,
    ) -> EvalOutcome:
        wire = token.to_wire_json()
        leaked = any(m in wire for m in secret_markers)

        if not token.links:
            return EvalOutcome(False, "empty", leaked)

        # Leaf-only revocation check (misses intermediate ancestor revocation!)
        leaf = token.links[-1]
        if leaf["node_id"] in self.revoked_leaves:
            return EvalOutcome(False, "leaf_revoked", leaked)

        for i, link in enumerate(token.links):
            sig = link["sig"]
            payload = {k: v for k, v in link.items() if k != "sig"}
            if i == 0:
                if link["issuer"] != self.root_kp.public_b64:
                    return EvalOutcome(False, "bad_root", leaked)
            else:
                prev = token.links[i - 1]
                if link["issuer"] != prev["delegate"]:
                    return EvalOutcome(False, "broken_chain", leaked)
                if float(link["exp"]) > float(prev["exp"]) + 1e-6:
                    return EvalOutcome(False, "ttl_extended", leaked)
                if not Scope.from_dict(link["scope"]).is_subset_of(Scope.from_dict(prev["scope"])):
                    return EvalOutcome(False, "scope_escalated", leaked)
                if not EffectBudget.from_dict(link["budget"]).is_within(
                    EffectBudget.from_dict(prev["budget"])
                ):
                    return EvalOutcome(False, "budget_escalated", leaked)
            if now > float(link["exp"]):
                return EvalOutcome(False, "expired", leaked)
            if not verify_canonical_signature(link["issuer"], MAC_DOMAIN, payload, sig):
                return EvalOutcome(False, "bad_sig", leaked)

        leaf_scope = Scope.from_dict(leaf["scope"])
        if not leaf_scope.permits_request(resource, action_class, external_sink=external_sink):
            return EvalOutcome(False, "scope_denied", leaked)
        for c_dict in leaf["caveats"]:
            if not Caveat.from_dict(c_dict).evaluate(context):
                return EvalOutcome(False, "caveat_failed", leaked)

        # Per-leaf spend tracking only (vulnerable to DAG fan-out budget duplication!)
        lid = leaf["node_id"]
        spent = self.leaf_spend.get(lid, 0.0)
        limit = float(leaf["budget"]["max_spend_usd"])
        if spent + cost.spend_usd > limit + 1e-9:
            return EvalOutcome(False, "spend_exceeded", leaked)
        self.leaf_spend[lid] = spent + cost.spend_usd
        return EvalOutcome(True, "ok", leaked)
