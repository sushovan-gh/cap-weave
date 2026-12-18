"""Tests for Ed25519 delegation chains, PoP binding, blinded caveats, and offline verification."""

import time
import pytest

from capweave import (
    BlindedCaveat,
    CapabilityToken,
    Caveat,
    KeyPair,
    PoPProof,
    PolicyEnforcementPoint,
    PolicyViolationError,
    Role,
    Scope,
    EffectBudget,
    verify_token_chain,
)
from capweave.tokens import DelegationLink, LINK_DOMAIN


def _base_chain(now: float):
    root = KeyPair.generate()
    orch = KeyPair.generate()
    reader = KeyPair.generate()
    cav = BlindedCaveat.create(Caveat("tenant_id", "eq", "secret-tenant-9941"))
    t0 = CapabilityToken.mint_root(
        root_keypair=root,
        delegate_pubkey=orch.public_b64,
        role=Role.ORCHESTRATOR,
        scope=Scope(resources=("db://analytics/*",), actions=("plan", "read", "write"), max_depth=4),
        budget=EffectBudget(max_rows=500, max_writes=5, max_spend_usd=20.0, max_calls=20),
        ttl_seconds=300,
        caveats=[cav],
        issued_at=now,
    )
    t1 = t0.attenuate(
        holder_keypair=orch,
        delegate_pubkey=reader.public_b64,
        role=Role.READER,
        scope=Scope(resources=("db://analytics/orders",), actions=("read",), max_depth=2),
        budget=EffectBudget(max_rows=100, max_writes=0, max_spend_usd=0.0, max_calls=5),
        ttl_seconds=120,
        issued_at=now,
    )
    return root, orch, reader, cav, t0, t1


def test_offline_chain_verification_and_zero_caveat_leakage():
    now = time.time()
    root, _orch, _reader, cav, _t0, t1 = _base_chain(now)
    res = verify_token_chain(t1, root.public_b64, now=now + 1)
    assert res.valid, res.reason
    wire = t1.to_wire_json()
    assert "secret-tenant-9941" not in wire
    assert "tenant_id" not in wire
    assert cav.commitment in wire
    # Round-trip wire deserialization
    restored = CapabilityToken.from_wire_json(wire)
    assert restored.token_digest() == t1.token_digest()
    assert verify_token_chain(restored, root.public_b64, now=now + 1).valid


def test_pop_theft_replay_and_target_substitution():
    now = time.time()
    root, _orch, reader, cav, _t0, t1 = _base_chain(now)
    thief = KeyPair.generate()
    pep = PolicyEnforcementPoint(root.public_b64)

    # Legitimate PoP succeeds
    good_pop = PoPProof.create(
        reader, t1, "mcp.call", "db://analytics/orders", {"limit": 10}, timestamp=now
    )
    dec = pep.authorize(
        t1,
        good_pop,
        "read",
        "mcp.call",
        "db://analytics/orders",
        {"limit": 10},
        disclosures=[cav],
        caveat_context={"tenant_id": "secret-tenant-9941"},
        now=now + 1,
    )
    assert dec.allowed, dec.reason

    # Nonce replay of exact same PoP is blocked
    replay = pep.authorize(
        t1,
        good_pop,
        "read",
        "mcp.call",
        "db://analytics/orders",
        {"limit": 10},
        disclosures=[cav],
        caveat_context={"tenant_id": "secret-tenant-9941"},
        now=now + 2,
    )
    assert not replay.allowed
    assert replay.reason == "pop_nonce_replayed"

    # Thief who stole token but lacks reader private key cannot forge PoP
    stolen_pop = PoPProof.create(
        thief, t1, "mcp.call", "db://analytics/orders", {"limit": 10}, timestamp=now + 2
    )
    dec_thief = pep.authorize(
        t1,
        stolen_pop,
        "read",
        "mcp.call",
        "db://analytics/orders",
        {"limit": 10},
        disclosures=[cav],
        caveat_context={"tenant_id": "secret-tenant-9941"},
        now=now + 2,
    )
    assert not dec_thief.allowed
    assert dec_thief.reason == "pop_invalid_signature"

    # Confused-deputy target/args substitution blocked
    sub_pop = PoPProof.create(
        reader, t1, "mcp.call", "db://analytics/orders", {"limit": 5}, timestamp=now + 3
    )
    dec_sub = pep.authorize(
        t1,
        sub_pop,
        "read",
        "mcp.call",
        "db://analytics/orders",
        {"limit": 5000},
        disclosures=[cav],
        caveat_context={"tenant_id": "secret-tenant-9941"},
        now=now + 3,
    )
    assert not dec_sub.allowed
    assert dec_sub.reason == "pop_args_hash_mismatch"


def test_ttl_self_extension_and_caveat_stripping_rejected():
    now = time.time()
    root, orch, reader, _cav, t0, _t1 = _base_chain(now)

    # Craft forged link attempting TTL self-extension (> parent expires_at)
    parent = t0.leaf
    bad_payload = {
        "budget": EffectBudget(max_rows=50, max_writes=0, max_spend_usd=0.0, max_calls=5).to_dict(),
        "caveat_commitments": list(parent.caveat_commitments),
        "caveat_root": parent.caveat_root,
        "delegate_pubkey": reader.public_b64,
        "expires_at": round(parent.expires_at + 600.0, 6),
        "issued_at": round(now, 6),
        "issuer_pubkey": orch.public_b64,
        "node_id": "n_ext",
        "parent_node_id": parent.node_id,
        "prev_link_digest": parent.digest(),
        "role": Role.READER.value,
        "scope": Scope(resources=("db://analytics/orders",), actions=("read",), max_depth=2).to_dict(),
        "split_manifest_digest": None,
        "split_slot": None,
    }
    bad_sig = orch.sign_canonical(LINK_DOMAIN, bad_payload)
    bad_link = DelegationLink.from_wire_dict({**bad_payload, "signature": bad_sig})
    forged_ttl = CapabilityToken(links=(parent, bad_link))
    res = verify_token_chain(forged_ttl, root.public_b64, now=now + 1)
    assert not res.valid
    assert res.reason == "ttl_extension_forbidden"

    # Craft forged link attempting to strip parent's blinded caveat
    from capweave.tokens import compute_caveat_root
    strip_payload = dict(bad_payload)
    strip_payload["expires_at"] = parent.expires_at
    strip_payload["node_id"] = "n_strip"
    strip_payload["caveat_commitments"] = []
    strip_payload["caveat_root"] = compute_caveat_root([])
    strip_sig = orch.sign_canonical(LINK_DOMAIN, strip_payload)
    strip_link = DelegationLink.from_wire_dict({**strip_payload, "signature": strip_sig})
    forged_strip = CapabilityToken(links=(parent, strip_link))
    res2 = verify_token_chain(forged_strip, root.public_b64, now=now + 1)
    assert not res2.valid
    assert res2.reason == "caveat_stripping_forbidden"


def test_tampered_caveat_disclosure_rejected():
    now = time.time()
    root, _orch, reader, cav, _t0, t1 = _base_chain(now)
    pep = PolicyEnforcementPoint(root.public_b64)
    pop = PoPProof.create(reader, t1, "mcp.call", "db://analytics/orders", {}, timestamp=now)
    tampered = BlindedCaveat(
        commitment=cav.commitment,
        salt_b64=cav.salt_b64,
        caveat=Caveat("tenant_id", "eq", "attacker-tenant"),
    )
    dec = pep.authorize(
        t1,
        pop,
        "read",
        "mcp.call",
        "db://analytics/orders",
        {},
        disclosures=[tampered],
        caveat_context={"tenant_id": "attacker-tenant"},
        now=now + 1,
    )
    assert not dec.allowed
    assert dec.reason == "caveat_commitment_mismatch"
