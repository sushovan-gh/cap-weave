"""Tests for signed Revocation Epoch Lists (RELs) and O(depth) subtree cascade revocation."""

import time
import pytest

from capweave import (
    CapabilityToken,
    EffectBudget,
    KeyPair,
    PolicyEnforcementPoint,
    RevocationAuthority,
    Role,
    Scope,
    verify_token_chain,
)


def test_subtree_cascade_revocation_and_sibling_isolation():
    now = time.time()
    root = KeyPair.generate()
    o1, o2, leaf_a, leaf_b = [KeyPair.generate() for _ in range(4)]
    ra = RevocationAuthority(root)

    t_root = CapabilityToken.mint_root(
        root,
        o1.public_b64,
        Role.ORCHESTRATOR,
        Scope(resources=("mcp://ops/*",), actions=("read",), max_depth=5),
        EffectBudget(max_rows=100, max_writes=0, max_spend_usd=0.0, max_calls=20),
        issued_at=now,
    )
    # Branch A: root -> o1 -> o2 -> leaf_a
    t_o2 = t_root.attenuate(
        o1,
        o2.public_b64,
        Role.ORCHESTRATOR,
        Scope(resources=("mcp://ops/a/*",), actions=("read",), max_depth=3),
        EffectBudget(max_rows=50, max_writes=0, max_spend_usd=0.0, max_calls=10),
        node_id="branch_a_mid",
        issued_at=now,
    )
    t_leaf_a = t_o2.attenuate(
        o2,
        leaf_a.public_b64,
        Role.READER,
        Scope(resources=("mcp://ops/a/status",), actions=("read",), max_depth=1),
        EffectBudget(max_rows=10, max_writes=0, max_spend_usd=0.0, max_calls=5),
        issued_at=now,
    )
    # Branch B: root -> o1 -> leaf_b
    t_leaf_b = t_root.attenuate(
        o1,
        leaf_b.public_b64,
        Role.READER,
        Scope(resources=("mcp://ops/b/status",), actions=("read",), max_depth=1),
        EffectBudget(max_rows=10, max_writes=0, max_spend_usd=0.0, max_calls=5),
        issued_at=now,
    )

    assert verify_token_chain(t_leaf_a, root.public_b64, rel=ra.latest_rel, now=now + 1).valid
    assert verify_token_chain(t_leaf_b, root.public_b64, rel=ra.latest_rel, now=now + 1).valid

    # Revoke intermediate node 'branch_a_mid' -> leaf_a cascades immediately, leaf_b stays valid
    rel1 = ra.revoke("branch_a_mid", issued_at=now + 2)
    res_a = verify_token_chain(t_leaf_a, root.public_b64, rel=rel1, now=now + 2)
    assert not res_a.valid
    assert res_a.revoked_node_id == "branch_a_mid"
    assert verify_token_chain(t_leaf_b, root.public_b64, rel=rel1, now=now + 2).valid

    # PEP rejects REL rollback to earlier epoch
    pep = PolicyEnforcementPoint(root.public_b64, initial_rel=rel1)
    old_rel = RevocationAuthority(root).latest_rel  # epoch 0
    with pytest.raises(ValueError, match="rollback"):
        pep.update_rel(old_rel)
