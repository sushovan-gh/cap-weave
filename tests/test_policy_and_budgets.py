"""Tests for monotonic scope lattice, CISA SoD roles, and split-safe DAG fan-out budgets."""

import time
import pytest

from capweave import (
    BudgetSplitManifest,
    CapabilityToken,
    EffectBudget,
    EffectCost,
    KeyPair,
    PoPProof,
    PolicyEnforcementPoint,
    PolicyViolationError,
    Role,
    Scope,
)


def test_cisa_sod_role_transitions_and_actions():
    now = time.time()
    root = KeyPair.generate()
    orch = KeyPair.generate()
    reader = KeyPair.generate()
    act = KeyPair.generate()

    t_orch = CapabilityToken.mint_root(
        root,
        orch.public_b64,
        Role.ORCHESTRATOR,
        Scope(resources=("mcp://billing/*",), actions=("plan", "read", "actuate"), max_depth=4),
        EffectBudget(max_rows=100, max_writes=5, max_spend_usd=50.0, max_calls=10),
        issued_at=now,
    )
    # Orchestrator cannot execute actuate directly
    pep = PolicyEnforcementPoint(root.public_b64)
    pop_o = PoPProof.create(orch, t_orch, "mcp.call", "mcp://billing/refund", {}, timestamp=now)
    dec_o = pep.authorize(t_orch, pop_o, "actuate", "mcp.call", "mcp://billing/refund", {}, now=now)
    assert not dec_o.allowed
    assert dec_o.reason == "cisa_sod_action_forbidden"

    # Orchestrator delegates to Reader; Reader cannot pivot to Actuator
    t_reader = t_orch.attenuate(
        orch,
        reader.public_b64,
        Role.READER,
        Scope(resources=("mcp://billing/invoices",), actions=("read",), max_depth=2),
        EffectBudget(max_rows=50, max_writes=0, max_spend_usd=0.0, max_calls=5),
        issued_at=now,
    )
    with pytest.raises(PolicyViolationError):
        t_reader.attenuate(
            reader,
            act.public_b64,
            Role.ACTUATOR,
            Scope(resources=("mcp://billing/invoices",), actions=("read",), max_depth=1),
            EffectBudget(max_rows=10, max_writes=0, max_spend_usd=0.0, max_calls=1),
            issued_at=now,
        )


def test_split_safe_fanout_conservation_and_amplification_blocking():
    now = time.time()
    root = KeyPair.generate()
    orch = KeyPair.generate()
    w1, w2 = KeyPair.generate(), KeyPair.generate()

    t_orch = CapabilityToken.mint_root(
        root,
        orch.public_b64,
        Role.ORCHESTRATOR,
        Scope(resources=("mcp://pay/*",), actions=("actuate",), max_depth=3),
        EffectBudget(max_rows=0, max_writes=4, max_spend_usd=100.0, max_calls=10),
        issued_at=now,
    )

    # Valid split: 60 + 40 = 100 <= 100
    s_child = Scope(resources=("mcp://pay/transfer",), actions=("actuate",), max_depth=1)
    _manifest, [t1, t2] = t_orch.fan_out(
        orch,
        [
            (w1.public_b64, Role.ACTUATOR, s_child, EffectBudget(0, 2, 60.0, 5)),
            (w2.public_b64, Role.ACTUATOR, s_child, EffectBudget(0, 2, 40.0, 5)),
        ],
        issued_at=now,
    )
    pep = PolicyEnforcementPoint(root.public_b64)
    p1 = PoPProof.create(w1, t1, "mcp.call", "mcp://pay/transfer", {"amt": 60}, timestamp=now)
    d1 = pep.authorize(t1, p1, "actuate", "mcp.call", "mcp://pay/transfer", {"amt": 60}, cost=EffectCost(writes=1, spend_usd=60.0), now=now)
    assert d1.allowed, d1.reason

    p2 = PoPProof.create(w2, t2, "mcp.call", "mcp://pay/transfer", {"amt": 40}, timestamp=now)
    d2 = pep.authorize(t2, p2, "actuate", "mcp.call", "mcp://pay/transfer", {"amt": 40}, cost=EffectCost(writes=1, spend_usd=40.0), now=now)
    assert d2.allowed, d2.reason

    # Invalid fan-out manifest exceeding parent budget raises PolicyViolationError
    with pytest.raises(PolicyViolationError):
        t_orch.fan_out(
            orch,
            [
                (w1.public_b64, Role.ACTUATOR, s_child, EffectBudget(0, 2, 60.0, 5)),
                (w2.public_b64, Role.ACTUATOR, s_child, EffectBudget(0, 2, 60.0, 5)),
            ],
            issued_at=now,
        )

    # Unsplit fan-out attack: malicious parent mints two separate unsplit children each claiming $100
    pep2 = PolicyEnforcementPoint(root.public_b64)
    u1 = t_orch.attenuate(orch, w1.public_b64, Role.ACTUATOR, s_child, EffectBudget(0, 2, 100.0, 5), issued_at=now)
    u2 = t_orch.attenuate(orch, w2.public_b64, Role.ACTUATOR, s_child, EffectBudget(0, 2, 100.0, 5), issued_at=now)
    pu1 = PoPProof.create(w1, u1, "mcp.call", "mcp://pay/transfer", {"amt": 80}, timestamp=now)
    assert pep2.authorize(u1, pu1, "actuate", "mcp.call", "mcp://pay/transfer", {"amt": 80}, cost=EffectCost(writes=1, spend_usd=80.0), now=now).allowed
    pu2 = PoPProof.create(w2, u2, "mcp.call", "mcp://pay/transfer", {"amt": 80}, timestamp=now)
    dec_amp = pep2.authorize(u2, pu2, "actuate", "mcp.call", "mcp://pay/transfer", {"amt": 80}, cost=EffectCost(writes=1, spend_usd=80.0), now=now)
    assert not dec_amp.allowed
    assert dec_amp.reason == "unsplit_fanout_budget_amplification"
