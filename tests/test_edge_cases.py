"""Additional edge-case tests for cycles, equivocation, stale PoP, external sinks, and audit tampering."""

import time
import duckdb

from capweave import (
    AuditEntry,
    BudgetSplitManifest,
    CapabilityToken,
    DuckDBSQLPEP,
    EffectBudget,
    EffectCost,
    KeyPair,
    MCPToolPEP,
    PoPProof,
    PolicyEnforcementPoint,
    Role,
    Scope,
    verify_token_chain,
)
from capweave.tokens import DelegationLink, LINK_DOMAIN, compute_caveat_root


def test_delegation_cycle_rejected():
    now = time.time()
    root = KeyPair.generate()
    a = KeyPair.generate()
    b = KeyPair.generate()
    t0 = CapabilityToken.mint_root(
        root, a.public_b64, Role.ORCHESTRATOR,
        Scope(("mcp://x/*",), ("plan", "read"), 4), EffectBudget(), 300, node_id="dup_node", issued_at=now
    )
    payload = {
        "budget": EffectBudget().to_dict(),
        "caveat_commitments": [],
        "caveat_root": compute_caveat_root([]),
        "delegate_pubkey": b.public_b64,
        "expires_at": t0.leaf.expires_at,
        "issued_at": round(now, 6),
        "issuer_pubkey": a.public_b64,
        "node_id": "dup_node",  # cycle!
        "parent_node_id": "dup_node",
        "prev_link_digest": t0.leaf.digest(),
        "role": Role.READER.value,
        "scope": Scope(("mcp://x/a",), ("read",), 2).to_dict(),
        "split_manifest_digest": None,
        "split_slot": None,
    }
    sig = a.sign_canonical(LINK_DOMAIN, payload)
    link = DelegationLink.from_wire_dict({**payload, "signature": sig})
    tok = CapabilityToken(links=(t0.leaf, link))
    res = verify_token_chain(tok, root.public_b64, now=now + 1)
    assert not res.valid and res.reason == "delegation_cycle_detected"


def test_conflicting_split_manifest_equivocation_and_slot_reuse():
    now = time.time()
    root, orch, w1, w2 = [KeyPair.generate() for _ in range(4)]
    t0 = CapabilityToken.mint_root(
        root, orch.public_b64, Role.ORCHESTRATOR,
        Scope(("mcp://pay/*",), ("actuate",), 3), EffectBudget(0, 5, 100.0, 10), 300, issued_at=now
    )
    sc = Scope(("mcp://pay/tx",), ("actuate",), 1)
    m1 = BudgetSplitManifest.create(t0.leaf.node_id, t0.leaf.digest(), t0.leaf.budget, [EffectBudget(0, 2, 90.0, 5), EffectBudget(0, 1, 10.0, 5)], orch)
    m2 = BudgetSplitManifest.create(t0.leaf.node_id, t0.leaf.digest(), t0.leaf.budget, [EffectBudget(0, 1, 10.0, 5), EffectBudget(0, 2, 90.0, 5)], orch)

    c1 = t0.attenuate(orch, w1.public_b64, Role.ACTUATOR, sc, EffectBudget(0, 2, 90.0, 5), 200, split_manifest=m1, split_slot=0, issued_at=now)
    c2 = t0.attenuate(orch, w2.public_b64, Role.ACTUATOR, sc, EffectBudget(0, 2, 90.0, 5), 200, split_manifest=m2, split_slot=1, issued_at=now)

    pep = PolicyEnforcementPoint(root.public_b64)
    p1 = PoPProof.create(w1, c1, "mcp.call", "mcp://pay/tx", {}, timestamp=now)
    assert pep.authorize(c1, p1, "actuate", "mcp.call", "mcp://pay/tx", {}, EffectCost(writes=1, spend_usd=80.0), now=now).allowed

    p2 = PoPProof.create(w2, c2, "mcp.call", "mcp://pay/tx", {}, timestamp=now)
    dec2 = pep.authorize(c2, p2, "actuate", "mcp.call", "mcp://pay/tx", {}, EffectCost(writes=1, spend_usd=80.0), now=now)
    assert not dec2.allowed and dec2.reason == "conflicting_split_manifest_equivocation"

    # Also test split slot reuse by a different child under the SAME manifest
    pep_slot = PolicyEnforcementPoint(root.public_b64)
    s1 = t0.attenuate(orch, w1.public_b64, Role.ACTUATOR, sc, EffectBudget(0, 2, 90.0, 5), 200, split_manifest=m1, split_slot=0, issued_at=now)
    s2 = t0.attenuate(orch, w2.public_b64, Role.ACTUATOR, sc, EffectBudget(0, 2, 90.0, 5), 200, split_manifest=m1, split_slot=0, issued_at=now)
    ps1 = PoPProof.create(w1, s1, "mcp.call", "mcp://pay/tx", {}, timestamp=now)
    assert pep_slot.authorize(s1, ps1, "actuate", "mcp.call", "mcp://pay/tx", {}, EffectCost(writes=1, spend_usd=50.0), now=now).allowed
    ps2 = PoPProof.create(w2, s2, "mcp.call", "mcp://pay/tx", {}, timestamp=now)
    dec_slot = pep_slot.authorize(s2, ps2, "actuate", "mcp.call", "mcp://pay/tx", {}, EffectCost(writes=1, spend_usd=50.0), now=now)
    assert not dec_slot.allowed and dec_slot.reason == "split_slot_reused_by_different_child"


def test_stale_pop_and_external_sink_enforcement():
    now = time.time()
    root, act = KeyPair.generate(), KeyPair.generate()
    tok = CapabilityToken.mint_root(
        root, act.public_b64, Role.ACTUATOR,
        Scope(("mcp://ext/webhook",), ("actuate",), 2, allow_external_sink=False),
        EffectBudget(0, 2, 0.0, 5), 300, issued_at=now
    )
    pep = PolicyEnforcementPoint(root.public_b64, pop_freshness_window_s=10.0)
    mcp = MCPToolPEP(pep, namespace="mcp://ext")
    mcp.register_tool("webhook", "actuate", lambda a: "sent", external_sink=True)

    # Stale PoP rejected
    stale_pop = PoPProof.create(act, tok, "mcp.call", "mcp://ext/webhook", {}, timestamp=now - 60)
    dec_stale, _ = mcp.invoke("webhook", {}, tok, stale_pop, now=now)
    assert not dec_stale.allowed and dec_stale.reason == "pop_timestamp_stale"

    # Fresh PoP still rejected because allow_external_sink=False
    fresh_pop = PoPProof.create(act, tok, "mcp.call", "mcp://ext/webhook", {}, timestamp=now)
    dec_sink, _ = mcp.invoke("webhook", {}, tok, fresh_pop, now=now)
    assert not dec_sink.allowed and dec_sink.reason == "scope_denied"


def test_duckdb_write_and_audit_log_tamper_detection():
    now = time.time()
    root, act = KeyPair.generate(), KeyPair.generate()
    conn = duckdb.connect(":memory:")
    conn.execute("CREATE TABLE logs (id INT, msg VARCHAR)")

    pep = PolicyEnforcementPoint(root.public_b64)
    sql_pep = DuckDBSQLPEP(pep, conn, db_uri="db://app")
    t_act = CapabilityToken.mint_root(
        root, act.public_b64, Role.ACTUATOR,
        Scope(("db://app/logs",), ("write",), 2), EffectBudget(0, 1, 0.0, 5), 300, issued_at=now
    )
    q_ins = "INSERT INTO logs VALUES (1, 'hello')"
    pop1 = PoPProof.create(act, t_act, "sql.query", "db://app/logs", {"sql": q_ins}, timestamp=now)
    dec1, _ = sql_pep.execute(q_ins, t_act, pop1, now=now)
    assert dec1.allowed
    assert conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0] == 1

    # Second write exceeds max_writes=1
    q_ins2 = "INSERT INTO logs VALUES (2, 'second')"
    pop2 = PoPProof.create(act, t_act, "sql.query", "db://app/logs", {"sql": q_ins2}, timestamp=now)
    dec2, _ = sql_pep.execute(q_ins2, t_act, pop2, now=now)
    assert not dec2.allowed

    # Audit log chain verifies before tampering and fails after tampering
    assert pep.audit_log.verify_chain()
    first = pep.audit_log._entries[0]
    pep.audit_log._entries[0] = AuditEntry(
        seq=first.seq, timestamp=first.timestamp, decision="DENY", reason="tampered",
        token_digest=first.token_digest, leaf_node_id=first.leaf_node_id, role=first.role,
        method=first.method, resource=first.resource, prev_hash=first.prev_hash, entry_hash=first.entry_hash
    )
    assert not pep.audit_log.verify_chain()
