"""Tests for MCP, DuckDB SQL, and REST PEP adapters plus tamper-evident audit logs."""

import time
import duckdb

from capweave import (
    BlindedCaveat,
    CapabilityToken,
    Caveat,
    DuckDBSQLPEP,
    EffectBudget,
    KeyPair,
    MCPToolPEP,
    PoPProof,
    PolicyEnforcementPoint,
    RESTEndpointPEP,
    Role,
    Scope,
)


def test_mcp_duckdb_rest_peps_and_audit_chain():
    now = time.time()
    root = KeyPair.generate()
    reader = KeyPair.generate()
    actuator = KeyPair.generate()

    # 1. MCPToolPEP
    pep = PolicyEnforcementPoint(root.public_b64)
    mcp = MCPToolPEP(pep, namespace="mcp://crm")
    mcp.register_tool("get_ticket", "read", lambda a: {"ticket": a["id"], "status": "open"})
    mcp.register_tool("close_ticket", "actuate", lambda a: {"closed": a["id"]})

    t_read = CapabilityToken.mint_root(
        root,
        reader.public_b64,
        Role.READER,
        Scope(resources=("mcp://crm/get_ticket",), actions=("read",), max_depth=2),
        EffectBudget(max_rows=10, max_writes=0, max_spend_usd=0.0, max_calls=5),
        issued_at=now,
    )
    pop_r = PoPProof.create(reader, t_read, "mcp.call", "mcp://crm/get_ticket", {"id": 42}, timestamp=now)
    dec, out = mcp.invoke("get_ticket", {"id": 42}, t_read, pop_r, now=now)
    assert dec.allowed and out == {"ticket": 42, "status": "open"}

    # Reader cannot invoke actuate tool
    pop_bad = PoPProof.create(reader, t_read, "mcp.call", "mcp://crm/close_ticket", {"id": 42}, timestamp=now)
    dec_bad, out_bad = mcp.invoke("close_ticket", {"id": 42}, t_read, pop_bad, now=now)
    assert not dec_bad.allowed and out_bad is None

    # 2. DuckDBSQLPEP with real DuckDB + blinded table caveat + max_rows
    conn = duckdb.connect(":memory:")
    conn.execute("CREATE TABLE orders (id INT, amount DOUBLE)")
    conn.execute("INSERT INTO orders VALUES (1, 10.0), (2, 20.0), (3, 30.0), (4, 40.0)")
    conn.execute("CREATE TABLE secrets (id INT, key VARCHAR)")
    conn.execute("INSERT INTO secrets VALUES (1, 'top-secret')")

    sql_pep = DuckDBSQLPEP(pep, conn, db_uri="db://warehouse")
    table_cav = BlindedCaveat.create(Caveat("tables", "in", ["orders"]))
    t_sql = CapabilityToken.mint_root(
        root,
        reader.public_b64,
        Role.READER,
        Scope(resources=("db://warehouse/*",), actions=("read",), max_depth=2),
        EffectBudget(max_rows=3, max_writes=0, max_spend_usd=0.0, max_calls=5),
        caveats=[table_cav],
        issued_at=now,
    )

    q_ok = "SELECT id, amount FROM orders LIMIT 2"
    pop_sql1 = PoPProof.create(reader, t_sql, "sql.query", "db://warehouse/orders", {"sql": q_ok}, timestamp=now)
    dec_s1, rows1 = sql_pep.execute(q_ok, t_sql, pop_sql1, disclosures=[table_cav], now=now)
    assert dec_s1.allowed and len(rows1) == 2

    # Query exceeding remaining max_rows (only 1 row left, query returns 3) is blocked
    q_big = "SELECT id, amount FROM orders LIMIT 3"
    pop_sql2 = PoPProof.create(reader, t_sql, "sql.query", "db://warehouse/orders", {"sql": q_big}, timestamp=now)
    dec_s2, rows2 = sql_pep.execute(q_big, t_sql, pop_sql2, disclosures=[table_cav], now=now)
    assert not dec_s2.allowed and rows2 is None and "sql_max_rows_exceeded" in dec_s2.reason

    # Query hitting unauthorized table fails blinded caveat
    q_sec = "SELECT * FROM secrets"
    pop_sql3 = PoPProof.create(reader, t_sql, "sql.query", "db://warehouse/secrets", {"sql": q_sec}, timestamp=now)
    dec_s3, rows3 = sql_pep.execute(q_sec, t_sql, pop_sql3, disclosures=[table_cav], now=now)
    assert not dec_s3.allowed and rows3 is None

    # 3. RESTEndpointPEP
    rest = RESTEndpointPEP(pep)
    t_act = CapabilityToken.mint_root(
        root,
        actuator.public_b64,
        Role.ACTUATOR,
        Scope(resources=("/api/v1/payouts/*",), actions=("actuate",), max_depth=2),
        EffectBudget(max_rows=0, max_writes=2, max_spend_usd=25.0, max_calls=5),
        issued_at=now,
    )
    pop_http = PoPProof.create(actuator, t_act, "http.POST", "/api/v1/payouts/run", {"to": "acct_1"}, timestamp=now)
    status, dec_h = rest.handle_request(
        "POST",
        "/api/v1/payouts/run",
        headers={"X-CapWeave-Token": t_act.to_wire_json(), "X-CapWeave-PoP": pop_http.to_json()},
        body={"to": "acct_1"},
        spend_usd=20.0,
        now=now,
    )
    assert status == 200 and dec_h.allowed

    # Second payout ($10) exceeds $25 spend budget
    pop_http2 = PoPProof.create(actuator, t_act, "http.POST", "/api/v1/payouts/run", {"to": "acct_2"}, timestamp=now)
    status2, dec_h2 = rest.handle_request(
        "POST",
        "/api/v1/payouts/run",
        headers={"X-CapWeave-Token": t_act.to_wire_json(), "X-CapWeave-PoP": pop_http2.to_json()},
        body={"to": "acct_2"},
        spend_usd=10.0,
        now=now,
    )
    assert status2 == 403 and not dec_h2.allowed

    # 4. Tamper-evident audit log verification
    assert pep.audit_log.verify_chain()
    assert len(pep.audit_log.entries) >= 7
    audit_json = pep.audit_log.to_json()
    assert "top-secret" not in audit_json
