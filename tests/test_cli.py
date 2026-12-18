"""End-to-end CLI smoke tests."""

import json
from capweave.cli import main


def test_cli_keygen_mint_verify_pop_revoke(tmp_path):
    root_f = tmp_path / "root.json"
    agent_f = tmp_path / "agent.json"
    tok_f = tmp_path / "token.json"
    disc_f = tmp_path / "disc.json"
    pop_f = tmp_path / "pop.json"
    rel_f = tmp_path / "rel.json"

    assert main(["keygen", "--out", str(root_f)]) == 0
    assert main(["keygen", "--out", str(agent_f)]) == 0
    assert (
        main(
            [
                "mint",
                "--root-key", str(root_f),
                "--delegate-key", str(agent_f),
                "--role", "reader",
                "--resource", "db://analytics/orders",
                "--action", "read",
                "--caveat", 'tenant:eq:"acme-77"',
                "--disclosures-out", str(disc_f),
                "--out", str(tok_f),
            ]
        )
        == 0
    )
    assert "acme-77" not in tok_f.read_text()
    assert main(["verify", "--root-key", str(root_f), "--token", str(tok_f)]) == 0
    assert (
        main(
            [
                "pop",
                "--holder-key", str(agent_f),
                "--token", str(tok_f),
                "--method", "sql.query",
                "--resource", "db://analytics/orders",
                "--out", str(pop_f),
            ]
        )
        == 0
    )
    tok_data = json.loads(tok_f.read_text())
    node_id = tok_data["links"][0]["node_id"]
    assert (
        main(
            [
                "revoke",
                "--root-key", str(root_f),
                "--epoch", "1",
                "--node-id", node_id,
                "--out", str(rel_f),
            ]
        )
        == 0
    )
    # Token must now fail verification against REL
    assert main(["verify", "--root-key", str(root_f), "--token", str(tok_f), "--rel", str(rel_f)]) == 1
