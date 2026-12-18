"""Command-line interface for CapWeave keygen, mint, attenuate, PoP, verify, and REL management."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .crypto import KeyPair
from .policy import EffectBudget, Role, Scope
from .revocation import RevocationEpochList
from .tokens import BlindedCaveat, CapabilityToken, Caveat, PoPProof, verify_token_chain


def _cmd_keygen(args: argparse.Namespace) -> int:
    kp = KeyPair.generate()
    out = {"private_b64": kp.private_b64, "public_b64": kp.public_b64}
    text = json.dumps(out, indent=2)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


def _cmd_mint(args: argparse.Namespace) -> int:
    root_kp = KeyPair.from_private_b64(json.loads(Path(args.root_key).read_text())["private_b64"])
    delegate_pub = json.loads(Path(args.delegate_key).read_text())["public_b64"]
    caveats = []
    for raw in args.caveat or []:
        k, op, val = raw.split(":", 2)
        caveats.append(BlindedCaveat.create(Caveat(key=k, op=op, value=json.loads(val))))
    tok = CapabilityToken.mint_root(
        root_keypair=root_kp,
        delegate_pubkey=delegate_pub,
        role=Role(args.role),
        scope=Scope(
            resources=tuple(args.resource),
            actions=tuple(args.action),
            max_depth=args.max_depth,
            allow_external_sink=args.allow_external_sink,
        ),
        budget=EffectBudget(
            max_rows=args.max_rows,
            max_writes=args.max_writes,
            max_spend_usd=args.max_spend,
            max_calls=args.max_calls,
        ),
        ttl_seconds=args.ttl,
        caveats=caveats,
    )
    Path(args.out).write_text(tok.to_wire_json(), encoding="utf-8")
    if args.disclosures_out:
        Path(args.disclosures_out).write_text(
            json.dumps([c.to_disclosure_dict() for c in caveats], indent=2), encoding="utf-8"
        )
    print(json.dumps({"node_id": tok.leaf.node_id, "token_digest": tok.token_digest()}))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    root_pub = json.loads(Path(args.root_key).read_text())["public_b64"]
    tok = CapabilityToken.from_wire_json(Path(args.token).read_text(encoding="utf-8"))
    rel = None
    if args.rel:
        rel = RevocationEpochList.from_dict(json.loads(Path(args.rel).read_text(encoding="utf-8")))
    res = verify_token_chain(tok, root_pub, rel=rel)
    print(json.dumps({"valid": res.valid, "reason": res.reason, "depth": tok.depth}))
    return 0 if res.valid else 1


def _cmd_revoke(args: argparse.Namespace) -> int:
    root_kp = KeyPair.from_private_b64(json.loads(Path(args.root_key).read_text())["private_b64"])
    rel = RevocationEpochList.issue(root_kp, epoch=args.epoch, revoked_nodes=args.node_id)
    Path(args.out).write_text(json.dumps(rel.to_dict(), indent=2), encoding="utf-8")
    print(json.dumps({"epoch": rel.epoch, "revoked_count": len(rel.revoked_nodes)}))
    return 0


def _cmd_pop(args: argparse.Namespace) -> int:
    holder_kp = KeyPair.from_private_b64(json.loads(Path(args.holder_key).read_text())["private_b64"])
    tok = CapabilityToken.from_wire_json(Path(args.token).read_text(encoding="utf-8"))
    proof = PoPProof.create(
        holder_keypair=holder_kp,
        token=tok,
        method=args.method,
        resource=args.resource,
        args=json.loads(args.args_json),
    )
    Path(args.out).write_text(proof.to_json(), encoding="utf-8")
    print(json.dumps({"nonce": proof.nonce, "token_digest": proof.token_digest}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="capweave", description="CapWeave cryptographic capability CLI")
    sub = p.add_subparsers(dest="command", required=True)

    kg = sub.add_parser("keygen", help="Generate an Ed25519 keypair")
    kg.add_argument("--out", help="Output JSON file path")
    kg.set_defaults(func=_cmd_keygen)

    mt = sub.add_parser("mint", help="Mint a root capability token")
    mt.add_argument("--root-key", required=True)
    mt.add_argument("--delegate-key", required=True)
    mt.add_argument("--role", choices=[r.value for r in Role], required=True)
    mt.add_argument("--resource", action="append", required=True)
    mt.add_argument("--action", action="append", required=True)
    mt.add_argument("--max-depth", type=int, default=4)
    mt.add_argument("--max-rows", type=int, default=1000)
    mt.add_argument("--max-writes", type=int, default=10)
    mt.add_argument("--max-spend", type=float, default=10.0)
    mt.add_argument("--max-calls", type=int, default=25)
    mt.add_argument("--ttl", type=float, default=300.0)
    mt.add_argument("--allow-external-sink", action="store_true")
    mt.add_argument("--caveat", action="append", help="key:op:json_value")
    mt.add_argument("--disclosures-out", help="Output file for out-of-band caveat disclosures")
    mt.add_argument("--out", required=True)
    mt.set_defaults(func=_cmd_mint)

    vf = sub.add_parser("verify", help="Offline-verify a capability token chain")
    vf.add_argument("--root-key", required=True)
    vf.add_argument("--token", required=True)
    vf.add_argument("--rel", help="Optional signed REL JSON path")
    vf.set_defaults(func=_cmd_verify)

    rv = sub.add_parser("revoke", help="Issue a signed Revocation Epoch List (REL)")
    rv.add_argument("--root-key", required=True)
    rv.add_argument("--epoch", type=int, required=True)
    rv.add_argument("--node-id", action="append", required=True)
    rv.add_argument("--out", required=True)
    rv.set_defaults(func=_cmd_revoke)

    pp = sub.add_parser("pop", help="Create a sender-constrained PoP proof")
    pp.add_argument("--holder-key", required=True)
    pp.add_argument("--token", required=True)
    pp.add_argument("--method", required=True)
    pp.add_argument("--resource", required=True)
    pp.add_argument("--args-json", default="{}")
    pp.add_argument("--out", required=True)
    pp.set_defaults(func=_cmd_pop)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
