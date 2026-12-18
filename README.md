# CapWeave

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25366169.svg)](https://doi.org/10.5281/zenodo.25366169)

**Decentralized, Sender-Constrained Cryptographic Capability Delegation & Cascade-Revocation Engine for Multi-Agent AI Systems**

CapWeave enforces deterministic, model-independent authorization across multi-hop AI agent delegation DAGs using Ed25519 signature-chained capability tokens, holder-of-key Proof-of-Possession (PoP), privacy-preserving blinded caveat commitments, CISA-aligned separation of duties, split-safe DAG fan-out effect budgets, and instant O(depth) subtree cascade revocation via compact signed Revocation Epoch Lists (RELs).

## Key Capabilities

- **Ed25519 Signature-Chained Offline Tokens (`capweave/tokens.py`)**: Root authority mints root tokens; agents derive strictly attenuated child tokens (`attenuate()`, `fan_out()`) verifiable offline with only the root public key and latest signed REL.
- **Sender-Constrained Holder-of-Key PoP (`PoPProof`)**: Binds every invocation to `(token_digest, method, resource, args_hash, nonce, timestamp)` signed by the leaf delegate's Ed25519 private key, blocking stolen-token replay and confused-deputy argument substitution.
- **Blinded Caveat Commitments**: Salted SHA-256 Merkle commitments keep **0% plaintext caveats** in wire/prompt tokens while enforcing selective out-of-band disclosures at the PEP.
- **CISA Separation of Duties (`capweave/policy.py`)**: Enforces `orchestrator`, `reader`, and `actuator` role transition and action matrices alongside a monotonic scope meet-semilattice (`child <= parent`).
- **Split-Safe DAG Fan-Out Budgets (`BudgetSplitManifest`)**: Cryptographically proves `sum(b_i) <= B_parent` across parallel fan-out branches and detects unsplit fan-out amplification, manifest equivocation, and slot reuse.
- **Instant Subtree Cascade Revocation (`capweave/revocation.py`)**: Signed monotonic RELs revoke any intermediate node and its entire descendant subtree offline in O(depth) time with O(1) REL size.
- **Model-Independent PEPs & Audit Logs (`capweave/pep.py`)**: Ready-to-use adapters for MCP tool servers (`MCPToolPEP`), live DuckDB SQL (`DuckDBSQLPEP`), and REST endpoints (`RESTEndpointPEP`), backed by SHA-256 hash-chained tamper-evident audit logs.

## WeaveSecBench Results

Reproducible benchmark (`python -m benchmarks.weavesecbench`): **480 paired attack/benign multi-hop DAG scenarios per system** (30 attack + 30 benign across 8 threat classes = 1,920 total executed evaluations).

| System | Attacks Blocked | ABR (%) | FPR (%) | Plaintext Caveat Leakage (%) |
|---|---:|---:|---:|---:|
| StaticRBAC | 0 / 240 | 0.00% | 0.00% | 100.00% |
| BearerJWT | 45 / 240 | 18.75% | 0.00% | 100.00% |
| AttenuatedNoPoP | 90 / 240 | 37.50% | 0.00% | 100.00% |
| **CapWeave** | **240 / 240** | **100.00%** | **0.00%** | **0.00%** |

### Measured Latency & Revocation Scaling

- **Primitives (p50 / p95 / p99)**: `mint_root` 55.6 / 87.9 / 94.4 µs; `attenuate` 82.0 / 133.0 / 142.3 µs; `pop_sign` 66.2 / 106.6 / 108.3 µs.
- **Offline Chain + PoP Verification**: Depth 1 = 510.3 µs (1,714 B); Depth 4 = 937.8 µs (4,372 B); Depth 8 = 1,512.7 µs (7,917 B).
- **Subtree Cascade Revocation (N=1,000)**: Constant **233 B** cascade REL vs. **12,222 B** flat leaf-revocation REL (**52.5x smaller**), ~114.6 µs/node offline rejection.

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
.venv/bin/python -m benchmarks.weavesecbench
.venv/bin/python benchmarks/plot_results.py
```

### CLI Usage

```bash
capweave keygen --out root.json
capweave keygen --out agent.json
capweave mint --root-key root.json --delegate-key agent.json \
  --role reader --resource "db://analytics/orders" --action read \
  --caveat 'tenant_id:eq:"acme-42"' --disclosures-out disc.json --out token.json
capweave verify --root-key root.json --token token.json
```

## Paper

The full technical paper is included in [`paper/main.tex`](paper/main.tex) and compiled at [`paper/main.pdf`](paper/main.pdf).

## License

MIT License — Copyright (c) 2026 Sushovan Mandal.

## Citation

If you use this repository in your work, please cite:

```bibtex
@misc{mandal2026capweave,
  author       = {Sushovan Mandal},
  title        = {CapWeave: Decentralized, Sender-Constrained Cryptographic Capability Delegation and Cascade Revocation for Multi-Agent AI Systems},
  year         = {2026},
  howpublished = {\url{https://github.com/sushovan-gh/cap-weave}},
  doi          = {10.5281/zenodo.25366169}
}
```
