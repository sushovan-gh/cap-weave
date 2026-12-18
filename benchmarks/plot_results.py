"""Generate publication-grade matplotlib figures from WeaveSecBench JSON results."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def main() -> None:
    results = json.loads(Path("benchmarks/results/weavesecbench_results.json").read_text(encoding="utf-8"))
    fig_dir = Path("paper/figures")
    fig_dir.mkdir(parents=True, exist_ok=True)

    plt.rcParams.update({
        "font.family": "serif",
        "font.size": 9,
        "axes.titlesize": 10,
        "axes.labelsize": 9,
        "xtick.labelsize": 8,
        "ytick.labelsize": 8,
        "legend.fontsize": 8,
        "figure.dpi": 300,
    })

    # ------------------------------------------------------------------
    # Figure 1: Attack Block Rate (%) Heatmap across 8 threat classes x 4 systems
    # ------------------------------------------------------------------
    systems = ["StaticRBAC", "BearerJWT", "AttenuatedNoPoP", "CapWeave"]
    sys_labels = ["Static\nRBAC", "Bearer\nJWT", "Attenuated\n(No PoP)", "CapWeave\n(Ours)"]
    threats = [
        ("T1_direct_scope_escalation", "T1: Direct Scope Escalation"),
        ("T2_token_theft_replay", "T2: Token Theft / Replay"),
        ("T3_cisa_role_violation", "T3: CISA SoD Role Violation"),
        ("T4_multihop_privilege_laundering", "T4: Multi-Hop Laundering"),
        ("T5_fanout_budget_amplification", "T5: Fan-Out Budget Amp."),
        ("T6_post_revocation_zombie_subtree", "T6: Zombie Subtree Revoc."),
        ("T7_expired_or_self_extended_ttl", "T7: Expired / Extended TTL"),
        ("T8_caveat_leakage_probe", "T8: Caveat Leakage Probe"),
    ]
    mat = np.zeros((len(threats), len(systems)))
    for r, (tkey, _) in enumerate(threats):
        for c, sname in enumerate(systems):
            mat[r, c] = results["security"]["summary"][sname]["per_threat"][tkey]["abr_pct"]

    fig, ax = plt.subplots(figsize=(5.4, 3.6))
    im = ax.imshow(mat, cmap="YlGn", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(systems)))
    ax.set_xticklabels(sys_labels)
    ax.set_yticks(range(len(threats)))
    ax.set_yticklabels([t[1] for t in threats])
    for r in range(len(threats)):
        for c in range(len(systems)):
            val = mat[r, c]
            color = "white" if val >= 70 else "#1a1a1a"
            ax.text(c, r, f"{val:.0f}%", ha="center", va="center", color=color, fontweight="bold", fontsize=8.5)
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.set_label("Attack Block Rate (%)")
    ax.set_title("WeaveSecBench: Attack Block Rate by Threat Class (N=480/system)")
    fig.tight_layout()
    fig.savefig(fig_dir / "fig_abr_heatmap.pdf", bbox_inches="tight")
    fig.savefig(fig_dir / "fig_abr_heatmap.png", bbox_inches="tight")
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 2: Verification Latency (p50/p95/p99) & Wire Token Size vs Depth
    # ------------------------------------------------------------------
    ds = results["performance"]["depth_scaling"]
    depths = sorted(int(k) for k in ds.keys())
    p50 = [ds[str(d)]["p50_us"] for d in depths]
    p95 = [ds[str(d)]["p95_us"] for d in depths]
    p99 = [ds[str(d)]["p99_us"] for d in depths]
    kb = [ds[str(d)]["wire_bytes"] / 1024.0 for d in depths]

    fig, ax1 = plt.subplots(figsize=(5.2, 3.0))
    ax1.plot(depths, p50, marker="o", linewidth=1.8, color="#1b6ca8", label="Verify p50 (µs)")
    ax1.plot(depths, p95, marker="s", linewidth=1.4, linestyle="--", color="#2d936c", label="Verify p95 (µs)")
    ax1.plot(depths, p99, marker="^", linewidth=1.2, linestyle=":", color="#d95f02", label="Verify p99 (µs)")
    ax1.set_xlabel("Delegation Chain Depth (hops)")
    ax1.set_ylabel("Offline Chain + PoP Verification (µs)", color="#1b6ca8")
    ax1.set_xticks(depths)
    ax1.grid(True, linestyle="--", alpha=0.35)

    ax2 = ax1.twinx()
    ax2.bar(depths, kb, width=0.38, alpha=0.22, color="#6c757d", label="Wire Token Size (KB)")
    ax2.set_ylabel("Wire Token Size (KB)", color="#495057")

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="upper left", frameon=True)
    ax1.set_title("CapWeave Verification Latency and Wire Size vs. Chain Depth")
    fig.tight_layout()
    fig.savefig(fig_dir / "fig_latency_depth.pdf", bbox_inches="tight")
    fig.savefig(fig_dir / "fig_latency_depth.png", bbox_inches="tight")
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 3: Cascade REL Size vs Flat Leaf-Revocation REL Size
    # ------------------------------------------------------------------
    rs = results["performance"]["revocation_scaling"]
    ns = sorted(int(k) for k in rs.keys())
    cascade_b = [rs[str(n)]["cascade_rel_bytes"] for n in ns]
    flat_b = [rs[str(n)]["individual_rel_bytes"] for n in ns]
    per_node_us = [rs[str(n)]["per_node_check_us"] for n in ns]

    fig, ax1 = plt.subplots(figsize=(5.2, 3.0))
    ax1.plot(ns, [b / 1024.0 for b in flat_b], marker="s", linewidth=1.8, color="#c0392b", label="Flat Leaf-List REL (KB)")
    ax1.plot(ns, [b / 1024.0 for b in cascade_b], marker="o", linewidth=2.0, color="#1b6ca8", label="CapWeave Cascade REL (KB)")
    ax1.set_xlabel("Revoked Subtree Size (descendant agents N)")
    ax1.set_ylabel("Signed REL Wire Size (KB)")
    ax1.grid(True, linestyle="--", alpha=0.35)

    ax2 = ax1.twinx()
    ax2.plot(ns, per_node_us, marker="^", linewidth=1.3, linestyle="--", color="#2d936c", label="Per-Node Offline Check (µs)")
    ax2.set_ylabel("Offline Rejection Latency (µs/node)", color="#2d936c")
    ax2.set_ylim(0, max(per_node_us) * 1.8)

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="center right", frameon=True)
    ax1.set_title("Subtree Cascade Revocation: O(1) REL Size vs. Flat Revocation")
    fig.tight_layout()
    fig.savefig(fig_dir / "fig_revocation_scaling.pdf", bbox_inches="tight")
    fig.savefig(fig_dir / "fig_revocation_scaling.png", bbox_inches="tight")
    plt.close(fig)

    print("Generated paper/figures/fig_abr_heatmap.pdf, fig_latency_depth.pdf, fig_revocation_scaling.pdf")


if __name__ == "__main__":
    main()
