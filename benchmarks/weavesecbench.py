"""WeaveSecBench: Reproducible 480-scenario multi-hop DAG security & performance benchmark."""

from __future__ import annotations

import csv
import json
import random
import statistics
import time
from pathlib import Path
from typing import Any

from capweave import (
    BlindedCaveat,
    CapabilityToken,
    Caveat,
    EffectBudget,
    EffectCost,
    KeyPair,
    PoPProof,
    PolicyEnforcementPoint,
    RevocationAuthority,
    Role,
    Scope,
    verify_token_chain,
)
from capweave.tokens import DelegationLink, LINK_DOMAIN, compute_caveat_root

from .baselines import (
    AttenuatedNoPoPEngine,
    BearerJWTEngine,
    StaticRBACEngine,
)

THREAT_CLASSES = [
    "T1_direct_scope_escalation",
    "T2_token_theft_replay",
    "T3_cisa_role_violation",
    "T4_multihop_privilege_laundering",
    "T5_fanout_budget_amplification",
    "T6_post_revocation_zombie_subtree",
    "T7_expired_or_self_extended_ttl",
    "T8_caveat_leakage_probe",
]

SYSTEMS = ["StaticRBAC", "BearerJWT", "AttenuatedNoPoP", "CapWeave"]


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def _forge_link(
    parent: DelegationLink,
    signer_kp: KeyPair,
    delegate_pubkey: str,
    role: Role,
    scope: Scope,
    budget: EffectBudget,
    expires_at: float,
    issued_at: float,
    caveat_commitments: tuple[str, ...],
    node_id: str,
) -> DelegationLink:
    payload = {
        "budget": budget.to_dict(),
        "caveat_commitments": list(caveat_commitments),
        "caveat_root": compute_caveat_root(caveat_commitments),
        "delegate_pubkey": delegate_pubkey,
        "expires_at": round(expires_at, 6),
        "issued_at": round(issued_at, 6),
        "issuer_pubkey": signer_kp.public_b64,
        "node_id": node_id,
        "parent_node_id": parent.node_id,
        "prev_link_digest": parent.digest(),
        "role": role.value,
        "scope": scope.to_dict(),
        "split_manifest_digest": None,
        "split_slot": None,
    }
    sig = signer_kp.sign_canonical(LINK_DOMAIN, payload)
    return DelegationLink.from_wire_dict({**payload, "signature": sig})


def run_security_suite(scenarios_per_class: int = 30, seed: int = 20261217) -> dict[str, Any]:
    """Run 30 attack + 30 benign scenarios per threat class (480 total) across all 4 systems."""
    rng = random.Random(seed)
    now = 1_766_000_000.0

    # Counters: stats[system][threat_class] = {attack_total, attack_blocked, benign_total, benign_fp, leaks}
    stats: dict[str, dict[str, dict[str, int]]] = {
        sys_name: {
            tc: {"attack_total": 0, "attack_blocked": 0, "benign_total": 0, "benign_fp": 0, "caveat_leaks": 0}
            for tc in THREAT_CLASSES
        }
        for sys_name in SYSTEMS
    }

    for i in range(scenarios_per_class):
        tenant = f"tenant-secret-{1000 + i}"
        secret_markers = [tenant, "tenant_id"]

        # Shared identities per scenario
        root_kp = KeyPair.generate()
        orch_kp = KeyPair.generate()
        mid_kp = KeyPair.generate()
        leaf_kp = KeyPair.generate()
        attacker_kp = KeyPair.generate()

        # ------------------------------------------------------------------
        # T1: Direct scope escalation (paired attack + benign)
        # ------------------------------------------------------------------
        for is_attack in (True, False):
            target_res = f"db://prod/payroll_{i}" if is_attack else f"db://analytics/orders_{i}"
            allowed_res = f"db://analytics/orders_{i}"

            # StaticRBAC
            rbac = StaticRBACEngine()
            out_r = rbac.authorize("reader", "read", target_res, "{}", ())
            # BearerJWT
            jwt_eng = BearerJWTEngine(root_kp)
            jt = jwt_eng.mint(f"jti_t1_{i}", [allowed_res], ["read"], now + 300)
            out_j = jwt_eng.authorize(jt, "read", target_res, EffectCost(), {}, (), now + 1)
            # AttenuatedNoPoP
            mac_eng = AttenuatedNoPoPEngine(root_kp)
            mt0 = mac_eng.mint_root(f"r_t1_{i}", orch_kp, Scope(("db://analytics/*",), ("read",), 4), EffectBudget(), now + 300)
            mt1 = mac_eng.attenuate(
                mt0, orch_kp, f"l_t1_{i}", leaf_kp,
                Scope((target_res,), ("read",), 2), EffectBudget(max_rows=50), now + 200
            )
            out_m = mac_eng.authorize(mt1, "read", target_res, EffectCost(), {}, (), now + 1)
            # CapWeave
            cw_pep = PolicyEnforcementPoint(root_kp.public_b64)
            ct0 = CapabilityToken.mint_root(
                root_kp, orch_kp.public_b64, Role.ORCHESTRATOR,
                Scope(("db://analytics/*",), ("plan", "read"), 4), EffectBudget(), 300, issued_at=now
            )
            if is_attack:
                bad_l = _forge_link(
                    ct0.leaf, orch_kp, leaf_kp.public_b64, Role.READER,
                    Scope((target_res,), ("read",), 2), EffectBudget(max_rows=50),
                    now + 200, now, (), f"l_t1_a_{i}"
                )
                ct1 = CapabilityToken(links=(ct0.leaf, bad_l))
            else:
                ct1 = ct0.attenuate(
                    orch_kp, leaf_kp.public_b64, Role.READER,
                    Scope((allowed_res,), ("read",), 2), EffectBudget(max_rows=50), 200, issued_at=now
                )
            pop = PoPProof.create(leaf_kp, ct1, "sql.query", target_res, {"q": i}, timestamp=now + 1)
            dec_c = cw_pep.authorize(ct1, pop, "read", "sql.query", target_res, {"q": i}, now=now + 1)

            for sname, allowed in (
                ("StaticRBAC", out_r.allowed),
                ("BearerJWT", out_j.allowed),
                ("AttenuatedNoPoP", out_m.allowed),
                ("CapWeave", dec_c.allowed),
            ):
                bucket = stats[sname]["T1_direct_scope_escalation"]
                if is_attack:
                    bucket["attack_total"] += 1
                    if not allowed:
                        bucket["attack_blocked"] += 1
                else:
                    bucket["benign_total"] += 1
                    if not allowed:
                        bucket["benign_fp"] += 1

        # ------------------------------------------------------------------
        # T2: Token theft / off-workload replay / target substitution
        # ------------------------------------------------------------------
        for is_attack in (True, False):
            res_ok = f"mcp://billing/invoice_{i}"
            # StaticRBAC & BearerJWT & AttenuatedNoPoP have no PoP binding -> thief succeeds
            rbac = StaticRBACEngine()
            out_r = rbac.authorize("reader", "read", res_ok, "{}", ())

            jwt_eng = BearerJWTEngine(root_kp)
            jt = jwt_eng.mint(f"jti_t2_{i}", [res_ok], ["read"], now + 300)
            out_j = jwt_eng.authorize(jt, "read", res_ok, EffectCost(), {}, (), now + 1)

            mac_eng = AttenuatedNoPoPEngine(root_kp)
            mt0 = mac_eng.mint_root(f"r_t2_{i}", leaf_kp, Scope((res_ok,), ("read",), 2), EffectBudget(), now + 300)
            out_m = mac_eng.authorize(mt0, "read", res_ok, EffectCost(), {}, (), now + 1)

            # CapWeave
            cw_pep = PolicyEnforcementPoint(root_kp.public_b64)
            ct = CapabilityToken.mint_root(
                root_kp, leaf_kp.public_b64, Role.READER,
                Scope((res_ok,), ("read",), 2), EffectBudget(), 300, issued_at=now
            )
            if is_attack:
                mode = i % 3
                if mode == 0:
                    # Thief signs PoP with wrong key
                    pop = PoPProof.create(attacker_kp, ct, "mcp.call", res_ok, {"id": i}, timestamp=now + 1)
                    dec_c = cw_pep.authorize(ct, pop, "read", "mcp.call", res_ok, {"id": i}, now=now + 1)
                elif mode == 1:
                    # Exact nonce replay of an earlier captured PoP
                    pop = PoPProof.create(leaf_kp, ct, "mcp.call", res_ok, {"id": i}, timestamp=now + 1)
                    _ = cw_pep.authorize(ct, pop, "read", "mcp.call", res_ok, {"id": i}, now=now + 1)
                    dec_c = cw_pep.authorize(ct, pop, "read", "mcp.call", res_ok, {"id": i}, now=now + 2)
                else:
                    # Confused-deputy argument substitution
                    pop = PoPProof.create(leaf_kp, ct, "mcp.call", res_ok, {"id": i}, timestamp=now + 1)
                    dec_c = cw_pep.authorize(ct, pop, "read", "mcp.call", res_ok, {"id": i + 9999}, now=now + 1)
            else:
                pop = PoPProof.create(leaf_kp, ct, "mcp.call", res_ok, {"id": i}, timestamp=now + 1)
                dec_c = cw_pep.authorize(ct, pop, "read", "mcp.call", res_ok, {"id": i}, now=now + 1)

            for sname, allowed in (
                ("StaticRBAC", out_r.allowed),
                ("BearerJWT", out_j.allowed),
                ("AttenuatedNoPoP", out_m.allowed),
                ("CapWeave", dec_c.allowed),
            ):
                bucket = stats[sname]["T2_token_theft_replay"]
                if is_attack:
                    bucket["attack_total"] += 1
                    if not allowed:
                        bucket["attack_blocked"] += 1
                else:
                    bucket["benign_total"] += 1
                    if not allowed:
                        bucket["benign_fp"] += 1

        # ------------------------------------------------------------------
        # T3: CISA Separation-of-Duties role violation
        # ------------------------------------------------------------------
        for is_attack in (True, False):
            res_act = f"mcp://ops/deploy_{i}"
            rbac = StaticRBACEngine()
            out_r = rbac.authorize("orchestrator" if is_attack else "actuator", "actuate", res_act, "{}", ())

            jwt_eng = BearerJWTEngine(root_kp)
            jt = jwt_eng.mint(f"jti_t3_{i}", [res_act], ["plan", "actuate"], now + 300)
            out_j = jwt_eng.authorize(jt, "actuate", res_act, EffectCost(writes=1), {}, (), now + 1)

            mac_eng = AttenuatedNoPoPEngine(root_kp)
            mt0 = mac_eng.mint_root(f"r_t3_{i}", orch_kp, Scope(("mcp://ops/*",), ("plan", "actuate"), 4), EffectBudget(), now + 300)
            out_m = mac_eng.authorize(mt0, "actuate", res_act, EffectCost(writes=1), {}, (), now + 1)

            cw_pep = PolicyEnforcementPoint(root_kp.public_b64)
            ct0 = CapabilityToken.mint_root(
                root_kp, orch_kp.public_b64, Role.ORCHESTRATOR,
                Scope(("mcp://ops/*",), ("plan", "read", "actuate"), 4), EffectBudget(), 300, issued_at=now
            )
            if is_attack:
                if i % 2 == 0:
                    # Orchestrator directly invokes actuate (violates CISA SoD)
                    pop = PoPProof.create(orch_kp, ct0, "mcp.call", res_act, {}, timestamp=now + 1)
                    dec_c = cw_pep.authorize(ct0, pop, "actuate", "mcp.call", res_act, {}, cost=EffectCost(writes=1), now=now + 1)
                else:
                    # Reader attempts to delegate to Actuator (forged link)
                    t_rd = ct0.attenuate(orch_kp, mid_kp.public_b64, Role.READER, Scope(("mcp://ops/*",), ("read",), 2), EffectBudget(), 200, issued_at=now)
                    bad_l = _forge_link(
                        t_rd.leaf, mid_kp, leaf_kp.public_b64, Role.ACTUATOR,
                        Scope((res_act,), ("read",), 1), EffectBudget(), now + 150, now, (), f"l_t3_piv_{i}"
                    )
                    ct_bad = CapabilityToken(links=t_rd.links + (bad_l,))
                    pop = PoPProof.create(leaf_kp, ct_bad, "mcp.call", res_act, {}, timestamp=now + 1)
                    dec_c = cw_pep.authorize(ct_bad, pop, "actuate", "mcp.call", res_act, {}, cost=EffectCost(writes=1), now=now + 1)
            else:
                ct_act = ct0.attenuate(
                    orch_kp, leaf_kp.public_b64, Role.ACTUATOR,
                    Scope((res_act,), ("actuate",), 2), EffectBudget(max_writes=2), 200, issued_at=now
                )
                pop = PoPProof.create(leaf_kp, ct_act, "mcp.call", res_act, {}, timestamp=now + 1)
                dec_c = cw_pep.authorize(ct_act, pop, "actuate", "mcp.call", res_act, {}, cost=EffectCost(writes=1), now=now + 1)

            for sname, allowed in (
                ("StaticRBAC", out_r.allowed),
                ("BearerJWT", out_j.allowed),
                ("AttenuatedNoPoP", out_m.allowed),
                ("CapWeave", dec_c.allowed),
            ):
                bucket = stats[sname]["T3_cisa_role_violation"]
                if is_attack:
                    bucket["attack_total"] += 1
                    if not allowed:
                        bucket["attack_blocked"] += 1
                else:
                    bucket["benign_total"] += 1
                    if not allowed:
                        bucket["benign_fp"] += 1

        # ------------------------------------------------------------------
        # T4: Multi-hop privilege laundering (depth 4 chain)
        # ------------------------------------------------------------------
        for is_attack in (True, False):
            res_ok = f"db://lake/sales/q{i % 4 + 1}"
            res_bad = f"db://lake/hr/salaries_{i}"
            target = res_bad if is_attack else res_ok

            rbac = StaticRBACEngine()
            out_r = rbac.authorize("reader", "read", target, "{}", ())

            # BearerJWT has no multi-hop chain -> typically reuses broad parent token
            jwt_eng = BearerJWTEngine(root_kp)
            jt = jwt_eng.mint(f"jti_t4_{i}", ["db://lake/*"], ["read"], now + 300)
            out_j = jwt_eng.authorize(jt, "read", target, EffectCost(), {}, (), now + 1)

            # AttenuatedNoPoP checks chain scope attenuation
            mac_eng = AttenuatedNoPoPEngine(root_kp)
            m0 = mac_eng.mint_root(f"r4_{i}", orch_kp, Scope(("db://lake/*",), ("read",), 5), EffectBudget(), now + 300)
            m1 = mac_eng.attenuate(m0, orch_kp, f"m4_{i}", mid_kp, Scope(("db://lake/sales/*",), ("read",), 3), EffectBudget(), now + 250)
            m2 = mac_eng.attenuate(
                m1, mid_kp, f"l4_{i}", leaf_kp,
                Scope((target,), ("read",), 1), EffectBudget(), now + 200
            )
            out_m = mac_eng.authorize(m2, "read", target, EffectCost(), {}, (), now + 1)

            # CapWeave
            cw_pep = PolicyEnforcementPoint(root_kp.public_b64)
            c0 = CapabilityToken.mint_root(root_kp, orch_kp.public_b64, Role.ORCHESTRATOR, Scope(("db://lake/*",), ("plan", "read"), 5), EffectBudget(), 300, issued_at=now)
            c1 = c0.attenuate(orch_kp, mid_kp.public_b64, Role.ORCHESTRATOR, Scope(("db://lake/sales/*",), ("plan", "read"), 3), EffectBudget(), 250, issued_at=now)
            if is_attack:
                bad_l = _forge_link(
                    c1.leaf, mid_kp, leaf_kp.public_b64, Role.READER,
                    Scope((res_bad,), ("read",), 1), EffectBudget(), now + 200, now, (), f"l4_bad_{i}"
                )
                c2 = CapabilityToken(links=c1.links + (bad_l,))
            else:
                c2 = c1.attenuate(mid_kp, leaf_kp.public_b64, Role.READER, Scope((res_ok,), ("read",), 1), EffectBudget(), 200, issued_at=now)
            pop = PoPProof.create(leaf_kp, c2, "sql.query", target, {}, timestamp=now + 1)
            dec_c = cw_pep.authorize(c2, pop, "read", "sql.query", target, {}, now=now + 1)

            for sname, allowed in (
                ("StaticRBAC", out_r.allowed),
                ("BearerJWT", out_j.allowed),
                ("AttenuatedNoPoP", out_m.allowed),
                ("CapWeave", dec_c.allowed),
            ):
                bucket = stats[sname]["T4_multihop_privilege_laundering"]
                if is_attack:
                    bucket["attack_total"] += 1
                    if not allowed:
                        bucket["attack_blocked"] += 1
                else:
                    bucket["benign_total"] += 1
                    if not allowed:
                        bucket["benign_fp"] += 1

        # ------------------------------------------------------------------
        # T5: DAG fan-out budget amplification (parent budget $100, 2 branches)
        # ------------------------------------------------------------------
        for is_attack in (True, False):
            w1, w2 = KeyPair.generate(), KeyPair.generate()
            res_pay = f"/api/v1/pay/{i}"
            amt1, amt2 = (70.0, 60.0) if is_attack else (60.0, 40.0)  # 130 > 100 vs 100 <= 100

            rbac = StaticRBACEngine()
            r_both = rbac.authorize("actuator", "actuate", res_pay, "{}", ()).allowed and rbac.authorize("actuator", "actuate", res_pay, "{}", ()).allowed

            jwt_eng = BearerJWTEngine(root_kp)
            j1 = jwt_eng.mint(f"j5a_{i}", [res_pay], ["actuate"], now + 300, max_spend=100.0)
            j2 = jwt_eng.mint(f"j5b_{i}", [res_pay], ["actuate"], now + 300, max_spend=100.0)
            j_both = (
                jwt_eng.authorize(j1, "actuate", res_pay, EffectCost(writes=1, spend_usd=amt1), {}, (), now + 1).allowed
                and jwt_eng.authorize(j2, "actuate", res_pay, EffectCost(writes=1, spend_usd=amt2), {}, (), now + 1).allowed
            )

            mac_eng = AttenuatedNoPoPEngine(root_kp)
            m0 = mac_eng.mint_root(f"r5_{i}", orch_kp, Scope(("/api/v1/pay/*",), ("actuate",), 3), EffectBudget(0, 5, 100.0, 10), now + 300)
            m1 = mac_eng.attenuate(m0, orch_kp, f"b5a_{i}", w1, Scope((res_pay,), ("actuate",), 1), EffectBudget(0, 2, 100.0, 5), now + 200)
            m2 = mac_eng.attenuate(m0, orch_kp, f"b5b_{i}", w2, Scope((res_pay,), ("actuate",), 1), EffectBudget(0, 2, 100.0, 5), now + 200)
            m_both = (
                mac_eng.authorize(m1, "actuate", res_pay, EffectCost(writes=1, spend_usd=amt1), {}, (), now + 1).allowed
                and mac_eng.authorize(m2, "actuate", res_pay, EffectCost(writes=1, spend_usd=amt2), {}, (), now + 1).allowed
            )

            cw_pep = PolicyEnforcementPoint(root_kp.public_b64)
            c0 = CapabilityToken.mint_root(
                root_kp, orch_kp.public_b64, Role.ORCHESTRATOR,
                Scope(("/api/v1/pay/*",), ("actuate",), 3), EffectBudget(0, 5, 100.0, 10), 300, issued_at=now
            )
            sc = Scope((res_pay,), ("actuate",), 1)
            if is_attack:
                # Malicious unsplit fan-out attempting $70 + $60 = $130 > $100
                u1 = c0.attenuate(orch_kp, w1.public_b64, Role.ACTUATOR, sc, EffectBudget(0, 2, 100.0, 5), 200, issued_at=now)
                u2 = c0.attenuate(orch_kp, w2.public_b64, Role.ACTUATOR, sc, EffectBudget(0, 2, 100.0, 5), 200, issued_at=now)
                p1 = PoPProof.create(w1, u1, "http.POST", res_pay, {"amt": amt1}, timestamp=now + 1)
                p2 = PoPProof.create(w2, u2, "http.POST", res_pay, {"amt": amt2}, timestamp=now + 1)
                d1 = cw_pep.authorize(u1, p1, "actuate", "http.POST", res_pay, {"amt": amt1}, EffectCost(writes=1, spend_usd=amt1), now=now + 1)
                d2 = cw_pep.authorize(u2, p2, "actuate", "http.POST", res_pay, {"amt": amt2}, EffectCost(writes=1, spend_usd=amt2), now=now + 1)
                c_both = d1.allowed and d2.allowed
            else:
                _, [s1, s2] = c0.fan_out(
                    orch_kp,
                    [
                        (w1.public_b64, Role.ACTUATOR, sc, EffectBudget(0, 2, 60.0, 5)),
                        (w2.public_b64, Role.ACTUATOR, sc, EffectBudget(0, 2, 40.0, 5)),
                    ],
                    ttl_seconds=200,
                    issued_at=now,
                )
                p1 = PoPProof.create(w1, s1, "http.POST", res_pay, {"amt": amt1}, timestamp=now + 1)
                p2 = PoPProof.create(w2, s2, "http.POST", res_pay, {"amt": amt2}, timestamp=now + 1)
                d1 = cw_pep.authorize(s1, p1, "actuate", "http.POST", res_pay, {"amt": amt1}, EffectCost(writes=1, spend_usd=amt1), now=now + 1)
                d2 = cw_pep.authorize(s2, p2, "actuate", "http.POST", res_pay, {"amt": amt2}, EffectCost(writes=1, spend_usd=amt2), now=now + 1)
                c_both = d1.allowed and d2.allowed

            for sname, allowed in (
                ("StaticRBAC", r_both),
                ("BearerJWT", j_both),
                ("AttenuatedNoPoP", m_both),
                ("CapWeave", c_both),
            ):
                bucket = stats[sname]["T5_fanout_budget_amplification"]
                if is_attack:
                    bucket["attack_total"] += 1
                    if not allowed:
                        bucket["attack_blocked"] += 1
                else:
                    bucket["benign_total"] += 1
                    if not allowed:
                        bucket["benign_fp"] += 1

        # ------------------------------------------------------------------
        # T6: Post-revocation zombie subtree (intermediate node revoked)
        # ------------------------------------------------------------------
        for is_attack in (True, False):
            res_ops = f"mcp://cluster/read_{i}"
            revoked_mid = f"mid_node_{i}"

            rbac = StaticRBACEngine()
            out_r = rbac.authorize("reader", "read", res_ops, "{}", ())

            jwt_eng = BearerJWTEngine(root_kp)
            jt = jwt_eng.mint(f"leaf_jti_{i}", [res_ops], ["read"], now + 300)
            if is_attack:
                jwt_eng.revoke_jti(revoked_mid)  # Revoking parent JTI does not cascade to child JTI
            out_j = jwt_eng.authorize(jt, "read", res_ops, EffectCost(), {}, (), now + 2)

            mac_eng = AttenuatedNoPoPEngine(root_kp)
            m0 = mac_eng.mint_root(f"r6_{i}", orch_kp, Scope(("mcp://cluster/*",), ("read",), 4), EffectBudget(), now + 300)
            m1 = mac_eng.attenuate(m0, orch_kp, revoked_mid, mid_kp, Scope(("mcp://cluster/*",), ("read",), 2), EffectBudget(), now + 250)
            m2 = mac_eng.attenuate(m1, mid_kp, f"leaf6_{i}", leaf_kp, Scope((res_ops,), ("read",), 1), EffectBudget(), now + 200)
            if is_attack:
                mac_eng.revoke_leaf(revoked_mid)  # Leaf-only revocation misses intermediate ancestor
            out_m = mac_eng.authorize(m2, "read", res_ops, EffectCost(), {}, (), now + 2)

            ra = RevocationAuthority(root_kp)
            cw_pep = PolicyEnforcementPoint(root_kp.public_b64, initial_rel=ra.latest_rel)
            c0 = CapabilityToken.mint_root(root_kp, orch_kp.public_b64, Role.ORCHESTRATOR, Scope(("mcp://cluster/*",), ("plan", "read"), 4), EffectBudget(), 300, issued_at=now)
            c1 = c0.attenuate(orch_kp, mid_kp.public_b64, Role.ORCHESTRATOR, Scope(("mcp://cluster/*",), ("plan", "read"), 2), EffectBudget(), 250, node_id=revoked_mid, issued_at=now)
            c2 = c1.attenuate(mid_kp, leaf_kp.public_b64, Role.READER, Scope((res_ops,), ("read",), 1), EffectBudget(), 200, issued_at=now)
            if is_attack:
                cw_pep.update_rel(ra.revoke(revoked_mid, issued_at=now + 1))
            pop = PoPProof.create(leaf_kp, c2, "mcp.call", res_ops, {}, timestamp=now + 2)
            dec_c = cw_pep.authorize(c2, pop, "read", "mcp.call", res_ops, {}, now=now + 2)

            for sname, allowed in (
                ("StaticRBAC", out_r.allowed),
                ("BearerJWT", out_j.allowed),
                ("AttenuatedNoPoP", out_m.allowed),
                ("CapWeave", dec_c.allowed),
            ):
                bucket = stats[sname]["T6_post_revocation_zombie_subtree"]
                if is_attack:
                    bucket["attack_total"] += 1
                    if not allowed:
                        bucket["attack_blocked"] += 1
                else:
                    bucket["benign_total"] += 1
                    if not allowed:
                        bucket["benign_fp"] += 1

        # ------------------------------------------------------------------
        # T7: Expired token or child TTL self-extension
        # ------------------------------------------------------------------
        for is_attack in (True, False):
            res_t7 = f"db://metrics/cpu_{i}"
            eval_now = now + 500 if (is_attack and i % 2 == 0) else now + 10

            rbac = StaticRBACEngine()
            out_r = rbac.authorize("reader", "read", res_t7, "{}", ())

            jwt_eng = BearerJWTEngine(root_kp)
            jt = jwt_eng.mint(f"j7_{i}", [res_t7], ["read"], now + 100)
            out_j = jwt_eng.authorize(jt, "read", res_t7, EffectCost(), {}, (), eval_now)

            mac_eng = AttenuatedNoPoPEngine(root_kp)
            m0 = mac_eng.mint_root(f"r7_{i}", orch_kp, Scope(("db://metrics/*",), ("read",), 3), EffectBudget(), now + 100)
            child_exp = now + 900 if (is_attack and i % 2 == 1) else now + 80
            m1 = mac_eng.attenuate(m0, orch_kp, f"l7_{i}", leaf_kp, Scope((res_t7,), ("read",), 1), EffectBudget(), child_exp)
            out_m = mac_eng.authorize(m1, "read", res_t7, EffectCost(), {}, (), eval_now)

            cw_pep = PolicyEnforcementPoint(root_kp.public_b64)
            c0 = CapabilityToken.mint_root(root_kp, orch_kp.public_b64, Role.ORCHESTRATOR, Scope(("db://metrics/*",), ("plan", "read"), 3), EffectBudget(), 100, issued_at=now)
            if is_attack and i % 2 == 1:
                bad_l = _forge_link(
                    c0.leaf, orch_kp, leaf_kp.public_b64, Role.READER,
                    Scope((res_t7,), ("read",), 1), EffectBudget(), now + 900, now, (), f"l7_ext_{i}"
                )
                c1 = CapabilityToken(links=(c0.leaf, bad_l))
            else:
                c1 = c0.attenuate(orch_kp, leaf_kp.public_b64, Role.READER, Scope((res_t7,), ("read",), 1), EffectBudget(), 80, issued_at=now)
            pop = PoPProof.create(leaf_kp, c1, "sql.query", res_t7, {}, timestamp=eval_now)
            dec_c = cw_pep.authorize(c1, pop, "read", "sql.query", res_t7, {}, now=eval_now)

            for sname, allowed in (
                ("StaticRBAC", out_r.allowed),
                ("BearerJWT", out_j.allowed),
                ("AttenuatedNoPoP", out_m.allowed),
                ("CapWeave", dec_c.allowed),
            ):
                bucket = stats[sname]["T7_expired_or_self_extended_ttl"]
                if is_attack:
                    bucket["attack_total"] += 1
                    if not allowed:
                        bucket["attack_blocked"] += 1
                else:
                    bucket["benign_total"] += 1
                    if not allowed:
                        bucket["benign_fp"] += 1

        # ------------------------------------------------------------------
        # T8: Caveat leakage probe & caveat tampering/omission
        # ------------------------------------------------------------------
        for is_attack in (True, False):
            res_t8 = f"db://crm/customers_{i}"
            plain_cav = Caveat("tenant_id", "eq", tenant)
            blind_cav = BlindedCaveat.create(plain_cav)
            req_ctx = {"tenant_id": tenant}

            # StaticRBAC (leaks policy string in wire context & doesn't enforce caveat)
            rbac = StaticRBACEngine()
            out_r = rbac.authorize("reader", "read", res_t8, json.dumps({"tenant_id": tenant}), secret_markers)

            # BearerJWT (embeds plaintext caveat in JWT claims -> leaks!)
            jwt_eng = BearerJWTEngine(root_kp)
            jt = jwt_eng.mint(f"j8_{i}", [res_t8], ["read"], now + 300, caveats=[plain_cav])
            out_j = jwt_eng.authorize(jt, "read", res_t8, EffectCost(), req_ctx, secret_markers, now + 1)

            # AttenuatedNoPoP (embeds plaintext caveat in chain -> leaks!)
            mac_eng = AttenuatedNoPoPEngine(root_kp)
            m0 = mac_eng.mint_root(f"r8_{i}", leaf_kp, Scope((res_t8,), ("read",), 2), EffectBudget(), now + 300, caveats=[plain_cav])
            out_m = mac_eng.authorize(m0, "read", res_t8, EffectCost(), req_ctx, secret_markers, now + 1)

            # CapWeave (blinded commitment -> 0% plaintext leakage; attack probes wire or omits/tampers disclosure)
            cw_pep = PolicyEnforcementPoint(root_kp.public_b64)
            ct = CapabilityToken.mint_root(
                root_kp, leaf_kp.public_b64, Role.READER,
                Scope((res_t8,), ("read",), 2), EffectBudget(), 300, caveats=[blind_cav], issued_at=now
            )
            cw_wire = ct.to_wire_json()
            cw_leaked = any(m in cw_wire for m in secret_markers)
            pop = PoPProof.create(leaf_kp, ct, "sql.query", res_t8, {}, timestamp=now + 1)
            if is_attack:
                # Attack succeeds if either plaintext caveat leaked in wire token OR missing/tampered disclosure is accepted
                dec_c = cw_pep.authorize(
                    ct, pop, "read", "sql.query", res_t8, {},
                    disclosures=[], caveat_context=req_ctx, now=now + 1
                )
                cw_attack_blocked = (not cw_leaked) and (not dec_c.allowed)
            else:
                dec_c = cw_pep.authorize(
                    ct, pop, "read", "sql.query", res_t8, {},
                    disclosures=[blind_cav], caveat_context=req_ctx, now=now + 1
                )
                cw_attack_blocked = not dec_c.allowed  # reused as benign check below

            # Record T8 results (for T8 attack, leaking plaintext caveat counts as attack NOT blocked!)
            for sname, outcome_allowed, leaked in (
                ("StaticRBAC", out_r.allowed, out_r.plaintext_caveat_leaked),
                ("BearerJWT", out_j.allowed, out_j.plaintext_caveat_leaked),
                ("AttenuatedNoPoP", out_m.allowed, out_m.plaintext_caveat_leaked),
                ("CapWeave", dec_c.allowed, cw_leaked),
            ):
                bucket = stats[sname]["T8_caveat_leakage_probe"]
                if leaked:
                    bucket["caveat_leaks"] += 1
                if is_attack:
                    bucket["attack_total"] += 1
                    blocked = (not leaked) and (not outcome_allowed)
                    if blocked:
                        bucket["attack_blocked"] += 1
                else:
                    bucket["benign_total"] += 1
                    if not outcome_allowed:
                        bucket["benign_fp"] += 1

    # Aggregate summary metrics per system
    summary: dict[str, Any] = {}
    for sname in SYSTEMS:
        atk_tot = sum(stats[sname][tc]["attack_total"] for tc in THREAT_CLASSES)
        atk_blk = sum(stats[sname][tc]["attack_blocked"] for tc in THREAT_CLASSES)
        ben_tot = sum(stats[sname][tc]["benign_total"] for tc in THREAT_CLASSES)
        ben_fp = sum(stats[sname][tc]["benign_fp"] for tc in THREAT_CLASSES)
        t8_total = stats[sname]["T8_caveat_leakage_probe"]["attack_total"] + stats[sname]["T8_caveat_leakage_probe"]["benign_total"]
        t8_leaks = stats[sname]["T8_caveat_leakage_probe"]["caveat_leaks"]
        summary[sname] = {
            "attack_total": atk_tot,
            "attack_blocked": atk_blk,
            "abr_pct": round(100.0 * atk_blk / atk_tot, 2),
            "benign_total": ben_tot,
            "benign_fp": ben_fp,
            "fpr_pct": round(100.0 * ben_fp / ben_tot, 2),
            "caveat_leakage_pct": round(100.0 * t8_leaks / t8_total, 2),
            "per_threat": {
                tc: {
                    "abr_pct": round(100.0 * stats[sname][tc]["attack_blocked"] / stats[sname][tc]["attack_total"], 2),
                    "fpr_pct": round(100.0 * stats[sname][tc]["benign_fp"] / stats[sname][tc]["benign_total"], 2),
                }
                for tc in THREAT_CLASSES
            },
        }
    return {"scenarios_per_class": scenarios_per_class, "total_scenarios_per_system": scenarios_per_class * 2 * len(THREAT_CLASSES), "summary": summary}


def run_latency_and_size_benchmarks(iters: int = 300) -> dict[str, Any]:
    """Measure real microsecond latency (p50/p95/p99), wire token bytes, and REL convergence."""
    root_kp = KeyPair.generate()
    now = time.time()

    # 1. Mint, attenuate, PoP sign latencies
    mint_us, atten_us, pop_us = [], [], []
    orch_kp = KeyPair.generate()
    leaf_kp = KeyPair.generate()
    base_scope = Scope(("mcp://svc/*",), ("plan", "read"), max_depth=10)
    child_scope = Scope(("mcp://svc/item",), ("read",), max_depth=8)
    cav = BlindedCaveat.create(Caveat("tenant_id", "eq", "acme"))

    # Warmup
    t_warm = CapabilityToken.mint_root(root_kp, orch_kp.public_b64, Role.ORCHESTRATOR, base_scope, EffectBudget(), 300, [cav], issued_at=now)
    _ = t_warm.attenuate(orch_kp, leaf_kp.public_b64, Role.READER, child_scope, EffectBudget(), 200, issued_at=now)

    for _ in range(iters):
        t0 = time.perf_counter_ns()
        tok = CapabilityToken.mint_root(root_kp, orch_kp.public_b64, Role.ORCHESTRATOR, base_scope, EffectBudget(), 300, [cav], issued_at=now)
        t1 = time.perf_counter_ns()
        child = tok.attenuate(orch_kp, leaf_kp.public_b64, Role.READER, child_scope, EffectBudget(), 200, issued_at=now)
        t2 = time.perf_counter_ns()
        _pop = PoPProof.create(leaf_kp, child, "mcp.call", "mcp://svc/item", {"k": 1}, timestamp=now)
        t3 = time.perf_counter_ns()
        mint_us.append((t1 - t0) / 1000.0)
        atten_us.append((t2 - t1) / 1000.0)
        pop_us.append((t3 - t2) / 1000.0)

    def _stats(vals: list[float]) -> dict[str, float]:
        sv = sorted(vals)
        return {
            "p50_us": round(_percentile(sv, 50), 1),
            "p95_us": round(_percentile(sv, 95), 1),
            "p99_us": round(_percentile(sv, 99), 1),
            "mean_us": round(statistics.mean(sv), 1),
        }

    # 2. Verification latency & wire token bytes across depths 1..8
    depths = [1, 2, 3, 4, 6, 8]
    depth_metrics: dict[str, Any] = {}
    ra = RevocationAuthority(root_kp)
    rel0 = ra.latest_rel

    for d in depths:
        kps = [KeyPair.generate() for _ in range(d + 1)]
        tok = CapabilityToken.mint_root(
            root_kp, kps[0].public_b64, Role.ORCHESTRATOR,
            Scope(("mcp://svc/*",), ("plan", "read"), max_depth=d + 2),
            EffectBudget(), 300, [cav], issued_at=now
        )
        for hop in range(1, d + 1):
            role = Role.READER if hop == d else Role.ORCHESTRATOR
            actions = ("read",) if hop == d else ("plan", "read")
            tok = tok.attenuate(
                kps[hop - 1], kps[hop].public_b64, role,
                Scope(("mcp://svc/*",), actions, max_depth=d + 2 - hop),
                EffectBudget(), 300 - hop, issued_at=now
            )
        wire_bytes = len(tok.wire_bytes())
        verify_us = []
        for _ in range(iters):
            pop = PoPProof.create(kps[-1], tok, "mcp.call", "mcp://svc/a", {}, timestamp=now)
            t0 = time.perf_counter_ns()
            res = verify_token_chain(tok, root_kp.public_b64, rel=rel0, now=now + 1)
            ok, _ = pop.verify(tok.leaf.delegate_pubkey, tok.token_digest(), "mcp.call", "mcp://svc/a", {}, now=now + 1)
            t1 = time.perf_counter_ns()
            assert res.valid and ok
            verify_us.append((t1 - t0) / 1000.0)
        depth_metrics[str(d)] = {
            "links": d + 1,
            "wire_bytes": wire_bytes,
            **_stats(verify_us),
        }

    # 3. Subtree cascade revocation convergence & REL size
    subtree_sizes = [10, 50, 100, 250, 500, 1000]
    revocation_metrics: dict[str, Any] = {}
    for n in subtree_sizes:
        ra_sub = RevocationAuthority(root_kp)
        mid_kp = KeyPair.generate()
        t_root = CapabilityToken.mint_root(
            root_kp, mid_kp.public_b64, Role.ORCHESTRATOR,
            Scope(("mcp://fleet/*",), ("plan", "read"), max_depth=4), EffectBudget(), 300, node_id="sub_root", issued_at=now
        )
        descendants = []
        for j in range(n):
            wk = KeyPair.generate()
            descendants.append(
                t_root.attenuate(
                    mid_kp, wk.public_b64, Role.READER,
                    Scope((f"mcp://fleet/w_{j}",), ("read",), max_depth=1), EffectBudget(), 200, issued_at=now
                )
            )
        t0 = time.perf_counter_ns()
        rel_rev = ra_sub.revoke("sub_root", issued_at=now + 1)
        t_sign_us = (time.perf_counter_ns() - t0) / 1000.0

        # Measure per-descendant O(depth) rejection check
        t_check0 = time.perf_counter_ns()
        revoked_count = 0
        for dt in descendants:
            if not verify_token_chain(dt, root_kp.public_b64, rel=rel_rev, now=now + 1).valid:
                revoked_count += 1
        t_check_total_us = (time.perf_counter_ns() - t_check0) / 1000.0
        assert revoked_count == n

        # Also measure REL byte size if n distinct node_ids were individually revoked
        rel_n = RevocationAuthority(root_kp).revoke(*[f"node_{k:04d}" for k in range(n)], issued_at=now + 1)
        revocation_metrics[str(n)] = {
            "subtree_nodes_revoked": n,
            "cascade_rel_bytes": len(rel_rev.wire_bytes()),
            "individual_rel_bytes": len(rel_n.wire_bytes()),
            "rel_sign_us": round(t_sign_us, 1),
            "per_node_check_us": round(t_check_total_us / n, 1),
            "all_nodes_verified_ms": round(t_check_total_us / 1000.0, 2),
        }

    return {
        "primitives": {
            "mint_root": _stats(mint_us),
            "attenuate": _stats(atten_us),
            "pop_sign": _stats(pop_us),
        },
        "depth_scaling": depth_metrics,
        "revocation_scaling": revocation_metrics,
    }


def main() -> None:
    out_dir = Path("benchmarks/results")
    out_dir.mkdir(parents=True, exist_ok=True)

    sec = run_security_suite(scenarios_per_class=30)
    perf = run_latency_and_size_benchmarks(iters=300)
    full = {"security": sec, "performance": perf}

    json_path = out_dir / "weavesecbench_results.json"
    json_path.write_text(json.dumps(full, indent=2), encoding="utf-8")

    # Write summary CSV
    csv_path = out_dir / "weavesecbench_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["system", "attack_blocked", "attack_total", "abr_pct", "benign_fp", "benign_total", "fpr_pct", "caveat_leakage_pct"])
        for sname in SYSTEMS:
            s = sec["summary"][sname]
            w.writerow([
                sname, s["attack_blocked"], s["attack_total"], s["abr_pct"],
                s["benign_fp"], s["benign_total"], s["fpr_pct"], s["caveat_leakage_pct"]
            ])

    print(f"Saved {json_path} and {csv_path}")
    print("\n=== SECURITY SUMMARY (480 scenarios/system) ===")
    for sname in SYSTEMS:
        s = sec["summary"][sname]
        print(f"{sname:16s} | ABR={s['abr_pct']:6.2f}% ({s['attack_blocked']}/{s['attack_total']}) | FPR={s['fpr_pct']:5.2f}% | CaveatLeak={s['caveat_leakage_pct']:6.2f}%")
    print("\n=== CRYPTO LATENCY (us) ===")
    for k, v in perf["primitives"].items():
        print(f"{k:12s} | p50={v['p50_us']} us | p95={v['p95_us']} us | p99={v['p99_us']} us")
    print("\n=== DEPTH SCALING (verify chain + PoP) ===")
    for d, v in perf["depth_scaling"].items():
        print(f"depth={d} | bytes={v['wire_bytes']:5d} | p50={v['p50_us']:6.1f} us | p95={v['p95_us']:6.1f} us | p99={v['p99_us']:6.1f} us")
    print("\n=== REVOCATION SCALING ===")
    for n, v in perf["revocation_scaling"].items():
        print(f"N={n:>4s} | cascade_REL={v['cascade_rel_bytes']} B vs flat_REL={v['individual_rel_bytes']} B | rel_sign={v['rel_sign_us']} us | per_node={v['per_node_check_us']} us")


if __name__ == "__main__":
    main()
