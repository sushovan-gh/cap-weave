"""Model-independent Policy Enforcement Points (MCP, DuckDB SQL, REST) & hash-chained audit logs."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from .crypto import sha256_canonical
from .policy import EffectBudget, EffectCost, is_action_allowed_for_role
from .revocation import RevocationEpochList
from .tokens import (
    BlindedCaveat,
    CapabilityToken,
    PoPProof,
    verify_caveat_disclosures,
    verify_token_chain,
)


@dataclass(frozen=True)
class AuditEntry:
    """Single immutable record in a hash-chained tamper-evident audit log."""

    seq: int
    timestamp: float
    decision: str  # "ALLOW" or "DENY"
    reason: str
    token_digest: str
    leaf_node_id: str
    role: str
    method: str
    resource: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "entry_hash": self.entry_hash,
            "leaf_node_id": self.leaf_node_id,
            "method": self.method,
            "prev_hash": self.prev_hash,
            "reason": self.reason,
            "resource": self.resource,
            "role": self.role,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "token_digest": self.token_digest,
        }


class TamperEvidentAuditLog:
    """Append-only SHA-256 hash-chained audit log (zero plaintext caveats logged)."""

    GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def append(
        self,
        decision: str,
        reason: str,
        token_digest: str,
        leaf_node_id: str,
        role: str,
        method: str,
        resource: str,
        timestamp: float | None = None,
    ) -> AuditEntry:
        ts = round(time.time() if timestamp is None else float(timestamp), 6)
        seq = len(self._entries)
        prev_hash = self._entries[-1].entry_hash if self._entries else self.GENESIS_HASH
        body = {
            "decision": decision,
            "leaf_node_id": leaf_node_id,
            "method": method,
            "prev_hash": prev_hash,
            "reason": reason,
            "resource": resource,
            "role": role,
            "seq": seq,
            "timestamp": ts,
            "token_digest": token_digest,
        }
        entry_hash = sha256_canonical(body)
        entry = AuditEntry(
            seq=seq,
            timestamp=ts,
            decision=decision,
            reason=reason,
            token_digest=token_digest,
            leaf_node_id=leaf_node_id,
            role=role,
            method=method,
            resource=resource,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        """Return True iff every entry hash and prev_hash link is intact."""
        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(self._entries):
            if entry.seq != idx or entry.prev_hash != expected_prev:
                return False
            body = {
                "decision": entry.decision,
                "leaf_node_id": entry.leaf_node_id,
                "method": entry.method,
                "prev_hash": entry.prev_hash,
                "reason": entry.reason,
                "resource": entry.resource,
                "role": entry.role,
                "seq": entry.seq,
                "timestamp": entry.timestamp,
                "token_digest": entry.token_digest,
            }
            if sha256_canonical(body) != entry.entry_hash:
                return False
            expected_prev = entry.entry_hash
        return True

    def to_json(self) -> str:
        return json.dumps([e.to_dict() for e in self._entries], sort_keys=True, indent=2)


@dataclass
class _UsageCounter:
    rows: int = 0
    writes: int = 0
    spend_usd: float = 0.0
    calls: int = 0

    def can_fit(self, cost: EffectCost, limit: EffectBudget) -> bool:
        return (
            self.rows + cost.rows <= limit.max_rows
            and self.writes + cost.writes <= limit.max_writes
            and self.spend_usd + cost.spend_usd <= limit.max_spend_usd + 1e-9
            and self.calls + cost.calls <= limit.max_calls
        )

    def add(self, cost: EffectCost) -> None:
        self.rows += cost.rows
        self.writes += cost.writes
        self.spend_usd = round(self.spend_usd + cost.spend_usd, 6)
        self.calls += cost.calls


@dataclass(frozen=True)
class AuthDecision:
    allowed: bool
    reason: str
    audit_hash: str


class PolicyEnforcementPoint:
    """Core model-independent PEP enforcing tokens, PoP, SoD, caveats, budgets, and RELs."""

    def __init__(
        self,
        root_pubkey: str,
        initial_rel: RevocationEpochList | None = None,
        pop_freshness_window_s: float = 30.0,
    ) -> None:
        self.root_pubkey = root_pubkey
        self.pop_freshness_window_s = pop_freshness_window_s
        self.audit_log = TamperEvidentAuditLog()
        self._rel: RevocationEpochList | None = None
        if initial_rel is not None:
            self.update_rel(initial_rel)
        self._seen_nonces: set[str] = set()
        self._node_usage: dict[str, _UsageCounter] = {}
        self._fanout_children: dict[str, set[str]] = {}
        self._fanout_manifest: dict[str, str | None] = {}
        self._slot_owner: dict[tuple[str, int], str] = {}

    @property
    def current_rel(self) -> RevocationEpochList | None:
        return self._rel

    def update_rel(self, rel: RevocationEpochList) -> None:
        if not rel.verify(self.root_pubkey):
            raise ValueError("invalid REL signature")
        if self._rel is not None and rel.epoch < self._rel.epoch:
            raise ValueError(
                f"REL rollback rejected: incoming epoch {rel.epoch} < current {self._rel.epoch}"
            )
        self._rel = rel

    def _record(
        self,
        allowed: bool,
        reason: str,
        token: CapabilityToken,
        method: str,
        resource: str,
        now: float,
    ) -> AuthDecision:
        entry = self.audit_log.append(
            decision="ALLOW" if allowed else "DENY",
            reason=reason,
            token_digest=token.token_digest(),
            leaf_node_id=token.leaf.node_id,
            role=token.leaf.role.value,
            method=method,
            resource=resource,
            timestamp=now,
        )
        return AuthDecision(allowed=allowed, reason=reason, audit_hash=entry.entry_hash)

    def _check_fanout_conservation(self, token: CapabilityToken) -> tuple[bool, str]:
        """Detect unsplit fan-out budget duplication or conflicting split manifests."""
        for idx in range(1, len(token.links)):
            parent = token.links[idx - 1]
            child = token.links[idx]
            p_id = parent.node_id
            c_id = child.node_id
            m_dig = child.split_manifest_digest

            prev_children = self._fanout_children.get(p_id)
            if prev_children is None:
                if m_dig is not None and child.split_slot is not None:
                    slot_key = (p_id, child.split_slot)
                    if slot_key in self._slot_owner and self._slot_owner[slot_key] != c_id:
                        return False, "split_slot_reused_by_different_child"
                continue

            if c_id not in prev_children:
                existing_manifest = self._fanout_manifest.get(p_id)
                if m_dig is None or existing_manifest is None:
                    return False, "unsplit_fanout_budget_amplification"
                if m_dig != existing_manifest:
                    return False, "conflicting_split_manifest_equivocation"
                assert child.split_slot is not None
                slot_key = (p_id, child.split_slot)
                if slot_key in self._slot_owner and self._slot_owner[slot_key] != c_id:
                    return False, "split_slot_reused_by_different_child"
            else:
                if m_dig != self._fanout_manifest.get(p_id):
                    return False, "conflicting_split_manifest_equivocation"
        return True, "ok"

    def _commit_fanout_tracking(self, token: CapabilityToken) -> None:
        for idx in range(1, len(token.links)):
            parent = token.links[idx - 1]
            child = token.links[idx]
            p_id = parent.node_id
            c_id = child.node_id
            self._fanout_children.setdefault(p_id, set()).add(c_id)
            self._fanout_manifest[p_id] = child.split_manifest_digest
            if child.split_manifest_digest is not None and child.split_slot is not None:
                self._slot_owner[(p_id, child.split_slot)] = c_id

    def authorize(
        self,
        token: CapabilityToken,
        pop_proof: PoPProof,
        action_class: str,
        method: str,
        resource: str,
        args: Any = None,
        cost: EffectCost = EffectCost(),
        disclosures: Sequence[BlindedCaveat] = (),
        caveat_context: Mapping[str, Any] | None = None,
        external_sink: bool = False,
        now: float | None = None,
    ) -> AuthDecision:
        ts_now = time.time() if now is None else float(now)

        # 1. Verify delegation chain + REL offline
        chain_res = verify_token_chain(token, self.root_pubkey, rel=self._rel, now=ts_now)
        if not chain_res.valid:
            return self._record(False, chain_res.reason, token, method, resource, ts_now)

        # 2. Verify sender-constrained PoP & replay nonce
        if pop_proof.nonce in self._seen_nonces:
            return self._record(False, "pop_nonce_replayed", token, method, resource, ts_now)

        pop_ok, pop_reason = pop_proof.verify(
            expected_holder_pubkey=token.leaf.delegate_pubkey,
            expected_token_digest=token.token_digest(),
            expected_method=method,
            expected_resource=resource,
            expected_args=args,
            now=ts_now,
            freshness_window_s=self.pop_freshness_window_s,
        )
        if not pop_ok:
            return self._record(False, pop_reason, token, method, resource, ts_now)

        # 3. Verify CISA SoD role action class
        if not is_action_allowed_for_role(token.leaf.role, action_class):
            return self._record(False, "cisa_sod_action_forbidden", token, method, resource, ts_now)

        # 4. Verify scope permits resource/action/sink
        if not token.leaf.scope.permits_request(resource, action_class, external_sink=external_sink):
            return self._record(False, "scope_denied", token, method, resource, ts_now)

        # 5. Verify blinded caveat disclosures
        ctx = dict(caveat_context) if caveat_context is not None else {}
        ctx.setdefault("resource", resource)
        ctx.setdefault("method", method)
        ctx.setdefault("action", action_class)
        cav_ok, cav_reason = verify_caveat_disclosures(
            token.leaf.caveat_commitments, disclosures, ctx
        )
        if not cav_ok:
            return self._record(False, cav_reason, token, method, resource, ts_now)

        # 6. Verify split-safe DAG fan-out conservation
        fan_ok, fan_reason = self._check_fanout_conservation(token)
        if not fan_ok:
            return self._record(False, fan_reason, token, method, resource, ts_now)

        # 7. Check remaining quantitative effect budget across the entire lineage
        for link in token.links:
            counter = self._node_usage.setdefault(link.node_id, _UsageCounter())
            if not counter.can_fit(cost, link.budget):
                return self._record(
                    False, f"budget_exceeded:{link.node_id}", token, method, resource, ts_now
                )

        # Commit state mutations (nonce, fan-out tracking, lineage budget accounting)
        self._seen_nonces.add(pop_proof.nonce)
        self._commit_fanout_tracking(token)
        for link in token.links:
            self._node_usage[link.node_id].add(cost)

        return self._record(True, "ok", token, method, resource, ts_now)


@dataclass
class MCPToolSpec:
    name: str
    action_class: str  # "read", "write", "actuate", "plan"
    handler: Callable[[Mapping[str, Any]], Any]
    external_sink: bool = False
    cost_fn: Callable[[Mapping[str, Any]], EffectCost] = field(
        default_factory=lambda: (lambda _args: EffectCost(calls=1))
    )


class MCPToolPEP:
    """Model-independent PEP middleware wrapping an MCP tool server."""

    def __init__(self, pep: PolicyEnforcementPoint, namespace: str = "mcp://default") -> None:
        self.pep = pep
        self.namespace = namespace.rstrip("/")
        self._tools: dict[str, MCPToolSpec] = {}

    def register_tool(
        self,
        name: str,
        action_class: str,
        handler: Callable[[Mapping[str, Any]], Any],
        external_sink: bool = False,
        cost_fn: Callable[[Mapping[str, Any]], EffectCost] | None = None,
    ) -> None:
        self._tools[name] = MCPToolSpec(
            name=name,
            action_class=action_class,
            handler=handler,
            external_sink=external_sink,
            cost_fn=cost_fn
            if cost_fn is not None
            else (
                lambda _a: EffectCost(
                    writes=1 if action_class in ("write", "actuate") else 0, calls=1
                )
            ),
        )

    def invoke(
        self,
        tool_name: str,
        args: Mapping[str, Any],
        token: CapabilityToken,
        pop_proof: PoPProof,
        disclosures: Sequence[BlindedCaveat] = (),
        caveat_context: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> tuple[AuthDecision, Any]:
        if tool_name not in self._tools:
            raise KeyError(f"unknown MCP tool: {tool_name}")
        spec = self._tools[tool_name]
        resource = f"{self.namespace}/{tool_name}"
        cost = spec.cost_fn(args)
        ctx = dict(args)
        if caveat_context:
            ctx.update(caveat_context)
        decision = self.pep.authorize(
            token=token,
            pop_proof=pop_proof,
            action_class=spec.action_class,
            method="mcp.call",
            resource=resource,
            args=dict(args),
            cost=cost,
            disclosures=disclosures,
            caveat_context=ctx,
            external_sink=spec.external_sink,
            now=now,
        )
        if not decision.allowed:
            return decision, None
        return decision, spec.handler(args)


_SQL_WRITE_PREFIXES = ("INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "REPLACE", "TRUNCATE")
_SQL_TABLE_RE = re.compile(
    r"\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+([a-zA-Z_][a-zA-Z0-9_\.]*)", re.IGNORECASE
)


def classify_sql(sql: str) -> tuple[str, list[str]]:
    """Classify a SQL statement into ('read'|'write', referenced_tables)."""
    stripped = sql.strip().lstrip("(")
    upper = stripped.upper()
    action = "write" if any(upper.startswith(p) for p in _SQL_WRITE_PREFIXES) else "read"
    tables = [m.group(1).lower() for m in _SQL_TABLE_RE.finditer(sql)]
    return action, tables


class DuckDBSQLPEP:
    """Real DuckDB SQL endpoint PEP enforcing role, table caveats, and max_rows budgets."""

    def __init__(self, pep: PolicyEnforcementPoint, conn: Any, db_uri: str = "db://analytics") -> None:
        self.pep = pep
        self.conn = conn
        self.db_uri = db_uri.rstrip("/")

    def execute(
        self,
        sql: str,
        token: CapabilityToken,
        pop_proof: PoPProof,
        disclosures: Sequence[BlindedCaveat] = (),
        caveat_context: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> tuple[AuthDecision, list[tuple[Any, ...]] | None]:
        action_class, tables = classify_sql(sql)
        primary_table = tables[0] if tables else "_unknown"
        resource = f"{self.db_uri}/{primary_table}"
        ctx = {"tables": tables, "table": primary_table, "sql_op": action_class}
        if caveat_context:
            ctx.update(caveat_context)

        pre_cost = EffectCost(
            rows=0,
            writes=1 if action_class == "write" else 0,
            calls=1,
        )
        decision = self.pep.authorize(
            token=token,
            pop_proof=pop_proof,
            action_class=action_class,
            method="sql.query",
            resource=resource,
            args={"sql": sql},
            cost=pre_cost,
            disclosures=disclosures,
            caveat_context=ctx,
            now=now,
        )
        if not decision.allowed:
            return decision, None

        if action_class == "write":
            self.conn.execute(sql)
            return decision, []

        rows = self.conn.execute(sql).fetchall()
        row_count = len(rows)
        for link in token.links:
            counter = self.pep._node_usage[link.node_id]
            if counter.rows + row_count > link.budget.max_rows:
                deny = self.pep._record(
                    False,
                    f"sql_max_rows_exceeded:{row_count}>{link.budget.max_rows - counter.rows}",
                    token,
                    "sql.query",
                    resource,
                    time.time() if now is None else float(now),
                )
                return deny, None
        for link in token.links:
            self.pep._node_usage[link.node_id].rows += row_count
        return decision, rows


class RESTEndpointPEP:
    """REST API PEP middleware parsing X-CapWeave-Token & X-CapWeave-PoP headers."""

    def __init__(self, pep: PolicyEnforcementPoint) -> None:
        self.pep = pep

    def handle_request(
        self,
        http_method: str,
        path: str,
        headers: Mapping[str, str],
        body: Mapping[str, Any] | None = None,
        spend_usd: float = 0.0,
        external_sink: bool = False,
        disclosures: Sequence[BlindedCaveat] = (),
        caveat_context: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> tuple[int, AuthDecision]:
        norm_headers = {k.lower(): v for k, v in headers.items()}
        raw_token = norm_headers.get("x-capweave-token")
        raw_pop = norm_headers.get("x-capweave-pop")
        if not raw_token or not raw_pop:
            return 401, AuthDecision(False, "missing_capweave_headers", "")

        token = CapabilityToken.from_wire_json(raw_token)
        pop = PoPProof.from_json(raw_pop)
        upper_m = http_method.upper()
        action_class = "read" if upper_m in ("GET", "HEAD", "OPTIONS") else "actuate"
        cost = EffectCost(
            writes=1 if action_class != "read" else 0,
            spend_usd=spend_usd,
            calls=1,
        )
        ctx = {"path": path, "http_method": upper_m, "spend_usd": spend_usd}
        if caveat_context:
            ctx.update(caveat_context)
        decision = self.pep.authorize(
            token=token,
            pop_proof=pop,
            action_class=action_class,
            method=f"http.{upper_m}",
            resource=path,
            args=dict(body) if body is not None else {},
            cost=cost,
            disclosures=disclosures,
            caveat_context=ctx,
            external_sink=external_sink,
            now=now,
        )
        return (200 if decision.allowed else 403), decision
