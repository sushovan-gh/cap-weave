"""CapWeave: Decentralized, Sender-Constrained Cryptographic Capability Delegation Engine."""

from .crypto import KeyPair
from .pep import (
    AuditEntry,
    AuthDecision,
    DuckDBSQLPEP,
    MCPToolPEP,
    PolicyEnforcementPoint,
    RESTEndpointPEP,
    TamperEvidentAuditLog,
)
from .policy import (
    BudgetSplitManifest,
    EffectBudget,
    EffectCost,
    PolicyViolationError,
    Role,
    Scope,
    is_action_allowed_for_role,
    is_valid_role_transition,
)
from .revocation import RevocationAuthority, RevocationEpochList
from .tokens import (
    BlindedCaveat,
    CapabilityToken,
    Caveat,
    ChainVerificationResult,
    DelegationLink,
    PoPProof,
    verify_caveat_disclosures,
    verify_token_chain,
)

__all__ = [
    "AuditEntry",
    "AuthDecision",
    "BlindedCaveat",
    "BudgetSplitManifest",
    "CapabilityToken",
    "Caveat",
    "ChainVerificationResult",
    "DelegationLink",
    "DuckDBSQLPEP",
    "EffectBudget",
    "EffectCost",
    "KeyPair",
    "MCPToolPEP",
    "PoPProof",
    "PolicyEnforcementPoint",
    "PolicyViolationError",
    "RESTEndpointPEP",
    "RevocationAuthority",
    "RevocationEpochList",
    "Role",
    "Scope",
    "TamperEvidentAuditLog",
    "is_action_allowed_for_role",
    "is_valid_role_transition",
    "verify_caveat_disclosures",
    "verify_token_chain",
]
