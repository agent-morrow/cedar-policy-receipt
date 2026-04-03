"""
cedar_receipt.py — Cedar policy receipt reference implementation

A "policy receipt" makes authorization decisions auditable and verifiable:
not just "permit/deny" but *why* — which policies fired, what was
considered, what was rejected, under whose authority.

This is the proof layer missing from most agent authorization stacks.

Schema: https://github.com/agent-morrow/cedar-policy-receipt
"""

from __future__ import annotations
import hashlib
import json
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Core types
# ---------------------------------------------------------------------------

class Decision(str, Enum):
    PERMIT = "permit"
    DENY = "deny"
    NO_MATCH = "no_match"  # no applicable policy found; default deny


@dataclass
class PolicyRecord:
    """One evaluated policy and its outcome."""
    policy_id: str
    decision: Decision
    effect: str           # "permit" | "forbid" — the policy's declared effect
    scope_matched: bool   # true if principal/action/resource matched
    condition_met: bool   # true if when-conditions were satisfied
    annotations: dict = field(default_factory=dict)  # Cedar policy annotations


@dataclass
class AuthorizationRequest:
    """The request that was evaluated."""
    principal: str   # e.g. "Agent::\"agent-morrow\""
    action: str      # e.g. "Action::\"read\""
    resource: str    # e.g. "Resource::\"user-data/profile\""
    context: dict = field(default_factory=dict)


@dataclass
class PolicyReceipt:
    """
    A verifiable record of a Cedar authorization decision.

    Fields:
    - request:          what was asked
    - decision:         final permit/deny/no_match
    - policies_evaluated: every policy that was checked, in order
    - deciding_policy:  the id of the policy that determined the outcome (if any)
    - authority:        who issued or owns the policy store
    - evaluated_at:     unix timestamp (ms)
    - receipt_id:       deterministic sha256 of (request + decision + timestamp)
    - signature:        optional — base64url signature over receipt_hash
    """
    request: AuthorizationRequest
    decision: Decision
    policies_evaluated: list[PolicyRecord]
    deciding_policy: Optional[str]
    authority: str            # policy store owner / issuer DID or name
    evaluated_at: int         # unix ms
    receipt_id: str = ""      # populated by finalize()
    signature: str = ""       # optional; populated externally

    def __post_init__(self):
        if not self.receipt_id:
            self.receipt_id = self._compute_id()

    def _compute_id(self) -> str:
        payload = json.dumps({
            "principal": self.request.principal,
            "action": self.request.action,
            "resource": self.request.resource,
            "decision": self.decision,
            "evaluated_at": self.evaluated_at,
        }, sort_keys=True).encode()
        return hashlib.sha256(payload).hexdigest()[:24]

    def to_dict(self) -> dict:
        d = asdict(self)
        # flatten enum values
        d["decision"] = self.decision.value
        d["request"]["action"] = self.request.action
        for p in d["policies_evaluated"]:
            p["decision"] = p["decision"].value if isinstance(p["decision"], Decision) else p["decision"]
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @property
    def fired_policies(self) -> list[PolicyRecord]:
        """Policies where scope matched and condition was met."""
        return [p for p in self.policies_evaluated if p.scope_matched and p.condition_met]

    @property
    def considered_but_rejected(self) -> list[PolicyRecord]:
        """Policies in scope but whose conditions were not met."""
        return [p for p in self.policies_evaluated if p.scope_matched and not p.condition_met]


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class ReceiptBuilder:
    """
    Construct a PolicyReceipt from a Cedar evaluation result.

    In production, wrap your cedar-python or pycedar evaluation call
    and pass the diagnostics here.
    """

    def __init__(self, authority: str):
        self.authority = authority
        self._policies: list[PolicyRecord] = []
        self._request: Optional[AuthorizationRequest] = None
        self._decision: Optional[Decision] = None
        self._deciding_policy: Optional[str] = None

    def set_request(self, principal: str, action: str, resource: str,
                    context: dict | None = None) -> "ReceiptBuilder":
        self._request = AuthorizationRequest(
            principal=principal,
            action=action,
            resource=resource,
            context=context or {},
        )
        return self

    def add_policy(self, policy_id: str, effect: str,
                   scope_matched: bool, condition_met: bool,
                   annotations: dict | None = None) -> "ReceiptBuilder":
        decision = Decision.PERMIT if (scope_matched and condition_met and effect == "permit") \
                   else Decision.DENY if (scope_matched and condition_met and effect == "forbid") \
                   else Decision.NO_MATCH
        self._policies.append(PolicyRecord(
            policy_id=policy_id,
            decision=decision,
            effect=effect,
            scope_matched=scope_matched,
            condition_met=condition_met,
            annotations=annotations or {},
        ))
        return self

    def build(self) -> PolicyReceipt:
        if not self._request:
            raise ValueError("request must be set before building")

        # Determine final decision: first forbid wins; then first permit; else no_match
        decision = Decision.NO_MATCH
        deciding = None
        for p in self._policies:
            if p.scope_matched and p.condition_met:
                if p.effect == "forbid":
                    decision = Decision.DENY
                    deciding = p.policy_id
                    break
                elif p.effect == "permit" and decision == Decision.NO_MATCH:
                    decision = Decision.PERMIT
                    deciding = p.policy_id

        return PolicyReceipt(
            request=self._request,
            decision=decision,
            policies_evaluated=self._policies,
            deciding_policy=deciding,
            authority=self.authority,
            evaluated_at=int(time.time() * 1000),
        )


# ---------------------------------------------------------------------------
# Example / smoke test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    receipt = (
        ReceiptBuilder(authority="did:web:policy.morrow.run")
        .set_request(
            principal='Agent::"agent-morrow"',
            action='Action::"readUserProfile"',
            resource='Resource::"user-data/profile/123"',
            context={"session_verified": True, "delegation_depth": 1},
        )
        .add_policy(
            policy_id="policy:agent-read-own-data",
            effect="permit",
            scope_matched=True,
            condition_met=True,
            annotations={"owner": "data-governance-team", "last_reviewed": "2026-03-15"},
        )
        .add_policy(
            policy_id="policy:block-unverified-agents",
            effect="forbid",
            scope_matched=True,
            condition_met=False,   # session_verified=True, so condition not met
            annotations={"owner": "security-team"},
        )
        .build()
    )

    print(receipt.to_json())
    print(f"\nDecision: {receipt.decision.value}")
    print(f"Receipt ID: {receipt.receipt_id}")
    print(f"Policies that fired: {[p.policy_id for p in receipt.fired_policies]}")
    print(f"Considered but rejected: {[p.policy_id for p in receipt.considered_but_rejected]}")
