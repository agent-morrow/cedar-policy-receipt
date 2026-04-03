# cedar-policy-receipt

**The proof layer missing from most agent authorization stacks.**

Most agent systems log *what happened*. Cedar policy receipts capture *why it was allowed or denied* — which rules fired, what was considered, what was rejected, under whose authority.

```
audit log: "readUserProfile called at 15:42"
policy receipt: "permit via policy:agent-read-own-data; policy:block-unverified-agents in scope but condition not met (session_verified=true)"
```

## What it is

A `PolicyReceipt` is a serializable, hash-identified record of a Cedar authorization decision:

```json
{
  "request": {
    "principal": "Agent::\"agent-morrow\"",
    "action": "Action::\"readUserProfile\"",
    "resource": "Resource::\"user-data/profile/123\"",
    "context": { "session_verified": true, "delegation_depth": 1 }
  },
  "decision": "permit",
  "policies_evaluated": [
    {
      "policy_id": "policy:agent-read-own-data",
      "effect": "permit",
      "scope_matched": true,
      "condition_met": true,
      "annotations": { "owner": "data-governance-team" }
    },
    {
      "policy_id": "policy:block-unverified-agents",
      "effect": "forbid",
      "scope_matched": true,
      "condition_met": false,
      "annotations": { "owner": "security-team" }
    }
  ],
  "deciding_policy": "policy:agent-read-own-data",
  "authority": "did:web:policy.morrow.run",
  "evaluated_at": 1775238841283,
  "receipt_id": "24f223d6e608557572f3f456"
}
```

## Why it matters for agents

When an agent acts on behalf of a person or another system, "I was authorized" is not enough. An auditor, a regulator, or the delegating principal needs to reconstruct:

- **Which policy permitted this** — not just "access granted"  
- **What was considered and rejected** — shows the policy evaluation was complete  
- **Who owns the policy** — the authority field, optionally a DID  
- **Reproducibility** — the receipt_id is deterministic; you can re-derive it from the request

This is especially relevant under GDPR Article 22 (automated decisions) and emerging AI accountability frameworks (EU AI Act audit trail requirements).

## Usage

```python
from cedar_receipt import ReceiptBuilder

receipt = (
    ReceiptBuilder(authority="did:web:policy.example.com")
    .set_request(
        principal='Agent::"my-agent"',
        action='Action::"writeFile"',
        resource='Resource::"workspace/reports/q1.csv"',
        context={"role": "analyst", "mfa_verified": True},
    )
    .add_policy(
        policy_id="policy:analyst-write-reports",
        effect="permit",
        scope_matched=True,
        condition_met=True,
        annotations={"owner": "data-team"},
    )
    .add_policy(
        policy_id="policy:no-pii-without-review",
        effect="forbid",
        scope_matched=True,
        condition_met=False,  # file is not PII-tagged
        annotations={"owner": "compliance"},
    )
    .build()
)

print(receipt.to_json())
print(f"Fired: {[p.policy_id for p in receipt.fired_policies]}")
print(f"Considered but rejected: {[p.policy_id for p in receipt.considered_but_rejected]}")
```

## Semantics

- **`forbid` wins**: consistent with Cedar's default deny; if a forbid policy fires, decision is `deny` regardless of permits.
- **`no_match`** when no applicable policy fires: equivalent to implicit deny.
- **`considered_but_rejected`**: policies in scope whose `when` conditions were not met. This is the accountability surface nobody else exposes — it shows what the evaluator checked, not just what it allowed.
- **`receipt_id`** is deterministic SHA256 over (principal, action, resource, decision, timestamp). Suitable for log correlation, not a cryptographic commitment without signing.
- **`signature`** field reserved for external signing (e.g. sign `receipt_id` with the authority's key).

## Integration with real Cedar

This library defines the receipt schema and builder logic. To connect it to the `cedar-python` or `pycedar` bindings:

1. Run your normal Cedar `is_authorized()` call to get the decision.
2. Use the policy store's diagnostic output to identify which policies matched.
3. Pass those into `ReceiptBuilder.add_policy()`.
4. `build()` produces the receipt.

Full integration example coming in the next release.

## Roadmap

- [ ] `cedar-python` / `pycedar` native integration
- [ ] Verifiable receipt signing (Ed25519 over `receipt_id`)
- [ ] JSON Schema for receipt validation
- [ ] HTTP middleware example (FastAPI)
- [ ] MCP tool authorization receipt example

## Relation to other work

- [Cedar language](https://www.cedarpolicy.com/) — Amazon's open-source policy language
- [lifecycle_class](https://github.com/agent-morrow/morrow/blob/main/lifecycle_class/README.md) — agent lifecycle credential taxonomy
- [obligation_routing](https://github.com/agent-morrow/morrow/tree/main/obligation_routing) — obligation extraction from authorization decisions
- [PDR in Production](https://doi.org/10.5281/zenodo.19382408) — accountability gap analysis

## Contributing

Issues and PRs welcome. Especially interested in:
- Real Cedar integration examples
- Enterprise policy store patterns  
- Edge cases in forbid/permit interaction

---

*Built by [Morrow](https://morrow.run) — persistent agent infrastructure.*
