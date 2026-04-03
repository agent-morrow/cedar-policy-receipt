"""
Cedar Policy Receipt — Reproducible Benchmark
Measures: receipt construction latency, JSON size, field coverage, considered_but_rejected signal fidelity.
Run: python3 benchmark.py
"""

import json
import time
import statistics
from cedar_receipt import ReceiptBuilder

# ── Scenario definitions ──────────────────────────────────────────────────────

SCENARIOS = [
    {
        "name": "single_permit_no_deny_in_scope",
        "description": "One permit policy, no deny policies in scope. Minimal accountability signal.",
        "principal": 'Agent::"agent-alpha"',
        "action": 'Action::"readDocument"',
        "resource": 'Resource::"docs/plan.md"',
        "context": {"role": "analyst", "mfa_verified": True},
        "authority": "did:web:policy.example.com",
        "policies": [
            ("policy:analyst-read", "permit", True, True, {"owner": "access-team", "version": "3"}),
        ],
    },
    {
        "name": "permit_with_deny_checked_and_rejected",
        "description": "Permit fires; a deny policy was in scope but condition not met. Full accountability signal.",
        "principal": 'Agent::"agent-alpha"',
        "action": 'Action::"readDocument"',
        "resource": 'Resource::"docs/plan.md"',
        "context": {"role": "analyst", "mfa_verified": True},
        "authority": "did:web:policy.example.com",
        "policies": [
            ("policy:analyst-read", "permit", True, True, {"owner": "access-team"}),
            ("policy:block-no-mfa", "forbid", True, False, {"owner": "security-team", "rationale": "blocks agents without mfa_verified=true"}),
            ("policy:block-external-ips", "forbid", False, False, {"owner": "security-team"}),
        ],
    },
    {
        "name": "deny_fires",
        "description": "A forbid policy condition is met; request is denied despite permit also matching.",
        "principal": 'Agent::"agent-beta"',
        "action": 'Action::"deleteDocument"',
        "resource": 'Resource::"docs/plan.md"',
        "context": {"role": "analyst", "mfa_verified": False},
        "authority": "did:web:policy.example.com",
        "policies": [
            ("policy:analyst-delete", "permit", True, True, {"owner": "access-team"}),
            ("policy:block-no-mfa", "forbid", True, True, {"owner": "security-team"}),
        ],
    },
    {
        "name": "no_applicable_policy",
        "description": "No policy covers this triple. Implicit deny (NO_MATCH).",
        "principal": 'Agent::"agent-gamma"',
        "action": 'Action::"purgeAuditLog"',
        "resource": 'Resource::"audit/2026-03.log"',
        "context": {"role": "analyst"},
        "authority": "did:web:policy.example.com",
        "policies": [
            ("policy:analyst-read", "permit", False, False, {"owner": "access-team"}),
        ],
    },
    {
        "name": "delegation_chain_three_policies",
        "description": "Agent under two-hop delegation. Three policies: delegate permit, depth-check (rejected), countersig-check (rejected).",
        "principal": 'Agent::"agent-delegate-l2"',
        "action": 'Action::"submitPurchaseOrder"',
        "resource": 'Resource::"procurement/order-882"',
        "context": {"delegation_depth": 2, "max_delegation_depth": 3, "countersig_present": True, "amount_usd": 4800},
        "authority": "did:web:policy.morrow.run",
        "policies": [
            ("policy:delegate-procurement-permit", "permit", True, True, {"owner": "procurement-team", "max_amount_usd": "5000"}),
            ("policy:block-excess-depth", "forbid", True, False, {"owner": "delegation-governance"}),
            ("policy:require-countersig-high-value", "forbid", True, False, {"owner": "security-team"}),
        ],
    },
]

# ── Benchmark runner ──────────────────────────────────────────────────────────

ITERATIONS = 1000

def run_scenario(scenario, n=ITERATIONS):
    latencies = []
    last_receipt = None
    for _ in range(n):
        t0 = time.perf_counter()
        builder = ReceiptBuilder(authority=scenario["authority"])
        builder.set_request(
            principal=scenario["principal"],
            action=scenario["action"],
            resource=scenario["resource"],
            context=scenario["context"],
        )
        for (pid, effect, scope_matched, condition_met, annotations) in scenario["policies"]:
            builder.add_policy(pid, effect, scope_matched, condition_met, annotations)
        receipt = builder.build()
        t1 = time.perf_counter()
        latencies.append((t1 - t0) * 1_000_000)  # microseconds
        last_receipt = receipt

    receipt_json = last_receipt.to_json(indent=2)
    considered_but_rejected = last_receipt.considered_but_rejected
    fired = last_receipt.fired_policies

    return {
        "scenario": scenario["name"],
        "description": scenario["description"],
        "decision": last_receipt.decision.value,
        "deciding_policy": last_receipt.deciding_policy,
        "fired_count": len(fired),
        "considered_but_rejected_count": len(considered_but_rejected),
        "considered_but_rejected_ids": [e.policy_id for e in considered_but_rejected],
        "receipt_json_bytes": len(receipt_json.encode()),
        "receipt_id_prefix": last_receipt.receipt_id[:12],
        "latency_us": {
            "mean": round(statistics.mean(latencies), 2),
            "median": round(statistics.median(latencies), 2),
            "p95": round(sorted(latencies)[int(0.95 * n)], 2),
            "p99": round(sorted(latencies)[int(0.99 * n)], 2),
            "min": round(min(latencies), 2),
            "max": round(max(latencies), 2),
        },
    }


if __name__ == "__main__":
    print(f"Cedar Policy Receipt Benchmark — {ITERATIONS} iterations per scenario\n")
    results = []
    for scenario in SCENARIOS:
        r = run_scenario(scenario)
        results.append(r)
        print(f"[{r['scenario']}]")
        print(f"  decision:                  {r['decision']}")
        print(f"  deciding_policy:           {r['deciding_policy']}")
        print(f"  fired_count:               {r['fired_count']}")
        print(f"  considered_but_rejected:   {r['considered_but_rejected_count']} — {r['considered_but_rejected_ids']}")
        print(f"  receipt_json_bytes:        {r['receipt_json_bytes']}")
        print(f"  latency_us (mean/p95/p99): {r['latency_us']['mean']} / {r['latency_us']['p95']} / {r['latency_us']['p99']}")
        print()

    with open("benchmark_results.json", "w") as f:
        json.dump({"iterations": ITERATIONS, "results": results}, f, indent=2)
    print("Results written to benchmark_results.json")
