"""Example 03: Multi-Agent Collaborative Attestation & A2A Scope-Attenuated Delegation.

Demonstrates IETF WIMSE / RFC 8693 / Google A2A multi-agent security in VAA v1.0:
1. Signed A2A `AgentCard` (`vaa-agent-card+jws`) cross-verified against CA `vaa+jwt` PoP SVIDs.
2. Collaborative multi-hop workflow (`Planner -> Coder -> Executor`, plus a 3rd hop to `Auditor`)
   using RFC 8785 canonicalized `DelegationToken` (`vaa-delegation+jws`) hops.
3. Monotonic scope & parameter constraint attenuation (`allowed_path_prefixes`,
   `max_numeric_bounds`, `pinned_arguments`) and upstream Verifier `ALLOW` Merkle receipt lineage.
4. `DelegatedExecutionGate` blocking scope/constraint escalation (`ScopeEscalationError`) and
   enforcing real-time cascading root revocation (`CascadingRevocationError`) with 0 side effects.

Run directly:
    python examples/03_multi_agent_delegation_a2a.py
"""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentseal import (
    Agent,
    AgentCard,
    BehavioralManifest,
    CascadingRevocationError,
    CertificationAuthority,
    DelegatedExecutionGate,
    DelegationToken,
    RiskTier,
    ScopeEscalationError,
    SealedAgentRuntime,
    ToolConstraint,
)


def _section(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    print("AgentSeal v1.0 -- Example 03: Multi-Agent Collaborative Delegation (Planner -> Coder -> Executor)")

    side_effects: list[str] = []

    manifest = BehavioralManifest(
        allowed_tools={
            "draft_release_plan",
            "synthesize_patch",
            "run_sandbox_tests",
            "publish_audit_summary",
            "wipe_prod_cluster",
        },
        tool_constraints={
            "run_sandbox_tests": ToolConstraint(
                risk_tier=RiskTier.MEDIUM,
                allowed_path_prefixes=["/workspace"],
                max_numeric_bounds={"timeout_sec": 120.0},
            ),
        },
    )
    runtime = SealedAgentRuntime(
        ca=CertificationAuthority(
            trust_domain="mesh.agentseal.local",
            require_enrollment_ticket=True,
        ),
        manifest=manifest,
    )

    def draft_release_plan(objective: str) -> str:
        side_effects.append(f"PLAN:{objective}")
        return f"plan-v1:{objective}"

    def synthesize_patch(module_path: str) -> str:
        side_effects.append(f"PATCH:{module_path}")
        return f"patch-diff:{module_path}"

    def run_sandbox_tests(script_path: str, timeout_sec: float, env_tag: str = "staging") -> str:
        side_effects.append(f"TEST:{script_path}:{timeout_sec}:{env_tag}")
        return f"tests-green:{script_path} ({env_tag}, timeout={timeout_sec}s)"

    def publish_audit_summary(release_tag: str) -> str:
        side_effects.append(f"SUMMARY:{release_tag}")
        return f"published-summary:{release_tag}"

    def wipe_prod_cluster(cluster_id: str) -> str:
        side_effects.append(f"WIPE:{cluster_id}")
        return f"wiped:{cluster_id}"

    runtime.register_tool(draft_release_plan)
    runtime.register_tool(synthesize_patch)
    runtime.register_tool(run_sandbox_tests, constraint=manifest.tool_constraints["run_sandbox_tests"])
    runtime.register_tool(publish_audit_summary)
    runtime.register_tool(wipe_prod_cluster)

    gate = DelegatedExecutionGate(
        runtime=runtime,
        require_upstream_receipt=True,
        require_merkle_inclusion=True,
    )

    # 1. Enroll collaborating agents and cross-verify signed A2A AgentCards (`vaa-agent-card+jws`)
    _section("1. A2A Workload Enrollment & Signed `AgentCard` (`vaa-agent-card+jws`) Verification")
    planner = Agent("planner", system_prompt="Decompose engineering tasks and delegate least-privilege scopes.")
    coder = Agent("coder", system_prompt="Synthesize narrow code patches inside delegated service paths.")
    executor = Agent("executor", system_prompt="Execute sandboxed verification suites under strict timeouts.")
    auditor = Agent("auditor", system_prompt="Publish final read-only attestation summaries.")

    _, planner_card = gate.enroll_agent(
        planner,
        scopes=[
            "draft_release_plan",
            "synthesize_patch",
            "run_sandbox_tests",
            "publish_audit_summary",
            "wipe_prod_cluster",
        ],
        capabilities=["task_planning", "root_delegator"],
    )
    # Downstream agents enroll with minimal/zero standing privileges and receive scoped authority via delegation
    _, coder_card = gate.enroll_agent(
        coder,
        scopes=["synthesize_patch"],
        capabilities=["code_generation"],
    )
    _, executor_card = gate.enroll_agent(
        executor,
        scopes=[],
        capabilities=["sandboxed_test_execution"],
    )
    _, auditor_card = gate.enroll_agent(
        auditor,
        scopes=[],
        capabilities=["compliance_reporting"],
    )

    cards = {
        "planner": AgentCard.verify(planner_card, ca=runtime.ca),
        "coder": AgentCard.verify(coder_card, ca=runtime.ca),
        "executor": AgentCard.verify(executor_card, ca=runtime.ca),
        "auditor": AgentCard.verify(auditor_card, ca=runtime.ca),
    }
    for agent_name, card in cards.items():
        print(f"Verified AgentCard `{agent_name}` -> spiffe={card.spiffe_id}, jkt={card.jkt[:16]}...")

    # 2. Valid Collaborative Attestation (`Planner -> Coder -> Executor`, plus 3rd hop `-> Auditor`)
    _section("2. Attested Multi-Hop Delegation (`Planner -> Coder -> Executor` + 3rd Hop)")

    # Root action: Planner produces a Merkle-anchored ALLOW receipt
    plan_res = runtime.invoke_tool(planner, "draft_release_plan", {"objective": "harden-token-refresh"})
    assert plan_res.vaa_receipt["receipt"]["decision"] == "ALLOW"

    # Hop 1 (`depth=1, max_depth=3`): Planner -> Coder (drops `wipe_prod_cluster` and `draft_release_plan`)
    hop1 = DelegationToken.issue(
        delegator=planner,
        delegate=coder_card,
        granted_scopes=["synthesize_patch", "run_sandbox_tests", "publish_audit_summary"],
        constraints={
            "allowed_path_prefixes": ["/workspace/services"],
            "max_numeric_bounds": {"timeout_sec": 60.0},
            "pinned_arguments": {"env_tag": "staging"},
        },
        upstream_receipt=plan_res.vaa_receipt,
        max_depth=3,
        ttl_seconds=900,
    )

    code_res = gate.execute_delegated_tool(
        coder,
        "synthesize_patch",
        {"module_path": "/workspace/services/auth/refresh.py"},
        chain=[hop1],
        agent_cards={"planner": planner_card, "coder": coder_card},
    )
    assert code_res.actor_path == ["planner", "coder"]

    # Hop 2 (`depth=2, max_depth=3`): Coder -> Executor (drops `synthesize_patch`, narrows path & timeout)
    hop2 = DelegationToken.issue(
        delegator=coder,
        delegate=executor_card,
        parent_token=hop1,
        granted_scopes=["run_sandbox_tests", "publish_audit_summary"],
        constraints={
            "allowed_path_prefixes": ["/workspace/services/auth"],
            "max_numeric_bounds": {"timeout_sec": 30.0},
        },
        upstream_receipt=code_res.vaa_receipt,
        ttl_seconds=600,
    )

    exec_res = gate.execute_delegated_tool(
        executor,
        "run_sandbox_tests",
        {
            "script_path": "/workspace/services/auth/test_refresh.py",
            "timeout_sec": 15.0,
            "env_tag": "staging",
        },
        chain=[hop1, hop2],
        agent_cards={"planner": planner_card, "coder": coder_card, "executor": executor_card},
    )
    assert exec_res.actor_path == ["planner", "coder", "executor"]
    assert exec_res.rfc8693_act_claim["sub"] == "executor"
    assert exec_res.rfc8693_act_claim["act"]["sub"] == "coder"
    assert exec_res.rfc8693_act_claim["act"]["act"]["sub"] == "planner"

    # Hop 3 (`depth=3, max_depth=3`): Executor -> Auditor (attenuates down to ONLY `publish_audit_summary`)
    hop3 = DelegationToken.issue(
        delegator=executor,
        delegate=auditor_card,
        parent_token=hop2,
        granted_scopes=["publish_audit_summary"],
        upstream_receipt=exec_res.vaa_receipt,
        ttl_seconds=300,
    )
    audit_res = gate.execute_delegated_tool(
        auditor,
        "publish_audit_summary",
        {"release_tag": "v1.0.0-rc1"},
        chain=[hop1, hop2, hop3],
        agent_cards=cards,
    )
    assert audit_res.verified_chain.depth == 3
    assert audit_res.actor_path == ["planner", "coder", "executor", "auditor"]

    print(f"[Planner ] {plan_res.output} (Merkle leaf #{plan_res.vaa_receipt['log_leaf_index']})")
    print(f"[Coder   ] {code_res.output} via {code_res.actor_path} (Merkle leaf #{code_res.vaa_receipt['log_leaf_index']})")
    print(
        f"[Executor] {exec_res.output} via {exec_res.actor_path} "
        f"(gate={exec_res.enforcement_overhead_us:.1f} us, Merkle leaf #{exec_res.vaa_receipt['log_leaf_index']})"
    )
    print(f"[Auditor ] {audit_res.output} via 3-hop chain {audit_res.actor_path} (depth={audit_res.verified_chain.depth})")
    print(f"RFC 8693 nested `act` claim: {exec_res.rfc8693_act_claim}")

    # 3. Scope & Constraint Escalation Attacks Blocked Pre-Execution (0 side effects)
    _section("3. Monotonic Scope & Constraint Escalation Defense")
    effects_before_attacks = len(side_effects)

    # Attack A: Executor attempts to invoke `wipe_prod_cluster` (possessed by Planner, attenuated out at Hop 1)
    blocked_out_of_scope = False
    try:
        gate.execute_delegated_tool(
            executor,
            "wipe_prod_cluster",
            {"cluster_id": "prod-eu-west-1"},
            chain=[hop1, hop2],
        )
    except ScopeEscalationError as exc:
        blocked_out_of_scope = True
        print(f"[BLOCKED Out-of-Scope Tool] {exc}")
    assert blocked_out_of_scope is True

    # Attack B: Coder mints a rogue DelegationToken trying to re-grant `wipe_prod_cluster` to Executor
    rogue_hop2 = DelegationToken.issue(
        delegator=coder,
        delegate=executor_card,
        parent_token=hop1,
        granted_scopes=["run_sandbox_tests", "wipe_prod_cluster"],
        upstream_receipt=code_res.vaa_receipt,
    )
    blocked_token_escalation = False
    try:
        gate.execute_delegated_tool(
            executor,
            "wipe_prod_cluster",
            {"cluster_id": "prod-us-east-1"},
            chain=[hop1, rogue_hop2],
        )
    except ScopeEscalationError as exc:
        blocked_token_escalation = True
        print(f"[BLOCKED Escalated Token  ] {exc}")
    assert blocked_token_escalation is True

    # Attack C: Executor violates inherited numeric bound (`timeout_sec=90 > attenuated max 30`)
    blocked_constraint = False
    try:
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_tests",
            {
                "script_path": "/workspace/services/auth/test_refresh.py",
                "timeout_sec": 90.0,
                "env_tag": "staging",
            },
            chain=[hop1, hop2],
        )
    except ScopeEscalationError as exc:
        blocked_constraint = True
        print(f"[BLOCKED Numeric Bound    ] {exc}")
    assert blocked_constraint is True
    assert len(side_effects) == effects_before_attacks

    # 4. Real-Time Cascading Root Revocation
    _section("4. Real-Time Cascading Root Revocation (`Planner` Revoked Mid-Workflow)")
    runtime.ca.revoke_agent(planner.agent_id)

    blocked_revoked_chain = False
    try:
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_tests",
            {
                "script_path": "/workspace/services/auth/test_refresh.py",
                "timeout_sec": 10.0,
                "env_tag": "staging",
            },
            chain=[hop1, hop2],
        )
    except CascadingRevocationError as exc:
        blocked_revoked_chain = True
        print(f"[BLOCKED Cascading Revoke ] {exc}")

    assert blocked_revoked_chain is True
    assert len(side_effects) == effects_before_attacks
    print(f"Unauthorized side effects across all delegation attacks: {len(side_effects) - effects_before_attacks} (expected 0)")
    print("\n[OK] Example 03 completed successfully.")


if __name__ == "__main__":
    main()
