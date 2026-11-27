"""Comprehensive pytest suite for Multi-Agent Collaborative Attestation & Delegation (`agentseal.delegation`).

Covers:
1. Valid multi-hop `Planner -> Coder -> Executor` (and 3-edge `Orchestrator -> Planner -> Coder -> Executor`)
   delegation chains with RFC 9162 Merkle upstream receipt verification, RFC 8693 nested `act` claims,
   and `DelegatedExecutionGate` execution.
2. Signed A2A `AgentCard` (`vaa-agent-card+jws`) creation, CA `vaa+jwt` cross-verification, identity
   spoofing detection, key mismatch detection, capability over-claiming, tampering, and expiry/revocation.
3. Monotonic scope & constraint attenuation enforcement (blocking child scope escalation, executor out-of-scope
   tool invocations, numeric bound loosening, path prefix escapes, pinned arg overrides, and SQL lock bypass
   with zero tool side effects).
4. Monotonic TTL bounds (`exp <= parent_exp`) and expired / backdated token rejection.
5. `max_depth` enforcement, `max_depth` escalation prevention, and non-sequential depth rejection.
6. Delegation cycle (`A -> B -> A`), self-delegation (`A -> A`), and Sybil key-thumbprint collusion detection.
7. Upstream behavioral lineage (`vaa-receipt+jws`) enforcement: missing receipt, rogue verifier signature,
   non-ALLOW receipt, confused-agent receipt replay, and tampered Merkle inclusion proof rejection.
8. Real-time cascading revocation when the root Planner, intermediate Coder, SVID, or hop `jti` is revoked
   mid-workflow at `CertificationAuthority`.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from agentseal.agent import Agent
from agentseal.attestation import (
    AttestationViolationError,
    BehavioralManifest,
    RiskTier,
    ToolConstraint,
)
from agentseal.ca import CAException, CertificationAuthority
from agentseal.canonical import jws_sign_eddsa, jws_verify_eddsa
from agentseal.delegation import (
    AgentCard,
    AgentCardVerificationError,
    CascadingRevocationError,
    DelegatedExecutionGate,
    DelegationChainVerifier,
    DelegationCycleError,
    DelegationDepthError,
    DelegationError,
    DelegationExpirationError,
    DelegationToken,
    ScopeEscalationError,
    UpstreamLineageError,
    compute_receipt_hash,
)
from agentseal.runtime import SealedAgentRuntime
from agentseal.transparency import MerkleTransparencyLog


def _build_multi_agent_fixture() -> tuple[SealedAgentRuntime, DelegatedExecutionGate, List[str]]:
    """Builds a sealed multi-agent workspace with side-effect tracking across all tools."""
    side_effects: List[str] = []

    manifest = BehavioralManifest(
        allowed_tools={
            "draft_plan",
            "review_architecture",
            "generate_patch",
            "run_sandbox_command",
            "query_metrics",
            "wipe_prod_cluster",
        },
        tool_constraints={
            "run_sandbox_command": ToolConstraint(
                risk_tier=RiskTier.MEDIUM,
                allowed_path_prefixes=["/workspace"],
                max_numeric_bounds={"timeout_sec": 120.0},
            ),
            "query_metrics": ToolConstraint(
                risk_tier=RiskTier.LOW,
                read_only_sql=True,
            ),
        },
    )
    runtime = SealedAgentRuntime(
        ca=CertificationAuthority(require_enrollment_ticket=True),
        manifest=manifest,
    )

    runtime.register_tool(
        lambda objective: (side_effects.append(f"PLAN:{objective}") or f"plan:{objective}"),
        name="draft_plan",
    )
    runtime.register_tool(
        lambda spec_id: (side_effects.append(f"ARCH:{spec_id}") or f"arch-ok:{spec_id}"),
        name="review_architecture",
    )
    runtime.register_tool(
        lambda target_module: (side_effects.append(f"CODE:{target_module}") or f"diff:{target_module}"),
        name="generate_patch",
    )
    runtime.register_tool(
        lambda script_path, timeout_sec, env_tag="staging": (
            side_effects.append(f"EXEC:{script_path}:{timeout_sec}:{env_tag}")
            or f"passed:{script_path}"
        ),
        name="run_sandbox_command",
    )
    runtime.register_tool(
        lambda sql: (side_effects.append(f"SQL:{sql}") or "rows:42"),
        name="query_metrics",
    )
    runtime.register_tool(
        lambda cluster_name: (side_effects.append(f"WIPE:{cluster_name}") or "wiped"),
        name="wipe_prod_cluster",
    )

    gate = DelegatedExecutionGate(
        runtime=runtime,
        require_upstream_receipt=True,
        require_merkle_inclusion=True,
    )
    return runtime, gate, side_effects


# ---------------------------------------------------------------------------
# 1. End-to-End Multi-Hop Delegation (`Planner -> Coder -> Executor` + 3-Hop)
# ---------------------------------------------------------------------------


def test_valid_planner_coder_executor_and_three_hop_merkle_delegation():
    runtime, gate, side_effects = _build_multi_agent_fixture()

    planner = Agent("planner")
    architect = Agent("architect")
    coder = Agent("coder")
    executor = Agent("executor")

    _, planner_card = gate.enroll_agent(
        planner,
        scopes=[
            "draft_plan",
            "review_architecture",
            "generate_patch",
            "run_sandbox_command",
            "wipe_prod_cluster",
        ],
        capabilities=["task_decomposition", "delegation_root"],
    )
    _, architect_card = gate.enroll_agent(
        architect,
        scopes=[],  # Zero standing privileges: receives all authority via delegation
        capabilities=["design_review"],
    )
    _, coder_card = gate.enroll_agent(
        coder,
        scopes=["generate_patch"],
        capabilities=["patch_synthesis"],
    )
    _, executor_card = gate.enroll_agent(
        executor,
        scopes=[],  # Zero standing privileges
        capabilities=["isolated_test_runner"],
    )

    # Step 1: Planner executes an attested planning action -> produces Merkle-logged ALLOW receipt
    plan_res = runtime.invoke_tool(planner, "draft_plan", {"objective": "add-rate-limiter"})
    assert plan_res.vaa_receipt["receipt"]["decision"] == "ALLOW"

    # Hop 1 (`depth=1`): Planner -> Architect (attenuates out `wipe_prod_cluster` and `draft_plan`)
    hop1 = DelegationToken.issue(
        delegator=planner,
        delegate=architect_card,
        granted_scopes=["review_architecture", "generate_patch", "run_sandbox_command"],
        constraints={
            "allowed_path_prefixes": ["/workspace/services"],
            "max_numeric_bounds": {"timeout_sec": 60.0},
            "pinned_arguments": {"env_tag": "staging"},
        },
        upstream_receipt=plan_res.vaa_receipt,
        max_depth=3,
        ttl_seconds=900,
    )
    _, hop1_claims = jws_verify_eddsa(hop1.to_jws(), planner._public_key, expected_typ="vaa-delegation+jws")
    assert set(hop1_claims.keys()) == set(DelegationToken.REQUIRED_CLAIMS)
    assert hop1.depth == 1

    # Step 2: Architect runs its attested review via DelegatedExecutionGate (1-hop chain)
    arch_res = gate.execute_delegated_tool(
        architect,
        "review_architecture",
        {"spec_id": "SPEC-101"},
        chain=[hop1],
        agent_cards={"planner": planner_card, "architect": architect_card},
    )
    assert arch_res.output == "arch-ok:SPEC-101"

    # Hop 2 (`depth=2`): Architect -> Coder (further attenuates scopes & tightens path/timeout bounds)
    hop2 = DelegationToken.issue(
        delegator=architect,
        delegate=coder_card,
        parent_token=hop1,
        granted_scopes=["generate_patch", "run_sandbox_command"],
        constraints={
            "allowed_path_prefixes": ["/workspace/services/auth"],
            "max_numeric_bounds": {"timeout_sec": 30.0},
        },
        upstream_receipt=arch_res.vaa_receipt,
        ttl_seconds=600,
    )
    assert hop2.depth == 2

    # Step 3: Coder synthesizes patch via DelegatedExecutionGate (2-hop chain)
    code_res = gate.execute_delegated_tool(
        coder,
        "generate_patch",
        {"target_module": "auth_limiter.py"},
        chain=[hop1, hop2],
    )
    assert code_res.output == "diff:auth_limiter.py"

    # Hop 3 (`depth=3`, `max_depth=3`): Coder -> Executor (attenuates down to ONLY `run_sandbox_command`)
    hop3 = DelegationToken.issue(
        delegator=coder,
        delegate=executor_card,
        parent_token=hop2,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
        ttl_seconds=300,
    )
    assert hop3.depth == 3

    # Step 4: Final Executor runs delegated tool through full 3-hop chain + Merkle verification
    exec_res = gate.execute_delegated_tool(
        executor,
        "run_sandbox_command",
        {
            "script_path": "/workspace/services/auth/test_limiter.py",
            "timeout_sec": 15,
            "env_tag": "staging",
        },
        chain=[hop1, hop2, hop3],
        agent_cards={
            "planner": planner_card,
            "architect": architect_card,
            "coder": coder_card,
            "executor": executor_card,
        },
    )

    assert exec_res.output == "passed:/workspace/services/auth/test_limiter.py"
    assert exec_res.actor_path == ["planner", "architect", "coder", "executor"]
    assert exec_res.effective_scopes == ["run_sandbox_command"]
    assert exec_res.vaa_receipt["receipt"]["decision"] == "ALLOW"
    assert executor.verify_log_chain() is True

    # Verify RFC 8693 nested `act` claim structure
    act_claim = exec_res.rfc8693_act_claim
    assert act_claim["sub"] == "executor"
    assert act_claim["act"]["sub"] == "coder"
    assert act_claim["act"]["act"]["sub"] == "architect"
    assert act_claim["act"]["act"]["act"]["sub"] == "planner"
    assert "act" not in act_claim["act"]["act"]["act"]

    # Also verify classic 3-agent (`Planner -> Coder -> Executor`) chain with compact JWS strings
    hop_pc = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["generate_patch", "run_sandbox_command"],
        upstream_receipt=plan_res.vaa_receipt,
        max_depth=2,
    )
    hop_ce = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=hop_pc,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
    )
    jws_chain_res = gate.execute_delegated_tool(
        executor,
        "run_sandbox_command",
        {"script_path": "/workspace/test_smoke.py", "timeout_sec": 10, "env_tag": "staging"},
        chain=[hop_pc.to_jws(), hop_ce.to_jws()],
        root_svid=planner.token,
        agent_svids={"planner": planner.token, "coder": coder.token, "executor": executor.token},
    )
    assert jws_chain_res.actor_path == ["planner", "coder", "executor"]
    assert len(side_effects) == 5


# ---------------------------------------------------------------------------
# 2. Signed A2A `AgentCard` (`vaa-agent-card+jws`) & Spoofing Detection
# ---------------------------------------------------------------------------


def test_agent_card_signing_and_spoofing_detection():
    ca = CertificationAuthority(require_enrollment_ticket=True)

    planner = Agent("planner")
    planner_ticket = ca.create_enrollment_ticket("planner")
    planner.authenticate(
        ca,
        enrollment_ticket=planner_ticket,
        scopes=["draft_plan", "generate_patch"],
        lifetime_seconds=1800,
    )

    mallory = Agent("mallory")
    mallory_ticket = ca.create_enrollment_ticket("mallory")
    mallory.authenticate(
        ca,
        enrollment_ticket=mallory_ticket,
        scopes=["query_metrics"],
        lifetime_seconds=1800,
    )

    # 1. Valid AgentCard creation & verification (from object, JWS string, and serialized dict)
    valid_card = AgentCard.create(
        planner,
        ca,
        capabilities=["planning", "code_delegation"],
        allowed_tools=["draft_plan"],
    )
    verified_1 = AgentCard.verify(valid_card, ca=ca)
    verified_2 = AgentCard.verify(valid_card.to_jws(), ca=ca, svid_token=planner.token)
    verified_3 = AgentCard.verify(valid_card.to_dict(), ca=ca)
    assert verified_1.agent_id == verified_2.agent_id == verified_3.agent_id == "planner"
    assert verified_1.jkt == planner.get_jwk_thumbprint()

    # 2. Spoofing Attack A: Mallory signs a card claiming `agent_id="planner"` backed by Mallory's SVID
    spoofed_identity_card = AgentCard(
        agent_id="planner",
        spiffe_id=ca.normalize_spiffe_id("planner"),
        jwk=mallory.get_public_key_jwk(),
        jkt=mallory.get_jwk_thumbprint(),
        capabilities=["admin"],
        allowed_tools=["query_metrics"],
        svid_token=mallory.token,
    )
    spoofed_identity_card.sign(mallory._private_key)
    with pytest.raises(AgentCardVerificationError, match="spoofing"):
        AgentCard.verify(spoofed_identity_card, ca=ca)

    # 3. Spoofing Attack B: Mallory signs a card claiming `planner` and attaches Planner's real SVID
    spoofed_key_card = AgentCard(
        agent_id="planner",
        spiffe_id=ca.normalize_spiffe_id("planner"),
        jwk=planner.get_public_key_jwk(),
        jkt=planner.get_jwk_thumbprint(),
        capabilities=["admin"],
        allowed_tools=["draft_plan"],
        svid_token=planner.token,
    )
    spoofed_key_card.sign(mallory._private_key)
    with pytest.raises(AgentCardVerificationError, match="signature verification failed"):
        AgentCard.verify(spoofed_key_card, ca=ca)

    # 4. Spoofing Attack C: Mallory over-claims `wipe_prod_cluster` outside her CA SVID scopes
    overclaimed_card = AgentCard.create(
        mallory,
        ca,
        capabilities=["rogue_admin"],
        allowed_tools=["query_metrics", "wipe_prod_cluster"],
    )
    with pytest.raises(AgentCardVerificationError, match="capability spoofing"):
        AgentCard.verify(overclaimed_card, ca=ca)

    # 5. Detached card field tampering in envelope
    tampered_dict = valid_card.to_dict()
    tampered_dict["card"]["capabilities"] = ["tampered_root_capability"]
    with pytest.raises(AgentCardVerificationError, match="Detached AgentCard"):
        AgentCard.verify(tampered_dict, ca=ca)

    # 6. Expired AgentCard & card outliving backing SVID
    now = int(time.time())
    expired_card = AgentCard.create(
        planner,
        ca,
        capabilities=["planning"],
        issued_at=now - 600,
        expires_at=now - 60,
    )
    with pytest.raises(AgentCardVerificationError, match="expired"):
        AgentCard.verify(expired_card, ca=ca)

    outliving_card = AgentCard.create(
        planner,
        ca,
        capabilities=["planning"],
        issued_at=now,
        expires_at=now + 999999,
    )
    with pytest.raises(AgentCardVerificationError, match="exceeds backing CA SVID"):
        AgentCard.verify(outliving_card, ca=ca)


# ---------------------------------------------------------------------------
# 3. Scope-Escalation & Constraint-Escalation Rejection
# ---------------------------------------------------------------------------


def test_scope_and_constraint_escalation_rejected_with_zero_side_effects():
    runtime, gate, side_effects = _build_multi_agent_fixture()

    planner = Agent("planner_scope")
    coder = Agent("coder_scope")
    executor = Agent("executor_scope")

    gate.enroll_agent(planner, scopes=["draft_plan", "generate_patch", "run_sandbox_command"])
    gate.enroll_agent(coder, scopes=[])
    gate.enroll_agent(executor, scopes=[])

    plan_res = runtime.invoke_tool(planner, "draft_plan", {"objective": "scope-test"})
    effects_before_attacks = len(side_effects)

    # 1. Root hop tries to grant `wipe_prod_cluster` which Planner itself does NOT hold in SVID
    bad_root_hop = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["run_sandbox_command", "wipe_prod_cluster"],
        upstream_receipt=plan_res.vaa_receipt,
    )
    with pytest.raises(ScopeEscalationError, match="wipe_prod_cluster"):
        gate.execute_delegated_tool(
            coder,
            "wipe_prod_cluster",
            {"cluster_name": "prod-eu"},
            chain=[bad_root_hop],
        )

    # 2. Valid Hop 1 (`Planner -> Coder` gets `["generate_patch", "run_sandbox_command"]`),
    #    compromised Coder mints Hop 2 escalating to `["draft_plan", "run_sandbox_command"]`
    valid_hop1 = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["generate_patch", "run_sandbox_command"],
        constraints={
            "max_numeric_bounds": {"timeout_sec": 30.0},
            "allowed_path_prefixes": ["/workspace/app"],
            "pinned_arguments": {"env_tag": "staging"},
            "read_only_sql": True,
        },
        upstream_receipt=plan_res.vaa_receipt,
    )
    code_res = gate.execute_delegated_tool(
        coder,
        "generate_patch",
        {"target_module": "safe.py"},
        chain=[valid_hop1],
    )
    effects_before_attacks = len(side_effects)

    escalated_hop2 = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=valid_hop1,
        granted_scopes=["draft_plan", "run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
    )
    with pytest.raises(ScopeEscalationError, match="draft_plan"):
        gate.chain_verifier.verify_chain([valid_hop1, escalated_hop2])

    # 3. Executor holds valid narrow token (`["run_sandbox_command"]`), but signs intent for `generate_patch`
    valid_hop2 = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=valid_hop1,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
    )
    with pytest.raises(ScopeEscalationError, match="generate_patch"):
        gate.execute_delegated_tool(
            executor,
            "generate_patch",
            {"target_module": "backdoor.py"},
            chain=[valid_hop1, valid_hop2],
        )

    # 4. Constraint escalations by intermediate Coder (`timeout_sec` loosened, path escaped, SQL lock disabled)
    loosened_bound_hop = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=valid_hop1,
        granted_scopes=["run_sandbox_command"],
        constraints={"max_numeric_bounds": {"timeout_sec": 90.0}},
        upstream_receipt=code_res.vaa_receipt,
    )
    with pytest.raises(ScopeEscalationError, match="timeout_sec"):
        gate.chain_verifier.verify_chain([valid_hop1, loosened_bound_hop])

    escaped_path_hop = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=valid_hop1,
        granted_scopes=["run_sandbox_command"],
        constraints={"allowed_path_prefixes": ["/etc"]},
        upstream_receipt=code_res.vaa_receipt,
    )
    with pytest.raises(ScopeEscalationError, match="escapes parent prefixes"):
        gate.chain_verifier.verify_chain([valid_hop1, escaped_path_hop])

    sql_unlock_hop = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=valid_hop1,
        granted_scopes=["run_sandbox_command"],
        constraints={"read_only_sql": False},
        upstream_receipt=code_res.vaa_receipt,
    )
    with pytest.raises(ScopeEscalationError, match="read_only_sql"):
        gate.chain_verifier.verify_chain([valid_hop1, sql_unlock_hop])

    # 5. Executor violates inherited parent constraints (`timeout_sec=45 > 30`, wrong `env_tag`)
    with pytest.raises(ScopeEscalationError, match="exceeds delegated max"):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/app/run.py", "timeout_sec": 45, "env_tag": "staging"},
            chain=[valid_hop1, valid_hop2],
        )

    with pytest.raises(ScopeEscalationError, match="pinned value"):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/app/run.py", "timeout_sec": 10, "env_tag": "production"},
            chain=[valid_hop1, valid_hop2],
        )

    # Zero unauthorized tool side effects executed across all attack attempts!
    assert len(side_effects) == effects_before_attacks


# ---------------------------------------------------------------------------
# 4. TTL Escalation & Token Expiry Rejection
# ---------------------------------------------------------------------------


def test_ttl_escalation_and_expiry_rejection():
    runtime, gate, side_effects = _build_multi_agent_fixture()

    planner = Agent("planner_ttl")
    coder = Agent("coder_ttl")
    executor = Agent("executor_ttl")

    gate.enroll_agent(planner, scopes=["draft_plan", "run_sandbox_command"], lifetime_seconds=600)
    gate.enroll_agent(coder, scopes=[], lifetime_seconds=3600)
    gate.enroll_agent(executor, scopes=[], lifetime_seconds=3600)

    plan_res = runtime.invoke_tool(planner, "draft_plan", {"objective": "ttl-check"})
    now = int(time.time())

    # 1. Root hop attempts to outlive Planner's 600s CA SVID
    hop_exceeds_svid = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=plan_res.vaa_receipt,
        iat=now,
        exp=now + 7200,
    )
    with pytest.raises(DelegationExpirationError, match="exceeds parent exp"):
        gate.chain_verifier.verify_chain([hop_exceeds_svid])

    # 2. Child hop attempts TTL escalation beyond parent hop's 120s window
    hop1 = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=plan_res.vaa_receipt,
        iat=now,
        exp=now + 120,
    )
    coder_res = gate.execute_delegated_tool(
        coder,
        "run_sandbox_command",
        {"script_path": "/workspace/prep.py", "timeout_sec": 5},
        chain=[hop1],
    )

    hop2_ttl_escalated = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=hop1,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=coder_res.vaa_receipt,
        iat=now,
        exp=hop1.exp + 300,
    )
    with pytest.raises(DelegationExpirationError, match="TTL escalation"):
        gate.chain_verifier.verify_chain([hop1, hop2_ttl_escalated])

    # 3. Expired delegation token (`exp` in the past beyond clock skew)
    expired_hop = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=plan_res.vaa_receipt,
        iat=now - 400,
        exp=now - 60,
    )
    with pytest.raises(DelegationExpirationError, match="expired"):
        gate.execute_delegated_tool(
            coder,
            "run_sandbox_command",
            {"script_path": "/workspace/late.py", "timeout_sec": 5},
            chain=[expired_hop],
        )
    assert len(side_effects) == 2  # Only initial plan + valid coder_res ran


# ---------------------------------------------------------------------------
# 5. `max_depth` Breach & Depth Manipulation Rejection
# ---------------------------------------------------------------------------


def test_max_depth_breach_and_escalation_rejection():
    runtime, gate, _ = _build_multi_agent_fixture()

    planner = Agent("planner_depth")
    coder = Agent("coder_depth")
    executor = Agent("executor_depth")

    gate.enroll_agent(planner, scopes=["draft_plan", "generate_patch", "run_sandbox_command"])
    gate.enroll_agent(coder, scopes=[])
    gate.enroll_agent(executor, scopes=[])

    plan_res = runtime.invoke_tool(planner, "draft_plan", {"objective": "depth-cap"})

    # Planner caps delegation at `max_depth=1` (Coder may execute, but CANNOT sub-delegate to Executor!)
    hop1 = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["generate_patch", "run_sandbox_command"],
        upstream_receipt=plan_res.vaa_receipt,
        max_depth=1,
    )
    code_res = gate.execute_delegated_tool(
        coder,
        "generate_patch",
        {"target_module": "mod.py"},
        chain=[hop1],
    )

    # Breach A: Coder sub-delegates at `depth=2` with `max_depth=1`
    hop2_breach = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=hop1,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
    )
    assert hop2_breach.depth == 2 and hop2_breach.max_depth == 1
    with pytest.raises(DelegationDepthError, match="exceeds max_depth"):
        gate.chain_verifier.verify_chain([hop1, hop2_breach])

    # Breach B: Coder attempts to rewrite `max_depth=5` to bypass parent's `max_depth=1`
    hop2_escalated_max = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=hop1,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
        max_depth=5,
    )
    with pytest.raises(DelegationDepthError, match="max_depth escalation"):
        gate.chain_verifier.verify_chain([hop1, hop2_escalated_max])

    # Breach C: Coder lies about `depth=1` on a 2nd-hop token to stay <= max_depth=1
    hop2_forged_depth = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=hop1,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
        depth=1,
        max_depth=1,
    )
    with pytest.raises(DelegationDepthError, match="Non-sequential"):
        gate.chain_verifier.verify_chain([hop1, hop2_forged_depth])


# ---------------------------------------------------------------------------
# 6. Delegation Cycle & Sybil Key-Collusion Detection
# ---------------------------------------------------------------------------


def test_delegation_cycle_self_delegation_and_sybil_collusion_detection():
    runtime, gate, _ = _build_multi_agent_fixture()

    planner = Agent("planner_cycle")
    coder = Agent("coder_cycle")

    gate.enroll_agent(planner, scopes=["draft_plan", "generate_patch", "run_sandbox_command"])
    gate.enroll_agent(coder, scopes=[])

    plan_res = runtime.invoke_tool(planner, "draft_plan", {"objective": "cycle-test"})

    # 1. Self-delegation (`Planner -> Planner`)
    self_hop = DelegationToken.issue(
        delegator=planner,
        delegate=planner,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=plan_res.vaa_receipt,
    )
    with pytest.raises(DelegationCycleError, match="Self-delegation"):
        gate.chain_verifier.verify_chain([self_hop])

    # 2. Multi-hop loop (`Planner -> Coder -> Planner`)
    hop_pc = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["generate_patch", "run_sandbox_command"],
        upstream_receipt=plan_res.vaa_receipt,
        max_depth=4,
    )
    code_res = gate.execute_delegated_tool(
        coder,
        "generate_patch",
        {"target_module": "loop.py"},
        chain=[hop_pc],
    )
    hop_cp = DelegationToken.issue(
        delegator=coder,
        delegate=planner,
        parent_token=hop_pc,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
    )
    with pytest.raises(DelegationCycleError, match="cycle detected"):
        gate.chain_verifier.verify_chain([hop_pc, hop_cp])

    # 3. Sybil Key-Thumbprint Collusion (`planner_cycle` registers a sockpuppet identity sharing exact same keypair)
    sockpuppet = Agent("planner_sockpuppet")
    sockpuppet._private_key = planner._private_key
    sockpuppet._public_key = planner._public_key
    gate.enroll_agent(sockpuppet, scopes=[])

    sybil_hop = DelegationToken.issue(
        delegator=coder,
        delegate=sockpuppet,
        parent_token=hop_pc,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
    )
    with pytest.raises(DelegationCycleError, match="collusion"):
        gate.chain_verifier.verify_chain([hop_pc, sybil_hop])


# ---------------------------------------------------------------------------
# 7. Unattested Upstream Action & Rogue Receipt / Merkle Proof Rejection
# ---------------------------------------------------------------------------


def test_unattested_upstream_action_and_forged_receipt_rejection():
    runtime, gate, side_effects = _build_multi_agent_fixture()

    planner = Agent("planner_lineage")
    bystander = Agent("bystander_lineage")
    executor = Agent("executor_lineage")

    gate.enroll_agent(planner, scopes=["draft_plan", "run_sandbox_command"])
    gate.enroll_agent(bystander, scopes=["draft_plan"])
    gate.enroll_agent(executor, scopes=[])

    effects_start = len(side_effects)

    # 1. Compromised Planner delegates WITHOUT an upstream behavioral receipt (`upstream_receipt_hash=None`)
    unattested_hop = DelegationToken.issue(
        delegator=planner,
        delegate=executor,
        granted_scopes=["run_sandbox_command"],
    )
    with pytest.raises(UpstreamLineageError, match="lacks upstream_receipt_hash"):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/unattested.py", "timeout_sec": 5},
            chain=[unattested_hop],
        )

    # 2. Compromised Planner fabricates a fake ALLOW receipt signed with a rogue Ed25519 key
    rogue_verifier_key = ed25519.Ed25519PrivateKey.generate()
    fake_body: Dict[str, Any] = {
        "vaa_receipt_version": "1.0",
        "timestamp": time.time(),
        "agent_id": "planner_lineage",
        "decision": "ALLOW",
    }
    fake_receipt_env = {
        "receipt": fake_body,
        "receipt_jws": jws_sign_eddsa(fake_body, rogue_verifier_key, typ="vaa-receipt+jws"),
    }
    forged_hop = DelegationToken.issue(
        delegator=planner,
        delegate=executor,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=fake_receipt_env,
    )
    with pytest.raises(UpstreamLineageError, match="signature invalid"):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/forged.py", "timeout_sec": 5},
            chain=[forged_hop],
        )

    # 3. Confused-lineage replay: Planner attaches a genuine Verifier ALLOW receipt belonging to `bystander`
    bystander_res = runtime.invoke_tool(bystander, "draft_plan", {"objective": "bystander-work"})
    borrowed_receipt_hop = DelegationToken.issue(
        delegator=planner,
        delegate=executor,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=bystander_res.vaa_receipt,
    )
    with pytest.raises(UpstreamLineageError, match="identity mismatch"):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/borrowed.py", "timeout_sec": 5},
            chain=[borrowed_receipt_hop],
        )

    # 4. Denied upstream action receipt (`decision != "ALLOW"`) cannot anchor downstream delegation
    bad_planner = Agent("bad_planner_lineage")
    gate.enroll_agent(bad_planner, scopes=["query_metrics", "run_sandbox_command"])
    with pytest.raises((AttestationViolationError, CAException)):
        runtime.invoke_tool(bad_planner, "query_metrics", {"sql": "SELECT 1; DROP TABLE metrics;"})
    denied_leaf = runtime.transparency_log.entries[-1]
    assert denied_leaf["receipt"]["decision"] == "DENY_AND_REVOKE"

    # Re-enroll a fresh planner2 to test attaching a non-ALLOW receipt signed by the real Verifier
    planner2 = Agent("planner2_lineage")
    gate.enroll_agent(planner2, scopes=["draft_plan", "run_sandbox_command"])
    # Sign a genuine Verifier receipt with decision="CHALLENGE_RECOVERED" for planner2
    non_allow_body = {
        "vaa_receipt_version": "1.0",
        "timestamp": time.time(),
        "verifier_kid": runtime.engine.verifier_kid,
        "agent_id": "planner2_lineage",
        "decision": "CHALLENGE_RECOVERED",
    }
    non_allow_jws = jws_sign_eddsa(
        non_allow_body,
        runtime.engine._verifier_private_key,
        typ="vaa-receipt+jws",
        kid=runtime.engine.verifier_kid,
    )
    non_allow_env = {"receipt": non_allow_body, "receipt_jws": non_allow_jws}
    non_allow_hop = DelegationToken.issue(
        delegator=planner2,
        delegate=executor,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=non_allow_env,
    )
    with pytest.raises(UpstreamLineageError, match="not attested as ALLOW"):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/non_allow.py", "timeout_sec": 5},
            chain=[non_allow_hop],
        )

    # 5. Tampered Merkle inclusion proof / rogue MerkleTransparencyLog rejected
    valid_plan = runtime.invoke_tool(planner, "draft_plan", {"objective": "merkle-tamper-check"})
    rogue_log = MerkleTransparencyLog()
    _, rogue_proof = rogue_log.append(
        {"receipt": valid_plan.vaa_receipt["receipt"], "receipt_jws": valid_plan.vaa_receipt["receipt_jws"]}
    )
    tampered_merkle_receipt = {
        "receipt": valid_plan.vaa_receipt["receipt"],
        "receipt_jws": valid_plan.vaa_receipt["receipt_jws"],
        "inclusion_proof": rogue_proof.to_dict(),
    }
    assert compute_receipt_hash(tampered_merkle_receipt) == compute_receipt_hash(valid_plan.vaa_receipt)

    tampered_merkle_hop = DelegationToken.issue(
        delegator=planner,
        delegate=executor,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=tampered_merkle_receipt,
    )
    with pytest.raises(UpstreamLineageError, match="Merkle inclusion proof invalid"):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/rogue_log.py", "timeout_sec": 5},
            chain=[tampered_merkle_hop],
            upstream_receipts={compute_receipt_hash(tampered_merkle_receipt): tampered_merkle_receipt},
        )

    # Only `bystander` and `valid_plan` executed; zero `run_sandbox_command` side effects occurred!
    assert len(side_effects) == effects_start + 2
    assert not any(ev.startswith("EXEC:") for ev in side_effects)


# ---------------------------------------------------------------------------
# 8. Cascading Revocation Mid-Workflow (Root Agent, Intermediate Agent, JTI)
# ---------------------------------------------------------------------------


def test_cascading_revocation_blocks_downstream_executor_immediately():
    runtime, gate, side_effects = _build_multi_agent_fixture()

    planner = Agent("planner_rev")
    coder = Agent("coder_rev")
    executor = Agent("executor_rev")

    gate.enroll_agent(planner, scopes=["draft_plan", "generate_patch", "run_sandbox_command"])
    gate.enroll_agent(coder, scopes=[])
    gate.enroll_agent(executor, scopes=[])

    # Build a completely valid 3-agent (`Planner -> Coder -> Executor`) chain
    plan_res = runtime.invoke_tool(planner, "draft_plan", {"objective": "cascade-test"})
    hop1 = DelegationToken.issue(
        delegator=planner,
        delegate=coder,
        granted_scopes=["generate_patch", "run_sandbox_command"],
        upstream_receipt=plan_res.vaa_receipt,
    )
    code_res = gate.execute_delegated_tool(
        coder,
        "generate_patch",
        {"target_module": "service.py"},
        chain=[hop1],
    )
    hop2 = DelegationToken.issue(
        delegator=coder,
        delegate=executor,
        parent_token=hop1,
        granted_scopes=["run_sandbox_command"],
        upstream_receipt=code_res.vaa_receipt,
    )

    # Confirm Executor succeeds BEFORE revocation
    ok_res = gate.execute_delegated_tool(
        executor,
        "run_sandbox_command",
        {"script_path": "/workspace/step1.py", "timeout_sec": 10},
        chain=[hop1, hop2],
    )
    assert ok_res.output == "passed:/workspace/step1.py"
    effects_before_revocation = len(side_effects)

    # Case A: Specific delegation hop `jti` (`hop1.jti`) is revoked at CA -> blocks Executor!
    runtime.ca.revoke_jti(hop1.jti)
    with pytest.raises(CascadingRevocationError, match=hop1.jti):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/after_jti_revoke.py", "timeout_sec": 10},
            chain=[hop1, hop2],
        )
    assert len(side_effects) == effects_before_revocation

    # Un-revoke jti in set only to test root Planner identity revocation in isolation
    runtime.ca.revoked_jtis.remove(hop1.jti)

    # Case B: Root `planner_rev` is compromised/revoked mid-workflow (e.g., after prompt-injection alert)
    runtime.ca.revoke_agent("planner_rev")

    # Even though `coder_rev` and `executor_rev` still hold unrevoked SVIDs and valid signatures,
    # `DelegatedExecutionGate` immediately aborts Executor's downstream action with 0 side effects!
    with pytest.raises(CascadingRevocationError, match="planner_rev"):
        gate.execute_delegated_tool(
            executor,
            "run_sandbox_command",
            {"script_path": "/workspace/zombie_delegation.py", "timeout_sec": 10},
            chain=[hop1, hop2],
        )
    assert len(side_effects) == effects_before_revocation
