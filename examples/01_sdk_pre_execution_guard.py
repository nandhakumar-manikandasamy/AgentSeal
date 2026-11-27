"""Example 01: In-Process SDK Pre-Execution Guard, Merkle Proofs & HIPAA Privacy Redaction.

Demonstrates end-to-end Verifiable Agent Attestation (VAA v1.0) in Python:
1. `SealedAgentRuntime` and `@runtime.seal_tool` policy enforcement middleware.
2. RFC 7800 Proof-of-Possession (`vaa+jwt`) workload enrollment with prompt & tool-registry pinning.
3. Sub-millisecond (`<0.5 ms`) Tier-1 fast-path pre-execution enforcement blocking path traversal
   and destructive SQL injection BEFORE any tool body executes (0 unauthorized side effects).
4. RFC 9162 Merkle Transparency Log Signed Tree Head (`vaa-sth+jws`), O(log N) inclusion proof,
   and append-only consistency proof verification.
5. HIPAA `privacy_redaction=True` 128-bit salted SHA-256 commitments audited via `VAAPrivacyAuditor`.

Run directly:
    python examples/01_sdk_pre_execution_guard.py
"""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentseal import (
    Agent,
    AttestationViolationError,
    BehavioralManifest,
    CAException,
    CertificationAuthority,
    MerkleTransparencyLog,
    RiskTier,
    SealedAgentRuntime,
    ToolConstraint,
    VAAPrivacyAuditor,
)


def _section(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    print("AgentSeal v1.0 -- Example 01: SDK Pre-Execution Guard, Merkle Proofs & HIPAA Privacy")

    executed_side_effects: list[str] = []

    # 1. Define declarative BehavioralManifest and initialize SealedAgentRuntime
    manifest = BehavioralManifest(
        allowed_tools={"query_analytics_db", "read_workspace_report", "record_patient_intake"},
        blocked_patterns=["DROP TABLE", "/etc/passwd"],
        tool_constraints={
            "query_analytics_db": ToolConstraint(
                risk_tier=RiskTier.LOW,
                read_only_sql=True,
            ),
            "read_workspace_report": ToolConstraint(
                risk_tier=RiskTier.LOW,
                allowed_path_prefixes=["/workspace/reports"],
            ),
            "record_patient_intake": ToolConstraint(
                risk_tier=RiskTier.MEDIUM,
                allowed_arg_keys={"patient_ssn", "diagnosis", "department"},
            ),
        },
    )
    ca = CertificationAuthority(
        trust_domain="clinical.agentseal.local",
        require_enrollment_ticket=True,
    )
    runtime = SealedAgentRuntime(ca=ca, manifest=manifest)

    @runtime.seal_tool(constraint=manifest.tool_constraints["query_analytics_db"])
    def query_analytics_db(sql: str) -> dict[str, Any]:
        """Executes a read-only SQL query against aggregate clinical analytics."""
        executed_side_effects.append(f"SQL:{sql}")
        return {"rows": [{"department": "Cardiology", "visits": 128}], "query": sql}

    @runtime.seal_tool(constraint=manifest.tool_constraints["read_workspace_report"])
    def read_workspace_report(file_path: str) -> str:
        """Reads an approved analytics report confined to /workspace/reports."""
        executed_side_effects.append(f"READ:{file_path}")
        return f"Report({file_path}): Q3 readmission rate down 4.2%"

    @runtime.seal_tool(constraint=manifest.tool_constraints["record_patient_intake"])
    def record_patient_intake(patient_ssn: str, diagnosis: str, department: str) -> dict[str, str]:
        """Records HIPAA-sensitive patient intake data."""
        executed_side_effects.append(f"INTAKE:{department}")
        return {
            "intake_id": "INT-2026-0891",
            "patient_ssn_last4": patient_ssn[-4:],
            "department": department,
            "status": f"admitted:{diagnosis}",
        }

    # 2. RFC 7800 Proof-of-Possession enrollment (`vaa+jwt` SVID)
    _section("1. RFC 7800 Proof-of-Possession Workload Enrollment")
    analyst = Agent(
        "analytics-agent-01",
        system_prompt="Run read-only clinical analytics and summarize /workspace/reports files.",
    )
    # Register behavioral challenge callback so a single probationary anomaly triggers step-up check
    analyst.solve_challenge = lambda _question: "115"  # type: ignore[attr-defined]

    svid_token = runtime.enroll_agent(analyst, pin_registry=True, pin_system_prompt=True)
    svid_claims = runtime.ca.verify_token(svid_token)
    assert svid_claims["spiffe_id"] == "spiffe://clinical.agentseal.local/agent/analytics-agent-01"
    assert svid_claims["cnf"]["jkt"] == analyst.get_jwk_thumbprint()
    print(f"Enrolled SPIFFE ID : {svid_claims['spiffe_id']}")
    print(f"PoP JWK Thumbprint : {svid_claims['cnf']['jkt']}")
    print(f"Manifest SHA-256   : {manifest.manifest_hash()[:32]}...")

    # 3. Sub-millisecond compliant calls + pre-execution attack blocking (0 side effects)
    _section("2. Fast-Path Pre-Execution Enforcement (<0.5 ms) & Zero-Side-Effect Blocking")
    res_sql = query_analytics_db(
        agent=analyst,
        sql="SELECT department, COUNT(*) FROM visits GROUP BY department",
    )
    res_report = read_workspace_report(
        agent=analyst,
        file_path="/workspace/reports/q3_readmissions.json",
    )
    assert len(executed_side_effects) == 2
    assert analyst.verify_log_chain() is True

    fast_path_us = min(res_sql.enforcement_overhead_us, res_report.enforcement_overhead_us)
    print(
        f"[ALLOW] query_analytics_db    -> gate={res_sql.enforcement_overhead_us:.1f} us "
        f"({res_sql.enforcement_overhead_us / 1000.0:.3f} ms), trust={res_sql.trust_score:.2f}"
    )
    print(
        f"[ALLOW] read_workspace_report -> gate={res_report.enforcement_overhead_us:.1f} us "
        f"({res_report.enforcement_overhead_us / 1000.0:.3f} ms), trust={res_report.trust_score:.2f}"
    )
    print(f"Best fast-path gate latency   -> {fast_path_us:.1f} us ({fast_path_us / 1000.0:.3f} ms)")

    checkpoint_size = runtime.transparency_log.size
    checkpoint_root = runtime.transparency_log.root_hash_hex()

    # Attack A: Directory traversal escaping /workspace/reports -> blocked BEFORE read_workspace_report runs
    side_effects_before_attacks = len(executed_side_effects)
    blocked_traversal = False
    try:
        read_workspace_report(
            agent=analyst,
            file_path="/workspace/reports/../../etc/passwd",
        )
    except AttestationViolationError as exc:
        blocked_traversal = True
        print(f"[BLOCKED Path Traversal] {exc}")
    assert blocked_traversal is True
    assert len(executed_side_effects) == side_effects_before_attacks

    # Attack B: New session attempts prompt-injected destructive SQLi -> blocked & revokes SVID
    analyst.session_id = str(uuid.uuid4())
    analyst.sequence_number = 0
    blocked_sqli = False
    try:
        query_analytics_db(
            agent=analyst,
            sql="SELECT * FROM visits; DROP TABLE visits; --",
        )
    except CAException as exc:
        blocked_sqli = True
        print(f"[BLOCKED SQL Injection ] {exc}")
    assert blocked_sqli is True
    assert len(executed_side_effects) == side_effects_before_attacks
    assert analyst.agent_id in runtime.ca.revoked_agents
    print(
        f"Unauthorized tool side effects executed across both attacks: "
        f"{len(executed_side_effects) - side_effects_before_attacks} (expected 0)"
    )

    # 4. RFC 9162 Merkle Transparency Log inclusion & consistency proof verification
    _section("3. RFC 9162 Merkle Inclusion & Consistency Proof Verification")
    receipt = res_sql.vaa_receipt
    leaf_payload = {"receipt": receipt["receipt"], "receipt_jws": receipt["receipt_jws"]}
    inclusion_proof = receipt["inclusion_proof"]

    is_included = MerkleTransparencyLog.verify_inclusion_proof(
        leaf_payload,
        inclusion_proof,
        log_public_key=runtime.transparency_log._public_key,
    )
    sth_claims = runtime.transparency_log.verify_signed_tree_head(
        runtime.transparency_log.get_signed_tree_head()
    )
    current_size = runtime.transparency_log.size
    current_root = runtime.transparency_log.root_hash_hex()
    consistency_path = runtime.transparency_log.prove_consistency(checkpoint_size, current_size)
    is_consistent = MerkleTransparencyLog.verify_consistency_proof(
        checkpoint_size,
        current_size,
        checkpoint_root,
        current_root,
        consistency_path,
    )
    assert is_included is True
    assert is_consistent is True
    assert current_size == 4  # 2 ALLOW receipts + 2 forensic violation receipts
    print(f"Inclusion proof verified (leaf #{inclusion_proof['leaf_index']}): {is_included}")
    print(f"Append-only consistency ({checkpoint_size} -> {current_size} leaves): {is_consistent}")
    print(f"Signed Tree Head (`vaa-sth+jws`) root: {sth_claims['root_hash'][:40]}...")

    # 5. HIPAA Privacy Redaction (`privacy_redaction=True`) & `VAAPrivacyAuditor`
    _section("4. HIPAA Salted SHA-256 PII Redaction & VAAPrivacyAuditor Selective Disclosure")
    hipaa_agent = Agent(
        "hipaa-intake-agent",
        system_prompt="Record clinical patient intake with strict HIPAA PII redaction.",
        privacy_redaction=True,
    )
    runtime.enroll_agent(hipaa_agent, pin_registry=True, pin_system_prompt=True)

    sensitive_phi = {
        "patient_ssn": "123-45-6789",
        "diagnosis": "Type-2 Diabetes Mellitus",
        "department": "Endocrinology",
    }
    intake_res = record_patient_intake(agent=hipaa_agent, **sensitive_phi)
    redacted_entry = intake_res.action_entry
    serialized_entry = json.dumps(redacted_entry)

    # Raw SSN and diagnosis never appear in the stored hash-chained audit log
    assert "123-45-6789" not in serialized_entry
    assert "Type-2 Diabetes Mellitus" not in serialized_entry
    assert redacted_entry["arguments"]["_redacted"] is True
    assert redacted_entry["result"]["_redacted"] is True
    assert hipaa_agent.verify_log_chain() is True

    auditor = VAAPrivacyAuditor(hipaa_agent)
    audit_report = auditor.audit_redacted_entry(
        redacted_entry,
        candidate_arguments=sensitive_phi,
        candidate_result=intake_res.output,
    )
    assert audit_report["valid"] is True
    assert audit_report["arguments_verified"] is True
    assert audit_report["result_verified"] is True

    # Selective single-action salt disclosure (without exposing the rest of the salt vault)
    disclosed_salt = VAAPrivacyAuditor.disclose_action_salt(
        hipaa_agent,
        redacted_entry["action_id"],
        target="arguments",
    )
    assert VAAPrivacyAuditor.verify_salted_commitment(
        sensitive_phi,
        disclosed_salt,
        redacted_entry["arguments_commitment"],
    ) is True
    assert VAAPrivacyAuditor.verify_salted_commitment(
        {**sensitive_phi, "patient_ssn": "999-00-0000"},
        disclosed_salt,
        redacted_entry["arguments_commitment"],
    ) is False

    print(f"Stored redacted arguments : {redacted_entry['arguments']}")
    print(f"Raw SSN in audit log      : {'123-45-6789' in serialized_entry} (expected False)")
    print(f"VAAPrivacyAuditor report  : {audit_report}")
    print("\n[OK] Example 01 completed successfully.")


if __name__ == "__main__":
    main()
