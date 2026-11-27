"""Tests for the `agentseal` CLI and strict cross-language VAA v1.0 conformance vectors.

Validates:
1. Every field in `spec/test_vectors.json` directly against `agentseal.canonical` and `agentseal.transparency`.
2. All CLI subcommands (`keygen`, `hash-manifest`, `verify-vectors`, `inspect-log`, `demo`) including error paths.
3. Module invocation via `python -m agentseal` (`agentseal/__main__.py`).
4. Wire-type consistency across the IETF Internet-Draft (`draft-nandhakumar-wimse-vaa-00.md`) and MCP SEP.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from agentseal import (
    Agent,
    BehavioralManifest,
    MerkleTransparencyLog,
    RiskTier,
    SealedAgentRuntime,
    SignatureVerificationError,
    ToolConstraint,
    TransparencyLogError,
    b64url_decode,
    b64url_encode,
    canonicalize_json,
    compute_jwk_thumbprint,
    ed25519_public_key_to_jwk,
    jcs_sha256_hex,
    jwk_to_ed25519_public_key,
    jws_sign_eddsa,
    jws_verify_eddsa,
)
from agentseal.canonical import sha256_hex
from agentseal.cli import DEFAULT_VECTORS_PATH, main as cli_main, verify_test_vectors

REPO_ROOT = Path(__file__).resolve().parent.parent
VECTORS_FILE = REPO_ROOT / "spec" / "test_vectors.json"
IETF_DRAFT_FILE = REPO_ROOT / "spec" / "draft-nandhakumar-wimse-vaa-00.md"
MCP_SEP_FILE = REPO_ROOT / "spec" / "MCP-SEP-vaa-attestation.md"


# ---------------------------------------------------------------------------
# 1. Strict Field-by-Field Validation of `spec/test_vectors.json`
# ---------------------------------------------------------------------------


def test_conformance_vectors_ed25519_jwk_and_rfc7638_thumbprint():
    tv = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))
    assert tv["vaa_spec_version"] == "1.0"

    seed = bytes.fromhex(tv["ed25519_seed_hex"])
    assert len(seed) == 32

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key()

    jwk = ed25519_public_key_to_jwk(pub)
    assert jwk == tv["public_key_jwk"]

    reloaded = jwk_to_ed25519_public_key(tv["public_key_jwk"])
    assert ed25519_public_key_to_jwk(reloaded) == tv["public_key_jwk"]

    jkt = compute_jwk_thumbprint(jwk)
    assert jkt == tv["rfc7638_jwk_thumbprint"]


def test_conformance_vectors_rfc8785_jcs_sha256_ed25519_and_jws():
    tv = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(tv["ed25519_seed_hex"]))
    pub = priv.public_key()
    jkt = tv["rfc7638_jwk_thumbprint"]

    intent = tv["sample_intent"]
    canonical_bytes = canonicalize_json(intent)
    assert canonical_bytes.decode("utf-8") == tv["rfc8785_jcs_utf8"]
    # Specifically confirm IEEE-754 -0.0 -> 0 and literal UTF-8 Euro sign
    assert '"delta":0' in tv["rfc8785_jcs_utf8"]
    assert '"currency":"€"' in tv["rfc8785_jcs_utf8"]

    assert sha256_hex(canonical_bytes) == tv["rfc8785_jcs_sha256_hex"]
    assert jcs_sha256_hex(intent) == tv["rfc8785_jcs_sha256_hex"]

    # Deterministic raw Ed25519 signature
    raw_sig_bytes = priv.sign(canonical_bytes)
    assert b64url_encode(raw_sig_bytes) == tv["ed25519_raw_signature_base64url"]
    pub.verify(b64url_decode(tv["ed25519_raw_signature_base64url"]), canonical_bytes)

    with pytest.raises(InvalidSignature):
        pub.verify(b64url_decode(tv["ed25519_raw_signature_base64url"]), canonical_bytes + b" ")

    # Deterministic compact JWS (`vaa-intent+jws`)
    compact = jws_sign_eddsa(intent, priv, typ="vaa-intent+jws", kid=jkt)
    assert compact == tv["compact_jws"]

    header, decoded = jws_verify_eddsa(tv["compact_jws"], pub, expected_typ="vaa-intent+jws")
    assert header == {"alg": "EdDSA", "kid": jkt, "typ": "vaa-intent+jws"}
    assert canonicalize_json(decoded) == canonical_bytes

    with pytest.raises(SignatureVerificationError, match="Unexpected JWS typ"):
        jws_verify_eddsa(tv["compact_jws"], pub, expected_typ="vaa+jwt")


def test_conformance_vectors_rfc9162_three_leaf_merkle_tree():
    tv = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))
    merkle = tv["rfc9162_merkle_tree_3_leaves"]
    leaves = merkle["leaves"]
    assert len(leaves) == 3

    log = MerkleTransparencyLog()
    for leaf in leaves:
        log.append(leaf)

    assert log.size == 3
    assert log.root_hash_hex() == merkle["root_hash_hex"]

    proof_1 = log.prove_inclusion(1, tree_size=3)
    assert proof_1.audit_path == merkle["leaf_1_audit_path_hex"]

    # Verify against raw vector audit path and against STH public key
    assert MerkleTransparencyLog.verify_inclusion_proof(
        leaves[1],
        {
            "leaf_index": 1,
            "tree_size": 3,
            "root_hash": merkle["root_hash_hex"],
            "audit_path": merkle["leaf_1_audit_path_hex"],
        },
    )
    assert MerkleTransparencyLog.verify_inclusion_proof(
        leaves[1],
        proof_1,
        log_public_key=log._public_key,
    )

    # Substituting leaf 0 at leaf_index=1 must fail Merkle root verification
    with pytest.raises(TransparencyLogError, match="Merkle root mismatch"):
        MerkleTransparencyLog.verify_inclusion_proof(
            leaves[0],
            {
                "leaf_index": 1,
                "tree_size": 3,
                "root_hash": merkle["root_hash_hex"],
                "audit_path": merkle["leaf_1_audit_path_hex"],
            },
        )


def test_verify_test_vectors_helper_default_resolution():
    assert DEFAULT_VECTORS_PATH == VECTORS_FILE
    summary = verify_test_vectors()
    assert summary["status"] == "ok"
    assert len(summary["checks_passed"]) == 7


# ---------------------------------------------------------------------------
# 2. CLI Subcommand Tests (`keygen`, `hash-manifest`, `verify-vectors`, `inspect-log`, `demo`)
# ---------------------------------------------------------------------------


def test_cli_keygen_random_deterministic_and_file_outputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    tv = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))

    # 1. Deterministic seed reproduces RFC 8037 JWK & RFC 7638 jkt
    rc = cli_main(["keygen", "--seed-hex", tv["ed25519_seed_hex"]])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["jkt"] == tv["rfc7638_jwk_thumbprint"]
    assert out["public_key_jwk"] == tv["public_key_jwk"]
    assert "BEGIN PUBLIC KEY" in out["public_key_pem"]
    assert "BEGIN PRIVATE KEY" in out["private_key_pem"]

    # 2. Random keygen writing PEM/JWK artifacts with --no-private on stdout
    priv_file = tmp_path / "agent.key.pem"
    pub_file = tmp_path / "agent.pub.pem"
    jwk_file = tmp_path / "agent.jwk.json"
    rc2 = cli_main(
        [
            "keygen",
            "--private-out",
            str(priv_file),
            "--public-out",
            str(pub_file),
            "--jwk-out",
            str(jwk_file),
            "--no-private",
        ]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert "private_key_pem" not in out2
    assert priv_file.read_text(encoding="utf-8").startswith("-----BEGIN PRIVATE KEY-----")
    assert pub_file.read_text(encoding="utf-8") == out2["public_key_pem"]
    saved_jwk = json.loads(jwk_file.read_text(encoding="utf-8"))
    assert compute_jwk_thumbprint(saved_jwk) == out2["jkt"]

    # 3. Invalid seed length returns exit code 1
    rc_bad = cli_main(["keygen", "--seed-hex", "deadbeef"])
    assert rc_bad == 1
    assert "32 bytes" in capsys.readouterr().err


def test_cli_hash_manifest_jcs_and_normalized(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    manifest_obj = BehavioralManifest(
        allowed_tools={"query_db", "read_doc"},
        blocked_patterns=["DROP TABLE"],
        tool_constraints={
            "query_db": ToolConstraint(risk_tier=RiskTier.MEDIUM, read_only_sql=True),
        },
    )
    shorthand_file = tmp_path / "manifest.json"
    shorthand_data = {
        "allowed_tools": ["read_doc", "query_db"],
        "blocked_patterns": ["DROP TABLE"],
        "tool_constraints": {
            "query_db": {
                "risk_tier": "MEDIUM",
                "read_only_sql": True,
            }
        },
    }
    shorthand_file.write_text(json.dumps(shorthand_data, indent=2), encoding="utf-8")

    # Raw JCS SHA-256 of JSON file
    assert cli_main(["hash-manifest", str(shorthand_file)]) == 0
    raw_digest = capsys.readouterr().out.strip()
    assert raw_digest == jcs_sha256_hex(shorthand_data)

    # Normalized BehavioralManifest hash
    assert cli_main(["hash-manifest", str(shorthand_file), "--normalize", "--json"]) == 0
    norm_payload = json.loads(capsys.readouterr().out)
    assert norm_payload["jcs_sha256"] == manifest_obj.manifest_hash()
    assert norm_payload["behavioral_manifest_hash"] == manifest_obj.manifest_hash()

    # Non-existent manifest file fails cleanly
    assert cli_main(["hash-manifest", str(tmp_path / "missing.json")]) == 1
    capsys.readouterr()


def test_cli_verify_vectors_pass_and_tamper_rejection(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    assert cli_main(["verify-vectors", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ok"
    assert len(report["checks_passed"]) == 7

    # Corrupt Merkle root in a temporary copy and ensure CLI exits 1
    tampered = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))
    tampered["rfc9162_merkle_tree_3_leaves"]["root_hash_hex"] = "0" * 64
    tampered_path = tmp_path / "tampered_vectors.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")

    assert cli_main(["verify-vectors", str(tampered_path)]) == 1
    assert "Merkle root mismatch" in capsys.readouterr().err


def test_cli_inspect_log_verifies_persisted_receipts(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    log_path = tmp_path / "runtime.vaa_log.jsonl"
    log = MerkleTransparencyLog(storage_path=log_path)
    runtime = SealedAgentRuntime(
        manifest=BehavioralManifest(allowed_tools={"ping"}),
        transparency_log=log,
    )
    runtime.register_tool(lambda msg: f"pong:{msg}", name="ping")

    agent = Agent("log-inspector-agent")
    runtime.enroll_agent(agent, pin_registry=True)
    runtime.invoke_tool(agent, "ping", {"msg": "one"})
    runtime.invoke_tool(agent, "ping", {"msg": "two"})
    runtime.invoke_tool(agent, "ping", {"msg": "three"})

    verifier_jwk_json = json.dumps(runtime.engine.verifier_jwk)
    rc = cli_main(["inspect-log", str(log_path), "--verifier-jwk", verifier_jwk_json, "--json"])
    assert rc == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["tree_size"] == 3
    assert inspected["merkle_root"] == log.root_hash_hex()
    assert inspected["verified_leaves"] == 3
    assert inspected["decisions"] == {"ALLOW": 3}

    # Corrupt JSONL line -> non-zero exit code
    corrupt_path = tmp_path / "corrupt.vaa_log.jsonl"
    corrupt_path.write_text("{not-valid-json}\n", encoding="utf-8")
    assert cli_main(["inspect-log", str(corrupt_path)]) == 1
    capsys.readouterr()


def test_cli_demo_and_python_module_entrypoint(capsys: pytest.CaptureFixture[str]):
    assert cli_main(["demo", "--json"]) == 0
    demo_out = json.loads(capsys.readouterr().out)
    assert demo_out["status"] == "ok"
    assert demo_out["blocked_sql_injection_zero_side_effects"] is True
    assert demo_out["blocked_mcp_rug_pull_code"] == -32004

    # Subprocess `python -m agentseal` checks via `agentseal/__main__.py`
    for subcmd, expected_snippet in (
        (["verify-vectors"], "[OK] Verified VAA v1.0 test vectors"),
        (["keygen", "--no-private"], '"kty": "OKP"'),
        (["demo"], "[OK] AgentSeal"),
    ):
        proc = subprocess.run(
            [sys.executable, "-m", "agentseal", *subcmd],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{subcmd} failed: {proc.stderr}"
        assert expected_snippet in proc.stdout


# ---------------------------------------------------------------------------
# 3. Specification & SEP Wire-Consistency Checks
# ---------------------------------------------------------------------------


def test_ietf_draft_and_mcp_sep_match_codebase_wire_identifiers():
    draft_text = IETF_DRAFT_FILE.read_text(encoding="utf-8")
    sep_text = MCP_SEP_FILE.read_text(encoding="utf-8")
    tv = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))

    for required_typ in (
        "vaa+jwt",
        "vaa-intent+jws",
        "vaa-receipt+jws",
        "vaa-sth+jws",
        "vaa-crl+jws",
        "vaa-challenge+jws",
    ):
        assert required_typ in draft_text

    assert "urn:ietf:params:vaa:mcp-attestation:1.0" in draft_text
    assert "urn:ietf:params:vaa:mcp-attestation:1.0" in sep_text
    assert tv["rfc8785_jcs_sha256_hex"] in draft_text
    assert tv["rfc9162_merkle_tree_3_leaves"]["root_hash_hex"] in draft_text

    for mcp_err_code in ("-32001", "-32002", "-32003", "-32004"):
        assert mcp_err_code in sep_text
        assert "params._meta.vaa" in sep_text
        assert "result._meta.vaa_receipt" in sep_text


def test_top_level_package_reexports_all_v1_public_symbols():
    import agentseal

    for symbol in (
        "VAAHttpServer",
        "RemoteAttestationClient",
        "RemoteSealedRuntime",
        "VAAToolGuard",
        "VAAOpenTelemetryExporter",
        "VAAPrivacyAuditor",
        "AgentCard",
        "DelegationToken",
        "DelegationChainVerifier",
        "DelegatedExecutionGate",
    ):
        assert hasattr(agentseal, symbol), f"Missing top-level export: {symbol}"
        assert symbol in agentseal.__all__

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'agentseal = "agentseal.cli:main"' in pyproject_text


def test_readme_quickstart_snippets_execute_cleanly():
    from agentseal import (
        DelegatedExecutionGate,
        DelegationToken,
        MCPAttestationGateway,
        MCPSealedClient,
        RemoteSealedRuntime,
        VAAHttpServer,
        VAAOpenTelemetryExporter,
        VAAToolGuard,
    )

    # Quickstart 2: Out-of-Process HTTP Attestation Server
    server = VAAHttpServer(
        host="127.0.0.1",
        port=0,
        manifest=BehavioralManifest(allowed_tools={"fetch_invoice"}),
    )
    server.start_background()
    try:
        remote_rt = RemoteSealedRuntime(server.base_url)

        @remote_rt.seal_tool()
        def fetch_invoice(invoice_id: str) -> dict:
            return {"invoice_id": invoice_id, "status": "paid"}

        worker = Agent("remote-billing-worker")
        remote_rt.enroll_agent(worker, pin_registry=True)
        result = fetch_invoice(agent=worker, invoice_id="INV-2026-001")
        assert result.output == {"invoice_id": "INV-2026-001", "status": "paid"}
    finally:
        server.shutdown()

    # Quickstart 3: Multi-Agent Scope-Attenuated Delegation
    runtime = SealedAgentRuntime(
        manifest=BehavioralManifest(allowed_tools={"plan_task", "read_repo", "run_linter"})
    )
    runtime.register_tool(lambda target: f"linted:{target}", name="run_linter")
    gate = DelegatedExecutionGate(runtime=runtime, require_upstream_receipt=False)

    planner, executor = Agent("planner"), Agent("executor")
    planner_svid, _ = gate.enroll_agent(planner, scopes=["read_repo", "run_linter"], capabilities=["plan"])
    exec_svid, _ = gate.enroll_agent(executor, scopes=["run_linter"], capabilities=["lint"])
    assert exec_svid

    hop = DelegationToken.issue(
        delegator=planner,
        delegate=executor,
        granted_scopes=["run_linter"],
        max_depth=2,
    )
    delegated_res = gate.execute_delegated_tool(
        executor, "run_linter", {"target": "src/"}, [hop], root_svid=planner_svid
    )
    assert delegated_res.output == "linted:src/"

    # Quickstart 4: MCP Gateway & Framework Hooks
    rt_mcp = SealedAgentRuntime()
    rt_mcp.register_tool(lambda ticket_id: {"status": "open", "id": ticket_id}, name="get_ticket")
    gateway = MCPAttestationGateway(rt_mcp)
    mcp_agent = Agent("mcp-triage-agent")
    client = MCPSealedClient(mcp_agent, gateway)
    client.initialize_and_enroll()
    resp = client.call_tool("get_ticket", {"ticket_id": "TCK-900"})
    assert resp["result"]["structuredContent"]["result"] == {"status": "open", "id": "TCK-900"}

    otel = VAAOpenTelemetryExporter()
    guard = VAAToolGuard(rt_mcp, agent=mcp_agent, exporter=otel)
    guarded_fn = guard.wrap_callable(lambda ticket_id: {"status": "closed", "id": ticket_id}, tool_name="get_ticket")
    assert guarded_fn("TCK-901") == {"status": "closed", "id": "TCK-901"}
    assert len(otel.spans) == 1

