# Contributing to AgentSeal

Thank you for contributing to **AgentSeal**, the open-source reference implementation of **Verifiable Agent Attestation (VAA v1.0)**.

AgentSeal provides cryptographic Non-Human Identity (`vaa+jwt`), pre-execution behavioral policy enforcement, Model Context Protocol (MCP) rug-pull defense, and RFC 9162 Merkle transparency logging for autonomous AI workloads. Because downstream users rely on AgentSeal as a security boundary, contributions are held to strict cryptographic determinism, minimal-dependency, and test-coverage standards.

---

## 1. Repository Architecture Overview

| Module / Path | Responsibility |
| :--- | :--- |
| `agentseal/canonical.py` | RFC 8785 JSON Canonicalization Scheme (JCS), RFC 8037 `EdDSA` (`Ed25519`) OKP JWKs, RFC 7638 `jkt` thumbprints, compact JWS signing/verification, and salted SHA-256 commitments. |
| `agentseal/ca.py` | VAA v1.0 Certification Authority (`CertificationAuthority`), Proof-of-Possession enrollment (`vaa-enroll-v1`), dual-PoP key rotation (`vaa-rotate-v1`), `vaa+jwt` issuance, and signed CRLs (`vaa-crl+jws`). |
| `agentseal/agent.py` | Autonomous workload client (`Agent`), pre-execution `ActionIntent` signing, hash-chained audit logs, privacy redaction, and `vaa-challenge+jws` responses. |
| `agentseal/attestation.py` | Pre-execution Policy Enforcement Point (`BehavioralAttestationEngine`), `BehavioralManifest`, Tier-1 `StructuralRiskClassifier`, fail-closed Tier-2 `GeminiRiskClassifier`, per-agent trust state machine, and `vaa-receipt+jws` receipts. |
| `agentseal/runtime.py` | High-level Python SDK runtime (`SealedAgentRuntime`, `@runtime.seal_tool`) gating tool execution prior to side effects. |
| `agentseal/transparency.py` | Append-only RFC 9162 binary `MerkleTransparencyLog`, Signed Tree Heads (`vaa-sth+jws`), $O(\log N)$ inclusion proofs, and consistency proofs. |
| `agentseal/mcp_gateway.py` | Model Context Protocol JSON-RPC 2.0 proxy (`MCPAttestationGateway`, `MCPSealedClient`) implementing `urn:ietf:params:vaa:mcp-attestation:1.0`. |
| `agentseal/server.py` | Out-of-process stdlib HTTP attestation server (`VAAHttpServer`) and remote client SDK (`RemoteAttestationClient`, `RemoteSealedRuntime`). |
| `agentseal/delegation.py` | Signed A2A `AgentCard` (`vaa-agent-card+jws`) and multi-hop scope-attenuated delegation chains (`DelegationToken`, `DelegationChainVerifier`, `DelegatedExecutionGate`). |
| `agentseal/integrations.py` | Framework tool guard (`VAAToolGuard`), OpenTelemetry exporter (`VAAOpenTelemetryExporter`), and HIPAA/GDPR salted commitment auditor (`VAAPrivacyAuditor`). |
| `agentseal/cli.py` | Command-line toolkit (`python -m agentseal`: `keygen`, `hash-manifest`, `verify-vectors`, `inspect-log`, `demo`). |
| `benchmarks/` | 120-scenario multi-domain security & RFC 9162 scaling benchmark (`agent_security_bench.py`, `latest_results.json`). |
| `spec/` | Normative VAA v1.0 specification (`VAA-SPEC-v1.0.md`), IETF Internet-Draft (`draft-nandhakumar-wimse-vaa-00.md`), MCP SEP (`MCP-SEP-vaa-attestation.md`), and cross-language test vectors (`test_vectors.json`). |

---

## 2. Development Setup

AgentSeal targets **Python 3.10+** (`3.10`, `3.11`, `3.12`, `3.13`) and intentionally maintains a minimal runtime footprint (`cryptography>=41.0.0` only; stdlib HTTP/JSON for network and Gemini REST `v1beta` calls).

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

---

## 3. Running Conformance Vectors, Tests & CLI Checks

Every pull request must pass the full pytest suite and cross-language VAA v1.0 test vectors without warnings or network-mocked shortcuts:

```bash
# 1. Verify cross-language cryptographic conformance vectors (RFC 8785, RFC 7638, Ed25519, RFC 9162)
python -m agentseal verify-vectors

# 2. Run end-to-end CLI self-check
python -m agentseal demo

# 3. Execute the complete unit, adversarial, MCP, and conformance test suite
pytest -v
```

---

## 4. Coding & Cryptographic Guidelines

1. **Zero Wire-Format Drift:** Any change to JWS `typ` headers (`vaa+jwt`, `vaa-intent+jws`, `vaa-receipt+jws`, `vaa-sth+jws`, `vaa-crl+jws`, `vaa-challenge+jws`), claim names, or canonical serialization MUST keep `spec/VAA-SPEC-v1.0.md`, `spec/draft-nandhakumar-wimse-vaa-00.md`, `spec/MCP-SEP-vaa-attestation.md`, and `spec/test_vectors.json` 100% synchronized.
2. **Pre-Execution Invariant:** Never execute an underlying tool callable before `BehavioralAttestationEngine.enforce_pre_execution` returns an `ALLOW` receipt. Tests for new enforcement surfaces must assert **zero tool side effects** on denied actions.
3. **Fail-Closed Semantics:** Any external policy or LLM semantic classifier integration MUST default to `fail_mode="closed"`—never mask network or API errors with synthetic/hardcoded low risk scores.
4. **Zero New Runtime Dependencies:** Do not add heavy web frameworks or third-party HTTP/LLM SDKs to `[project.dependencies]` in `pyproject.toml` without maintainer approval.
5. **Secret & PII Hygiene:** Never commit `.env` files, API keys, private `*.pem` keys, or unredacted customer logs.

---

## 5. Reporting Security Vulnerabilities

**Do not open public GitHub issues for suspected cryptographic, canonicalization, or policy-bypass vulnerabilities.** Please follow the private disclosure process documented in [SECURITY.md](SECURITY.md).

---

## 6. Developer Certificate of Origin (DCO) & License

By submitting a contribution to this repository, you certify under the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/) that you have the right to submit the work (`git commit -s` adds a `Signed-off-by:` trailer) and agree that your contribution is licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE)).
