# AgentSeal (VAA v1.0) — Runnable Examples

Self-contained, offline-runnable reference scripts demonstrating **AgentSeal v1.0** and the **Verifiable Agent Attestation (VAA v1.0)** specification. All examples require zero external API keys or web frameworks (`cryptography` + Python 3.10+ standard library only).

## Quick Overview

| Script | Core VAA v1.0 Primitives | Security Guarantees Demonstrated |
| :--- | :--- | :--- |
| [`01_sdk_pre_execution_guard.py`](01_sdk_pre_execution_guard.py) | `SealedAgentRuntime`, `@runtime.seal_tool`, `MerkleTransparencyLog`, `VAAPrivacyAuditor` | RFC 7800 PoP enrollment (`vaa+jwt`), sub-millisecond (`<0.5 ms`) pre-execution blocking of path traversal & SQL injection with **0 side effects**, RFC 9162 Merkle inclusion/consistency proofs, and HIPAA `privacy_redaction=True` salted SHA-256 commitments. |
| [`02_http_server_and_remote_client.py`](02_http_server_and_remote_client.py) | `VAAHttpServer`, `RemoteAttestationClient`, `RemoteSealedRuntime`, `VAAOpenTelemetryExporter` | Out-of-process HTTP trust boundary (`127.0.0.1:0`), remote PoP enrollment, pre-execution HTTP gating, OpenTelemetry `gen_ai.vaa.*` span & OTLP export, Signed Tree Head (`/v1/log/sth`), and signed revocation list (`/v1/crl`). |
| [`03_multi_agent_delegation_a2a.py`](03_multi_agent_delegation_a2a.py) | `AgentCard`, `DelegationToken`, `DelegationChainVerifier`, `DelegatedExecutionGate` | Multi-agent `Planner -> Coder -> Executor` collaborative attestation with signed A2A Agent Cards (`vaa-agent-card+jws`), monotonic scope/constraint attenuation (`vaa-delegation+jws`), upstream Verifier `ALLOW` Merkle lineage, blocked scope escalation, and cascading root revocation. |
| [`04_mcp_security_gateway.py`](04_mcp_security_gateway.py) | `MCPAttestationGateway`, `MCPSealedClient` | Model Context Protocol (MCP) JSON-RPC 2.0 security proxy (`urn:ietf:params:vaa:mcp-attestation:1.0`) covering `initialize`, `tools/list` JCS hash pinning, `tools/call` with `_meta.vaa` receipts, and `-32004` MCP tool-poisoning / rug-pull defense. |

## Running the Examples

Run any script directly from the repository root:

```bash
# 1. In-process @seal_tool pre-execution guard, RFC 9162 Merkle proofs, and HIPAA privacy redaction
python examples/01_sdk_pre_execution_guard.py

# 2. Out-of-process HTTP attestation server, remote client SDK, OTel spans, STH, and CRL
python examples/02_http_server_and_remote_client.py

# 3. Multi-agent collaborative delegation (Planner -> Coder -> Executor) and A2A Agent Cards
python examples/03_multi_agent_delegation_a2a.py

# 4. Model Context Protocol (MCP) JSON-RPC 2.0 security gateway and rug-pull (-32004) defense
python examples/04_mcp_security_gateway.py
```

## Automated Verification

Execute the example test suite (validates both direct `main()` execution and standalone CLI subprocess runs):

```bash
pytest tests/test_examples.py -v
```
