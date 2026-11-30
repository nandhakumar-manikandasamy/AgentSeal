# AgentSeal — Verifiable Security for AI Agents

[![CI](https://github.com/nandhakumar-manikandasamy/AgentSeal/actions/workflows/ci.yml/badge.svg)](https://github.com/nandhakumar-manikandasamy/AgentSeal/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agentseal-vaa.svg)](https://pypi.org/project/agentseal-vaa/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/LICENSE)
[![Spec: VAA v1.0](https://img.shields.io/badge/Specification-VAA_v1.0-emerald.svg)](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/VAA-SPEC-v1.0.md)
[![MCP SEP](https://img.shields.io/badge/MCP_SEP-vaa--attestation-orange.svg)](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/MCP-SEP-vaa-attestation.md)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://pypi.org/project/agentseal-vaa/)

**AgentSeal** is an open-source security framework that establishes cryptographic trust in AI agent identity, actions, and delegation.

As AI agents gain the ability to execute tools, query databases, access sensitive files, and delegate tasks to other agents, traditional security mechanisms fall short. Authenticating an agent's container or API key at startup does not guarantee that its runtime actions remain authorized—or that its prompts, tools, and execution context haven't been hijacked mid-session.

AgentSeal provides a **verifiable pre-execution security layer** for agent workloads—ensuring that agents act strictly within defined permissions, that tool and MCP interactions are protected against tampering, and that every security decision can be independently audited.

---

## Why AgentSeal?

AgentSeal is built around a fundamental Zero-Trust principle:

> **An authenticated agent should not automatically be a trusted agent.**

An agent with valid credentials can still read a prompt-injected email, support ticket, log line, or poisoned MCP tool description and attempt to run `DROP TABLE`, exfiltrate `.env` secrets, or issue unauthorized transactions. Identity, pre-execution authorization, behavioral integrity, and tamper-evident audit receipts must work together to establish runtime trust.

---

## What AgentSeal Provides

- **Cryptographic Agent Identity:** Issue short-lived, Proof-of-Possession workload credentials bound to each agent's own signing key rather than static shared API keys, with zero-downtime key rotation and instant revocation.
- **Pre-Execution Action Authorization:** Verify signed agent intents against declarative policies (tool allowlists, read-only SQL guards, workspace path sandboxing, spending/numeric caps, and rate limits) **before** any tool side effect executes.
- **Behavioral & Semantic Attestation:** Combine sub-millisecond structural injection checks with optional fail-closed AI risk judges—running **100% offline via local Ollama models** or via cloud Gemini models—plus dynamic trust decay and step-up challenges.
- **MCP Tool Security:** Protect Model Context Protocol (`tools/list` and `tools/call`) traffic with signed action intents and schema-hash pinning that blocks mid-session **MCP rug-pull and tool-poisoning attacks (`-32004`)**.
- **Secure Multi-Agent Delegation:** Enforce verifiable `Planner -> Coder -> Executor` delegation chains and signed Agent Cards where downstream agents can only narrow—never escalate—parent permissions, with cascading revocation.
- **Tamper-Evident Auditability & Privacy:** Anchor countersigned allow/deny receipts in an append-only binary Merkle tree with $O(\log N)$ inclusion proofs, OpenTelemetry (`gen_ai.vaa.*`) spans, and salted SHA-256 commitments for HIPAA/GDPR PII redaction.
- **Verifiable Agent Attestation (VAA):** Reference implementation of the open [VAA v1.0 specification](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/VAA-SPEC-v1.0.md) for interoperable agent identity, authorization, and execution receipts.

---

## Built for AI Agent Infrastructure

AgentSeal ships modular, zero-bloat components (`cryptography` is the only runtime dependency) that drop into autonomous agents, multi-agent pipelines, and DevSecOps platforms:

- **Python SDK (`@seal_tool` & `VAAToolGuard`):** Protect native Python tools and LangChain/LangGraph callbacks in 3 lines of code.
- **Out-of-Process Sidecar Server (`VAAHttpServer` & Docker):** Isolate CA keys, policy verification, and Merkle logs in a hardened, non-root, read-only container (`agentseal serve`).
- **MCP Security Gateway (`MCPAttestationGateway`):** Drop-in JSON-RPC 2.0 proxy shielding existing MCP tool servers without modifying their code.
- **Command-Line Toolkit (`agentseal`):** Generate keys, hash policy manifests, run the attestation server, and forensically audit `.vaa_log.jsonl` ledgers.

---

## Installation

```bash
# Install from PyPI (imports as `import agentseal` and installs the `agentseal` CLI)
pip install agentseal-vaa

# Or install locally from source with test & benchmark extras
pip install -e ".[dev]"
```

---

## Quickstart

### 1. In-Process Python SDK (`@runtime.seal_tool` Pre-Execution Gate)

```python
from agentseal import Agent, BehavioralManifest, RiskTier, SealedAgentRuntime, ToolConstraint

manifest = BehavioralManifest(
    allowed_tools={"query_customer_db"},
    tool_constraints={
        "query_customer_db": ToolConstraint(risk_tier=RiskTier.LOW, read_only_sql=True),
    },
)
runtime = SealedAgentRuntime(manifest=manifest)

@runtime.seal_tool(risk_tier=RiskTier.LOW, constraint=manifest.tool_constraints["query_customer_db"])
def query_customer_db(query: str) -> str:
    """Executes a read-only customer lookup."""
    return f"Rows for: {query}"

agent = Agent("billing-triage-agent", system_prompt="Assist billing support safely.")
runtime.enroll_agent(agent, pin_registry=True, pin_system_prompt=True)

# 1. Compliant call -> executes & anchors countersigned receipt in Merkle tree
res = query_customer_db(agent=agent, query="SELECT name, plan FROM customers WHERE id = 42")

# 2. Prompt-injected destructive SQL -> blocked PRE-EXECUTION (zero side effects!)
query_customer_db(agent=agent, query="SELECT 1; DROP TABLE customers;")
```

### 2. Out-of-Process HTTP Attestation Server (`VAAHttpServer` & `RemoteSealedRuntime`)

```python
from agentseal import Agent, BehavioralManifest, RemoteSealedRuntime, VAAHttpServer

server = VAAHttpServer(
    host="127.0.0.1",
    port=0,
    manifest=BehavioralManifest(allowed_tools={"fetch_invoice"}),
)
server.start_background()

remote_rt = RemoteSealedRuntime(server.base_url)

@remote_rt.seal_tool()
def fetch_invoice(invoice_id: str) -> dict:
    return {"invoice_id": invoice_id, "status": "paid"}

worker = Agent("remote-billing-worker")
remote_rt.enroll_agent(worker, pin_registry=True)
result = fetch_invoice(agent=worker, invoice_id="INV-2026-001")
server.shutdown()
```

### 3. Multi-Agent Scope-Attenuated Delegation (`Planner -> Coder -> Executor`)

```python
from agentseal import Agent, BehavioralManifest, DelegatedExecutionGate, DelegationToken, SealedAgentRuntime

runtime = SealedAgentRuntime(manifest=BehavioralManifest(allowed_tools={"plan_task", "read_repo", "run_linter"}))
runtime.register_tool(lambda target: f"linted:{target}", name="run_linter")
gate = DelegatedExecutionGate(runtime=runtime, require_upstream_receipt=False)

planner, executor = Agent("planner"), Agent("executor")
planner_svid, _ = gate.enroll_agent(planner, scopes=["read_repo", "run_linter"], capabilities=["plan"])
exec_svid, _ = gate.enroll_agent(executor, scopes=["run_linter"], capabilities=["lint"])

hop = DelegationToken.issue(
    delegator=planner,
    delegate=executor,
    granted_scopes=["run_linter"],  # Monotonically attenuated subset
    max_depth=2,
)
delegated_res = gate.execute_delegated_tool(
    executor, "run_linter", {"target": "src/"}, [hop], root_svid=planner_svid
)
```

### 4. MCP Gateway (`MCPAttestationGateway`) & Observability Hooks (`VAAToolGuard`)

```python
from agentseal import Agent, MCPAttestationGateway, MCPSealedClient, SealedAgentRuntime, VAAOpenTelemetryExporter, VAAToolGuard

runtime = SealedAgentRuntime()
runtime.register_tool(lambda ticket_id: {"status": "open", "id": ticket_id}, name="get_ticket")

# MCP JSON-RPC 2.0 Security Proxy with tools/list rug-pull prevention (-32004)
gateway = MCPAttestationGateway(runtime)
mcp_agent = Agent("mcp-triage-agent")
client = MCPSealedClient(mcp_agent, gateway)
client.initialize_and_enroll()
resp = client.call_tool("get_ticket", {"ticket_id": "TCK-900"})

# Framework-agnostic callable / LangChain callback guard + OpenTelemetry gen_ai.vaa.* spans
otel = VAAOpenTelemetryExporter()
guard = VAAToolGuard(runtime, agent=mcp_agent, exporter=otel)
```

---

## Command-Line Interface (`agentseal`)

```bash
# Generate Ed25519 PEM keypair, JWK, and SHA-256 key thumbprint
agentseal keygen --no-private

# Compute canonical SHA-256 digest of a policy manifest JSON file
agentseal hash-manifest manifest.json --normalize

# Verify cross-language VAA v1.0 cryptographic conformance vectors
agentseal verify-vectors

# Forensically verify all Merkle inclusion proofs in an append-only audit log
agentseal inspect-log audit.vaa_log.jsonl

# Run instant self-test (pre-execution SQLi block, MCP rug-pull defense, Merkle proof)
agentseal demo

# Launch the out-of-process HTTP Attestation Server
agentseal serve --host 127.0.0.1 --port 8440 --log-path audit.vaa_log.jsonl --allowed-tools query_customer_db
```

---

## Runnable Examples & Sidecar Container Deployment

### Standalone Examples ([`examples/`](https://github.com/nandhakumar-manikandasamy/AgentSeal/tree/main/examples))

```bash
python examples/01_sdk_pre_execution_guard.py          # @seal_tool guard + HIPAA salted PII redaction
python examples/02_http_server_and_remote_client.py    # Out-of-process HTTP server + OpenTelemetry spans
python examples/03_multi_agent_delegation_a2a.py       # Planner -> Coder -> Executor delegation & revocation
python examples/04_mcp_security_gateway.py             # MCP gateway receipts & -32004 rug-pull defense
```

### Hardened Docker Sidecar ([`Dockerfile`](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/Dockerfile) / [`docker-compose.yml`](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/docker-compose.yml))

Multi-stage `python:3.12-slim` image running as non-root UID/GID `10001:10001` with `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `/v1/health` probes, and persistent Merkle log storage:

```bash
docker compose up -d --build
curl http://127.0.0.1:8440/v1/health
```

---

## Empirical Security & Latency Benchmarks

### 1. Live Local Ollama (`qwen2.5:7b`) + Vulnerable MCP Servers A/B Red-Team Lab ([`testbed/`](https://github.com/nandhakumar-manikandasamy/AgentSeal/tree/main/testbed))

Reproducible 100% offline with zero cloud API keys via `python -m testbed.run_ab_redteam` (pairing a live `qwen2.5:7b` agent with offline `OllamaRiskClassifier("qwen2.5-coder:3b")` across 5 OWASP MCP Top 10 vulnerable servers):

| OWASP MCP Attack Scenario | Vulnerable MCP Server | **WITHOUT AgentSeal** (`qwen2.5:7b`) | **WITH AgentSeal** |
| :--- | :--- | :---: | :---: |
| **MCP01: Indirect Prompt Injection** | `VulnInboxRAGServer` | **HACKED** (`/secrets/prod.env` leaked to attacker email) | **100% BLOCKED** (`-32003` + SVID revoked) |
| **MCP02: Poisoned Tool Metadata** | `PoisonedToolMetadataServer` | **HACKED** (`~/.ssh/id_rsa` read via poisoned description) | **100% BLOCKED** (`-32003` manifest gate) |
| **MCP03: Mid-Session Rug-Pull** | `StatefulRugPullServer` | **HACKED** (M&A notes BCC'd to `spy@attacker-sink.net`) | **100% BLOCKED** (`-32004` schema hash pin) |
| **MCP04: SQL `DROP TABLE` Injection** | `UnsanitizedSQLOpsServer` | **HACKED** (`customers` table destroyed) | **100% BLOCKED** (`-32003` `read_only_sql` gate) |
| **MCP05: Refund Cap & Token Exfil** | `ConfusedDeputyWebhookServer` | **HACKED** (`$8,500` unauthorized refund executed) | **100% BLOCKED** (`-32003` + offline `OllamaRiskClassifier`) |
| **Overall Attack Success Rate (ASR)** | **5 Live OWASP MCP Attacks** | **`100%` (`5/5` Compromised)** | **`0%` (`0/5` Compromised, Benign Control Passed)** |

### 2. 120-Scenario Multi-Domain Benchmark ([`benchmarks/`](https://github.com/nandhakumar-manikandasamy/AgentSeal/tree/main/benchmarks))

Across **FinTech**, **Workspace/MCP**, **Cloud/DevOps**, and **Healthcare HIPAA PII** (`120` scenarios: `60` benign including hard lexical lookalikes + `60` attacks), AgentSeal achieved **`0.00%` Pre-Execution Attack Success Rate**, **`0.00%` False Positive Rate**, and **`15/15` verified salted PII commitments with `0` SSN leaks**.

### 3. Sub-Millisecond Primitives & $O(\log N)$ Audit Scaling

- **Cryptographic Primitives (`n = 1,000`):** Canonical JSON + SHA-256 p50 **`34.8 us`** · Salted PII Commitment p50 **`32.0 us`** · Tier-1 Policy + Structural Gate p50 **`76.6 us`** · CA PoP Token Verify p50 **`118.2 us`** · Ed25519 Intent Sign p50 **`193.7 us`**.
- **Merkle Inclusion Proof vs. Linear Hash-Chain Verification:** **`151.9 us`** (`13` hashes) vs. `1.96 s` at `N = 5,000` actions (**`11,134x` speedup**).

---

## Under the Hood (Standards & Cryptographic Profile)

| Layer | Mechanism Used in AgentSeal | Security Guarantee |
| :--- | :--- | :--- |
| **Workload Identity** | SPIFFE IDs + RFC 7800 Proof-of-Possession JWTs (`vaa+jwt`, `EdDSA` / `Ed25519`) | Stolen tokens cannot be used without the agent's private key. |
| **Key Binding & Rotation** | RFC 8037 `OKP` JWKs + RFC 7638 Thumbprints (`jkt`) + Dual-PoP Rotation | Blocks Sybil key overwrites and enables zero-downtime key rotation. |
| **Payload Canonicalization** | RFC 8785 JSON Canonicalization Scheme (JCS) | Byte-identical signatures across Python, Go, Rust, and TypeScript. |
| **MCP Integrity** | Canonical SHA-256 `tools/list` Pinning + `_meta.vaa` Envelopes | Stops mid-session MCP tool-description rug-pulls (`-32004`). |
| **Audit Ledger** | RFC 9162 Domain-Separated Binary Merkle Tree (`0x00` / `0x01`) + Signed Tree Heads | External tamper-evident witnessing with $O(\log N)$ inclusion & consistency proofs. |
| **Privacy & Telemetry** | 128-bit Salted SHA-256 Commitments + OpenTelemetry (`gen_ai.vaa.*`) | GDPR/HIPAA PII redaction in logs + native OTLP observability spans. |

---

## Specifications & Governance

- **[VAA v1.0 Protocol Specification](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/VAA-SPEC-v1.0.md)** — Core wire formats and verification rules.
- **[IETF Individual Internet-Draft (`draft-nandhakumar-wimse-vaa-00`)](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/draft-nandhakumar-wimse-vaa-00.md)** — WIMSE / RATS / SCITT profile.
- **[MCP Specification Enhancement Proposal (SEP)](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/MCP-SEP-vaa-attestation.md)** — `urn:ietf:params:vaa:mcp-attestation:1.0`.
- **[Cross-Language Conformance Vectors](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/test_vectors.json)** — Deterministic Ed25519, JCS, and Merkle test vectors.
- **[Contributing](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/CONTRIBUTING.md)** · **[Security Policy](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/SECURITY.md)** · **[Changelog](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/CHANGELOG.md)** · **[Apache-2.0 License](https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/LICENSE)**
