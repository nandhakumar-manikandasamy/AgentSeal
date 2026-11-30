# Changelog

All notable changes to **AgentSeal** and the **Verifiable Agent Attestation (VAA)** reference implementation are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.1.1] - 2026-11-30

### Changed

- Revised top-level PyPI and GitHub documentation (`README.md`, `pyproject.toml`, `setup.py`) for clearer developer & infrastructure positioning, and converted relative documentation links to canonical GitHub URLs so all links resolve cleanly on `pypi.org`.

---

## [1.1.0] - 2026-11-30

### Added

- **100% Offline Local Semantic Judge (`OllamaRiskClassifier` in `agentseal.attestation`):**
  - Zero-dependency local Tier-2 LLM risk classifier connecting to Ollama (`/api/tags` model auto-discovery + `/api/chat` structured JSON, `fail_mode="closed"`), enabling air-gapped semantic attestation with zero cloud API keys.
- **OWASP MCP Vulnerable Servers & Local LLM A/B Red-Team Testbed (`testbed/`):**
  - 5 intentionally vulnerable MCP JSON-RPC 2.0 servers (`VulnInboxRAGServer`, `PoisonedToolMetadataServer`, `StatefulRugPullServer`, `UnsanitizedSQLOpsServer`, `ConfusedDeputyWebhookServer`) plus `testbed/run_ab_redteam.py` demonstrating a `100%` (`5/5`) compromise rate on undefended `qwen2.5:7b` reduced to `0%` (`0/5`) behind AgentSeal (`tests/test_ollama_and_testbed.py`).
- **Out-of-Process Deployment, Runnable Examples & PyPI Publishing (`agentseal-vaa`):**
  - `agentseal serve` CLI command, hardened multi-stage non-root (`10001:10001`) `Dockerfile` + `docker-compose.yml` (`read_only: true`, `cap_drop: ["ALL"]`), 4 standalone runnable walkthroughs in `examples/`, and passwordless GitHub OIDC Trusted Publisher workflow (`.github/workflows/publish-pypi.yml`) publishing `agentseal-vaa` to PyPI.

### Changed

- Separated normative VAA v1.0 wire interoperability rules from non-normative reference trust-decay policy examples across `spec/VAA-SPEC-v1.0.md`, `spec/draft-nandhakumar-wimse-vaa-00.md`, and `spec/MCP-SEP-vaa-attestation.md`.

---

## [1.0.0] - 2026-11-23

### Added

- **RFC 8785 Canonicalization, JOSE & Privacy Primitives (`agentseal.canonical`):**
  - Full RFC 8785 JSON Canonicalization Scheme (JCS) serializer supporting IEEE-754 ECMAScript number formatting (`-0.0` normalization, `NaN`/`Infinity` rejection) and UTF-16 code-unit lexicographical key sorting.
  - RFC 8037 `OKP` (`Ed25519`) JWK import/export, RFC 7638 SHA-256 JWK thumbprints (`jkt`), compact `EdDSA` JWS signing/verification, and constant-time salted SHA-256 commitments (`sha256:<hex>`) for GDPR-friendly PII redaction.
- **Proof-of-Possession Certification Authority (`agentseal.ca`):**
  - `CertificationAuthority` issuing `EdDSA`-signed `vaa+jwt` workload SVIDs bound to SPIFFE IDs (`spiffe://<domain>/agent/<id>`) and RFC 7800 `cnf.jwk` / `cnf.jkt` claims.
  - Anti-spoofing Proof-of-Possession enrollment (`vaa-enroll-v1`), optional one-time bootstrap enrollment tickets, dual-signature key rotation (`vaa-rotate-v1`), real-time `agent_id`/`jti` revocation, and signed revocation lists (`vaa-crl+jws`).
- **Pre-Execution Behavioral Attestation & Sealed Runtime (`agentseal.agent`, `agentseal.attestation`, `agentseal.runtime`):**
  - `Agent` pre-execution `ActionIntent` signing (`vaa-intent+jws`), local hash-chained action logs, `system_prompt_hash` and `tool_registry_hash` pinning, privacy redaction, and `vaa-challenge+jws` step-up responses.
  - `BehavioralManifest` and `ToolConstraint` supporting tool allowlists, blocked patterns, POSIX path-prefix confinement, read-only SQL DDL/DML blocking, numeric bounds, and sliding-window per-minute rate limits.
  - Tier-1 sub-millisecond `StructuralRiskClassifier` (with URL, Unicode `NFKC`, and embedded Base64 smuggling normalization) paired with live fail-closed Tier-2 `GeminiRiskClassifier` (`v1beta` structured JSON).
  - Isolated per-agent continuous trust state machine (`AgentTrustState`) and Verifier-countersigned attestation receipts (`vaa-receipt+jws`) enforced strictly prior to tool execution via `SealedAgentRuntime` (`@runtime.seal_tool`).
- **RFC 9162 Append-Only Merkle Transparency Log (`agentseal.transparency`):**
  - Domain-separated (`0x00` leaf / `0x01` internal) SHA-256 binary `MerkleTransparencyLog` with independent witnessing keys, Signed Tree Heads (`vaa-sth+jws`), $O(\log N)$ Merkle inclusion proofs, append-only consistency proofs, and JSONL persistence.
- **Model Context Protocol (MCP) Security Gateway (`agentseal.mcp_gateway`):**
  - Drop-in JSON-RPC 2.0 proxy (`MCPAttestationGateway`, `MCPSealedClient`) advertising `urn:ietf:params:vaa:mcp-attestation:1.0`, enforcing `params._meta.vaa` Proof-of-Possession intents on `tools/call`, returning `result._meta.vaa_receipt`, and pinning `tools/list` JCS hashes at `initialize` to block MCP rug-pull attacks (`-32004`).
- **CLI Toolkit & Standards Specifications (`agentseal.cli`, `spec/`):**
  - `python -m agentseal` CLI supporting `keygen`, `hash-manifest`, `verify-vectors`, `inspect-log`, and `demo`.
  - Normative protocol specification (`spec/VAA-SPEC-v1.0.md`), IETF Individual Internet-Draft (`spec/draft-nandhakumar-wimse-vaa-00.md`), MCP Specification Enhancement Proposal (`spec/MCP-SEP-vaa-attestation.md`), and deterministic cross-language test vectors (`spec/test_vectors.json`).

### Security

- Eliminated non-verified hex signature acceptance by enforcing cryptographic `Ed25519` verification against `jwt.cnf.jwk` over RFC 8785 canonical bytes.
- Bound `jwt.sub == intent.agent_id` to prevent cross-agent confused-deputy signature substitution.
- Moved policy enforcement strictly pre-execution (`SealedAgentRuntime.invoke_tool` and `MCPAttestationGateway`), guaranteeing zero tool side effects when an action is denied.
- Added timestamp freshness bounds, `seen_action_ids` replay tracking, and monotonic per-session `sequence_number` enforcement.
- Isolated `AgentTrustState` per agent identity and replaced substring challenge checks with cryptographic `vaa-challenge+jws` nonce binding plus exact token matching.
