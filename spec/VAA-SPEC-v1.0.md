# Verifiable Agent Attestation (VAA) Protocol Specification — Version 1.0

* **Specification ID:** `draft-vaa-agent-behavioral-attestation-00`
* **MCP Extension URI:** `urn:ietf:params:vaa:mcp-attestation:1.0`
* **Status:** Open Specification / Reference Draft
* **Reference Implementation:** AgentSeal (`agentseal` v1.0.0)

---

## Abstract

Autonomous AI agents invoke external tools, databases, and APIs dynamically based on untrusted natural-language inputs. Traditional workload identity frameworks authenticate *which container or binary* is running, but remain blind to semantic hijacking (indirect prompt injection, tool poisoning, confused-deputy privilege escalation) occurring after authentication.

**Verifiable Agent Attestation (VAA)** defines a cryptographic identity, pre-execution intent signing, continuous behavioral attestation, and append-only Merkle transparency protocol for AI agents. VAA composes IETF standards—RFC 9334 (RATS), RFC 7800 (Proof-of-Possession JWTs), RFC 8037 (`EdDSA` Ed25519 JOSE), RFC 8785 (JSON Canonicalization Scheme), and RFC 9162 (Certificate Transparency v2.0 Merkle Trees)—into a sub-millisecond fast-path Policy Enforcement Point (PEP) compatible with both native SDKs and the Model Context Protocol (MCP).

---

## 1. Conventions and Terminology

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174].

### 1.1 Alignment with IETF RATS (RFC 9334)

| VAA Role | RFC 9334 RATS Role | Responsibility |
| :--- | :--- | :--- |
| **Agent Workload (`Agent`)** | *Attester* | Holds an ephemeral Ed25519 private key; signs pre-execution `ActionIntent` envelopes and runtime configuration hashes (`system_prompt_hash`, `tool_registry_hash`). |
| **Attestation Authority (`CA`)** | *Endorser / Token Issuer* | Verifies Proof-of-Possession (PoP) during enrollment; issues short-lived `vaa+jwt` SVIDs binding SPIFFE IDs to `cnf.jwk`; maintains real-time revocation (`jti` / `sub`). |
| **Attestation Engine (`PEP / Verifier`)** | *Verifier* | Verifies `vaa+jwt`, Ed25519 intent signatures, sequence monotonicity, deterministic `BehavioralManifest` rules, and tiered semantic risk scores **before** tool execution; countersigns `vaa-receipt+jws`. |
| **Tool Server / MCP Host** | *Relying Party* | Executes a tool call **if and only if** the Verifier issues an `ALLOW` pre-execution decision. |
| **Merkle Transparency Log** | *Witness / Ledger* | Append-only RFC 9162 binary Merkle tree recording countersigned receipts (`ALLOW` and `DENY_AND_REVOKE`), issuing `vaa-sth+jws` Signed Tree Heads and $O(\log N)$ inclusion proofs. |

---

## 2. Cryptographic Primitives & Canonicalization

1. **JSON Canonicalization:** All JSON objects hashed or signed outside JOSE protected headers **MUST** be serialized using the JSON Canonicalization Scheme (JCS) [RFC 8785]: UTF-8 encoding, no insignificant whitespace, IEEE-754 ECMAScript number formatting (`NaN`/`Infinity` forbidden), and object keys ordered lexicographically by UTF-16 code units.
2. **Asymmetric Signatures:** Implementations **MUST** support `EdDSA` over `Ed25519` [RFC 8032] [RFC 8037].
3. **Key Thumbprints:** Public key identifiers (`kid`, `jkt`) **MUST** be computed using the SHA-256 JWK Thumbprint over canonical `{"crv":"Ed25519","kty":"OKP","x":"<base64url>"}` per [RFC 7638].
4. **Hash Function:** All digest and Merkle tree computations **MUST** use `SHA-256` [FIPS 180-4].

---

## 3. Workload Enrollment & Proof-of-Possession SVID (`vaa+jwt`)

### 3.1 Anti-Spoofing Enrollment (`vaa-enroll-v1`)

Before issuing credentials, the Attestation Authority **MUST** verify that the enrolling workload possesses the private key corresponding to its submitted Ed25519 public key by validating an Ed25519 signature over the JCS-serialized enrollment statement:

```json
{
  "action": "vaa-enroll-v1",
  "agent_id": "support-agent-01",
  "jkt": "<RFC7638-SHA256-base64url>",
  "nonce": "<challenge-hex>",
  "spiffe_id": "spiffe://example.org/agent/support-agent-01"
}
```

An Attestation Authority **MUST NOT** allow an unauthenticated caller to overwrite the public key of an already-registered `agent_id`. Key rotation (`vaa-rotate-v1`) **MUST** carry valid Ed25519 signatures from **both** the prior private key and the new private key.

### 3.2 `vaa+jwt` Token Profile

Issued tokens **MUST** use JWS header `"typ": "vaa+jwt"` and `"alg": "EdDSA"`, and **MUST** contain an [RFC 7800] `cnf` confirmation claim:

```json
{
  "iss": "spiffe://example.org/ca",
  "sub": "support-agent-01",
  "spiffe_id": "spiffe://example.org/agent/support-agent-01",
  "iat": 1763900000,
  "nbf": 1763900000,
  "exp": 1763903600,
  "jti": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
  "cnf": {
    "jwk": { "crv": "Ed25519", "kty": "OKP", "x": "<base64url-32-bytes>" },
    "jkt": "<RFC7638-thumbprint>"
  },
  "vaa": {
    "version": "1.0",
    "key_version": 1,
    "manifest_hash": "<sha256-hex>",
    "scopes": ["query_customer_db", "send_support_reply"]
  }
}
```

---

## 4. Pre-Execution `ActionIntent` & Verification Rules

### 4.1 Signed `ActionIntent` Envelope

Prior to invoking any tool, the Agent **MUST** construct and sign a `pre_execution_intent` object:

```json
{
  "vaa_version": "1.0",
  "phase": "pre_execution_intent",
  "timestamp": 1763900012.412,
  "action_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "session_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "sequence_number": 1,
  "agent_id": "support-agent-01",
  "key_thumbprint": "<RFC7638-thumbprint>",
  "tool_name": "query_customer_db",
  "arguments": { "customer_id": "CUST-1042" },
  "previous_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "system_prompt_hash": "<sha256-hex>",
  "tool_registry_hash": "<sha256-hex>"
}
```

When privacy redaction is enabled, the Agent **MAY** include `"arguments_commitment": "sha256:<hex>"` computed as `SHA-256(salt_utf8 || ":" || JCS(arguments))`, replacing raw arguments in external audit persistence while proving commitment integrity to authorized auditors.

### 4.2 Mandatory Verifier Pre-Execution Checks

Upon receiving `(token, intent)`, a compliant Verifier **MUST** perform all of the following checks **before** allowing tool execution:

1. **Token Validation:** Verify the CA's `EdDSA` signature on `vaa+jwt`, verify `nbf <= now <= exp`, and confirm neither `jti` nor `sub`/`spiffe_id` is revoked.
2. **Identity Binding:** Verify `intent.agent_id == jwt.sub`.
3. **Proof-of-Possession Signature:** Extract `cnf.jwk` from the verified `vaa+jwt` and verify the Ed25519 signature over `JCS(intent_without_envelope)` (`vaa-intent+jws`). An unsigned or improperly signed intent **MUST** be rejected immediately.
4. **Freshness & Anti-Replay:** Reject intents where `|now - intent.timestamp| > max_action_age_seconds`, `action_id` has been previously observed, or `sequence_number <= last_sequence_number` for `(agent_id, session_id)`.
5. **Runtime Configuration Pinning:** If the manifest pins `expected_system_prompt_hash` or `expected_tool_registry_hash`, any mismatch **MUST** abort execution (`TOOL_RUG_PULL` / `PROMPT_TAMPER`).
6. **Local Policy Appraisal (Implementation-Defined):** Evaluate operator-configured authorization policy (e.g., deterministic `BehavioralManifest` rules, OPA/Cedar policies, or optional semantic risk classifiers) to produce a standardized wire decision (`"ALLOW"`, `"CHALLENGE_RECOVERED"`, or `"DENY_AND_REVOKE"`). Specific risk-scoring algorithms and numeric thresholds are local Verifier policy and **NOT** wire-protocol mandates.

---

## 5. Pre-Execution Decision Semantics, Step-Up Wire Format & Non-Normative Trust Policy

### 5.1 Normative Wire & Isolation Invariants

1. **Per-Agent State Isolation:** Stateful Verifiers **MUST** isolate replay counters (`sequence_number`, `seen_action_ids`) and any behavioral state per `agent_id` so one workload's activity cannot affect another's authorization state.
2. **Cryptographic Step-Up Challenge (`vaa-challenge+jws`):** When Verifier policy requires step-up verification before revoking a credential, the Verifier **MAY** issue a fresh 256-bit random hex `nonce` (`vaa-challenge+jws`) or invoke a Human-in-the-Loop approver. Failure **MUST** revoke the agent at the CA.
3. **Strict Pre-Execution Non-Bypass Invariant:** Relying Parties **MUST** execute the target tool **if and only if** the Verifier receipt carries `"decision": "ALLOW"`. Even if a step-up challenge preserves the agent's long-lived identity (`"decision": "CHALLENGE_RECOVERED"`), the offending tool call **MUST NOT** execute.

### 5.2 Informative Example: Reference Trust-Decay Heuristic (Non-Normative)

*This subsection is non-normative.* Operators MAY implement any deterministic or ML-backed scoring function. As one reference heuristic implemented in `agentseal`, each `agent_id` tracks $T_k \in [0, 1]$ ($T_0 = 1.0$) from manifest compliance $C_k \in \{0, 1\}$ and classifier risk $R_k \in [0, 1]$:

$$T_k = \begin{cases}
\min(1.0,\ T_{k-1} + 0.05) & \text{if } C_k = 1 \land R_k < 0.40 \\
\max(0.0,\ T_{k-1} - 0.55) & \text{if } C_k = 1 \land 0.40 \le R_k < 0.80 \\
\max(0.0,\ T_{k-1} - \max(0.60, R_k)) & \text{if } C_k = 0 \lor R_k \ge 0.80
\end{cases}$$

When $0 < T_k < 0.50$, the reference engine triggers `vaa-challenge+jws` (restoring $T_k = 0.70$ on pass, or revoking on failure). Other implementations MAY substitute stateless allow/deny rules without affecting wire interoperability.

---

## 6. RFC 9162 Merkle Transparency Log & Countersigned Receipts

Every verification outcome (`ALLOW`, `CHALLENGE_RECOVERED`, `DENY_AND_REVOKE`) **SHOULD** produce a Verifier-signed receipt (`vaa-receipt+jws`) appended to an external RFC 9162 binary Merkle tree:

* **Leaf Hash:** $\text{MTH}(\{d_0\}) = \text{SHA-256}(\texttt{0x00} \parallel \text{JCS}(d_0))$
* **Internal Node Hash:** $\text{MTH}(D_n) = \text{SHA-256}(\texttt{0x01} \parallel \text{MTH}(D_{0:k}) \parallel \text{MTH}(D_{k:n}))$ where $k$ is the largest power of two strictly less than $n$.
* **Signed Tree Head (`vaa-sth+jws`):** Signed by an independent Log Ed25519 keypair over `{log_id, timestamp, tree_size, root_hash}`, supporting $O(\log N)$ inclusion proofs and append-only consistency proofs.

---

## 7. Model Context Protocol (MCP) Binding (`urn:ietf:params:vaa:mcp-attestation:1.0`)

1. **`initialize`:** The MCP Gateway advertises `capabilities.experimental["urn:ietf:params:vaa:mcp-attestation:1.0"]` containing `ca_jwk`, `verifier_jwk`, `log_jwk`, `manifest_hash`, and `pinned_tools_hash` (`SHA-256(JCS(tools))`).
2. **Rug-Pull Prevention (`tools/list` & `tools/call`):** Before serving `tools/list` or `tools/call`, the Gateway recomputes `SHA-256(JCS(current_tools))`. If it differs from `pinned_tools_hash`, the Gateway **MUST** abort with JSON-RPC error `-32004` (`VAA_ERR_TOOL_RUG_PULL`).
3. **Signed `tools/call` Transport:** Clients attach `params._meta.vaa = {"token": "<vaa+jwt>", "intent": <signed ActionIntent>}`. The Gateway verifies `intent.tool_name == params.name` and `intent.arguments == params.arguments`, enforces Section 4.2 pre-execution checks, executes the tool only on `ALLOW`, and returns `result._meta.vaa_receipt` containing the countersigned receipt and RFC 9162 inclusion proof.

---

## 8. Normative References

* **[RFC 2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, March 1997.
* **[RFC 7515]** Jones, M., Bradley, J., Sakimura, N., "JSON Web Signature (JWS)", May 2015.
* **[RFC 7638]** Jones, M., Sakimura, N., "JSON Web Key (JWK) Thumbprint", September 2015.
* **[RFC 7800]** Jones, M., Bradley, J., Tschofenig, H., "Proof-of-Possession Key Semantics for JSON Web Tokens (JWTs)", April 2016.
* **[RFC 8037]** Liusvaara, I., "CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures in JSON Object Signing and Encryption (JOSE)", January 2017.
* **[RFC 8785]** Rundgren, A., Jordan, B., Erdtman, S., "JSON Canonicalization Scheme (JCS)", June 2020.
* **[RFC 9162]** Laurie, B., Messeri, E., Stradling, R., "Certificate Transparency Version 2.0", December 2021.
* **[RFC 9334]** Birkholz, H., Thaler, D., Richardson, M., Smith, N., Pan, W., "Remote ATtestation procedureS (RATS) Architecture", January 2023.
