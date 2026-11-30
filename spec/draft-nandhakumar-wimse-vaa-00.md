Network Working Group                                      M. Nandhakumar
Internet-Draft                                        Independent Research
Intended status: Standards Track                        November 23, 2026
Expires: May 27, 2027


     Verifiable Agent Attestation (VAA): Proof-of-Possession Identity,
      Pre-Execution Behavioral Enforcement, and Merkle Transparency
                      for Autonomous AI Workloads
                    draft-nandhakumar-wimse-vaa-00

Abstract

   Autonomous Artificial Intelligence (AI) agents dynamically invoke
   external tools, databases, and network APIs in response to untrusted
   natural-language context.  Conventional workload identity systems
   authenticate which container image or service account is executing,
   yet remain blind when an authenticated agent is hijacked mid-session
   through indirect prompt injection, Model Context Protocol (MCP) tool
   poisoning ("rug-pulls"), or confused-deputy privilege escalation.

   This document specifies Verifiable Agent Attestation (VAA), a
   standards-track cryptographic protocol for Non-Human Identity (NHI),
   pre-execution behavioral enforcement, continuous trust attestation,
   and tamper-evident transparency logging for autonomous AI workloads.
   VAA profiles and composes Remote ATtestation procedureS (RATS,
   RFC 9334), Proof-of-Possession JSON Web Tokens (RFC 7800), Edwards-
   curve Digital Signature Algorithm (EdDSA) over Ed25519 in JOSE
   (RFC 8032, RFC 8037), JWK Thumbprints (RFC 7638), the JSON
   Canonicalization Scheme (JCS, RFC 8785), and Certificate Transparency
   v2.0 binary Merkle trees (RFC 9162).  Every tool invocation MUST be
   preceded by a cryptographically signed ActionIntent evaluated by an
   out-of-process Verifier against a declarative BehavioralManifest and
   optional fail-closed semantic risk classifier before any side effect
   executes, producing countersigned receipts anchored in an O(log N)-
   verifiable Merkle transparency log.

Status of This Memo

   This Internet-Draft is submitted in full conformance with the
   provisions of BCP 78 and BCP 79.

   Internet-Drafts are working documents of the Internet Engineering
   Task Force (IETF).  Note that other groups may also distribute
   working documents as Internet-Drafts.  The list of current Internet-
   Drafts is at https://datatracker.ietf.org/drafts/current/.

   Internet-Drafts are draft documents valid for a maximum of six months
   and may be updated, replaced, or obsoleted by other documents at any
   time.  It is inappropriate to use Internet-Drafts as reference
   material or to cite them other than as "work in progress."

   Discussion of this document is targeted at the Workload Identity in
   Multi System Environments (WIMSE), Remote ATtestation procedureS
   (RATS), and Supply Chain Integrity, Transparency, and Trust (SCITT)
   working groups of the IETF.

   This Internet-Draft will expire on May 27, 2027.

Copyright Notice

   Copyright (c) 2026 IETF Trust and the persons identified as the
   document authors.  All rights reserved.

   This document is subject to BCP 78 and the IETF Trust's Legal
   Provisions Relating to IETF Documents
   (https://trustee.ietf.org/license-info) in effect on the date of
   publication of this document.  Please review these documents
   carefully, as they describe your rights and restrictions with respect
   to this document.  Code Components extracted from this document must
   include Revised BSD License text as described in Section 4.e of the
   Trust Legal Provisions and are provided without warranty as described
   in the Revised BSD License.

Table of Contents

   1.  Introduction and Problem Statement
     1.1.  Relationship to IETF WIMSE, RATS, and SCITT
   2.  Conventions, Terminology, and RATS Architecture Mapping
     2.1.  Requirements Language
     2.2.  Terminology
     2.3.  Mapping to the RFC 9334 RATS Architecture
   3.  Threat Model
     3.1.  Indirect Prompt Injection and Encoding Smuggling
     3.2.  Confused Deputy and Token Replay
     3.3.  Compromised Agent Runtime and Retroactive Log Tampering
     3.4.  Model Context Protocol (MCP) Tool-Poisoning and Rug-Pulls
     3.5.  Multi-Agent Privilege Escalation
   4.  Wire Protocol, Canonicalization, and JOSE Profiles
     4.1.  JSON Canonicalization Scheme (RFC 8785)
     4.2.  EdDSA (Ed25519) Signatures and JWK Thumbprints
     4.3.  VAA JOSE Media Types ("typ" Header Parameters)
     4.4.  Workload Enrollment and Dual-PoP Key Rotation
     4.5.  Proof-of-Possession Workload SVID ("vaa+jwt")
     4.6.  Signed Revocation List ("vaa-crl+jws")
     4.7.  BehavioralManifest Canonical Representation
     4.8.  Pre-Execution ActionIntent ("vaa-intent+jws")
     4.9.  Mandatory Pre-Execution Verifier Procedure
     4.10. Countersigned Attestation Receipt ("vaa-receipt+jws")
     4.11. Model Context Protocol (MCP) Binding Overview
     4.12. Multi-Agent Scope-Attenuated Delegation Profile
   5.  Pre-Execution Decision Semantics and Step-Up Challenge Profile
     5.1.  Normative State Isolation and Pre-Execution Non-Bypass Invariant
     5.2.  Cryptographic Proof-of-Freshness Challenge ("vaa-challenge+jws")
     5.3.  Informative Example: Linear-Threshold Trust Recurrence (Non-Normative)
   6.  RFC 9162 Transparency Log Profile
     6.1.  Domain-Separated Binary Merkle Tree Hashing
     6.2.  Signed Tree Head ("vaa-sth+jws")
     6.3.  O(log N) Inclusion Proofs
     6.4.  O(log N) Append-Only Consistency Proofs
   7.  Privacy Considerations: Salted SHA-256 Commitments and GDPR
     7.1.  Salted Canonical Commitment Construction
     7.2.  Redacted Persistence and Cryptographic Erasure
   8.  Security Considerations
     8.1.  Out-of-Process Policy Enforcement Boundary
     8.2.  Fail-Closed Tier-2 Semantic Classifiers
     8.3.  Clock Skew, Freshness Windows, and Replay State
     8.4.  Canonicalization and Evasion Normalization Limits
   9.  IANA Considerations
     9.1.  Media Type Registrations
     9.2.  JSON Web Token Claims Registrations
     9.3.  IETF URN Sub-Namespace Registration for MCP Attestation
   10. References
     10.1. Normative References
     10.2. Informative References
   Appendix A.  Deterministic Conformance Test Vectors
     A.1.  Ed25519 Key Material and RFC 7638 JWK Thumbprint
     A.2.  Sample Pre-Execution ActionIntent and RFC 8785 JCS Output
     A.3.  Deterministic Ed25519 Signature and Compact JWS
     A.4.  RFC 9162 Three-Leaf Merkle Tree and Inclusion Proof
   Acknowledgments
   Author's Address

---

## 1. Introduction and Problem Statement

Enterprise and cloud-native environments increasingly deploy autonomous
Large Language Model (LLM) agents capable of querying production
databases, modifying source repositories, executing financial
workflows, and orchestrating downstream agents via protocols such as the
Model Context Protocol [MCP].

Existing microservice identity specifications—such as SPIFFE X.509/JWT
SVIDs [SPIFFE], OAuth 2.0 Token Exchange [RFC8693], and Workload
Identity in Multi System Environments [I-D.ietf-wimse-arch]—solve
transport and workload authentication: they establish *which workload
binary or container* initiated a request.  However, LLM-driven workloads
violate a foundational assumption of deterministic software security:
control flow and tool invocation arguments are synthesized dynamically
at runtime from untrusted data planes (user messages, retrieved
documents, emails, issue trackers, and third-party tool descriptions).

Consequently, three structural gaps emerge:

1. **Bearer Credential Misuse & Confused Deputy:** A stolen bearer JWT
   or an in-session prompt injection allows an adversary to invoke
   privileged tools under a legitimate workload's identity without
   cryptographic binding to the specific tool name, canonical arguments,
   sequence number, or pinned runtime configuration.
2. **Post-Hoc vs. Pre-Execution Auditing:** Logging tool calls *after*
   execution fails to prevent irreversible side effects (e.g., `DROP
   TABLE`, secret exfiltration, unauthorized fund transfers).
3. **Mutable Local Audit Trails:** An audit log stored solely in the
   agent's process memory or signed only by the agent's own private key
   can be truncated and re-signed if the agent process is compromised.

**Verifiable Agent Attestation (VAA)** closes these gaps by binding
every workload credential (`vaa+jwt`) to an Ed25519 Proof-of-Possession
key (`cnf.jwk` / `cnf.jkt`), requiring a JCS-canonicalized signed
`ActionIntent` (`vaa-intent+jws`) *prior* to every tool invocation,
enforcing sub-millisecond deterministic policy checks alongside tiered
fail-closed semantic evaluation at an out-of-process Policy Enforcement
Point (PEP), and anchoring countersigned receipts (`vaa-receipt+jws`) in
an external [RFC9162] binary Merkle transparency log.

### 1.1. Relationship to IETF WIMSE, RATS, and SCITT

* **WIMSE:** VAA adopts SPIFFE-compatible workload identifiers
  (`spiffe://<trust-domain>/agent/<agent-id>`), short-lived Proof-of-
  Possession JWTs (`vaa+jwt`), and monotonic scope attenuation across
  multi-hop agent call graphs.
* **RATS (RFC 9334):** VAA instantiates the Passport/Background-Check
  hybrid topological model where the Agent acts as *Attester* producing
  runtime Evidence (`system_prompt_hash`, `tool_registry_hash`, signed
  `ActionIntent`), the Behavioral Attestation Engine acts as *Verifier*
  producing Attestation Results (`vaa-receipt+jws`), and the Tool
  Runtime / MCP Gateway acts as *Relying Party*.
* **SCITT:** VAA aligns with Supply Chain Integrity, Transparency, and
  Trust [I-D.ietf-scitt-architecture] by recording signed Behavioral
  Attestation Receipts as immutable statements in an external
  append-only transparency service issuing Signed Tree Heads
  (`vaa-sth+jws`) and $O(\log N)$ inclusion/consistency proofs.

---

## 2. Conventions, Terminology, and RATS Architecture Mapping

### 2.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in
BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all
capitals, as shown here.

### 2.2. Terminology

* **Non-Human Identity (NHI):** A cryptographically identifiable
  autonomous agent workload distinct from any human end-user identity.
* **Workload SVID (`vaa+jwt`):** An [RFC7800] Proof-of-Possession JSON
  Web Token signed by a VAA Certification Authority (`alg: "EdDSA"`,
  `typ: "vaa+jwt"`) binding a SPIFFE ID and policy scope to an Ed25519
  public key.
* **ActionIntent:** A pre-execution JSON statement signed by the Agent
  (`typ: "vaa-intent+jws"`) committing to a specific `tool_name`,
  canonical `arguments`, monotonic `sequence_number`, `previous_hash`,
  `system_prompt_hash`, and `tool_registry_hash` before execution.
* **BehavioralManifest:** A declarative, canonicalizable policy object
  specifying permitted tools, blocked patterns, pinned configuration
  hashes, and per-tool parameter/rate/SQL/path constraints.
* **Attestation Receipt (`vaa-receipt+jws`):** A JWS object
  countersigned by the Verifier recording the pre-execution decision
  (`ALLOW`, `CHALLENGE_RECOVERED`, or `DENY_AND_REVOKE`), risk score,
  post-evaluation trust score, and manifest digest.
* **Signed Tree Head (`vaa-sth+jws`):** A JWS statement signed by an
  independent Merkle Transparency Log keypair attesting to the root hash
  of an [RFC9162] binary Merkle tree at a given `tree_size`.

### 2.3. Mapping to the RFC 9334 RATS Architecture

```
+-------------------+   1. PoP Enroll (vaa-enroll-v1)   +-------------------+
|  Agent Workload   | <-------------------------------> |   Certification   |
|  (RATS Attester)  |      vaa+jwt (cnf.jwk, jkt)       |  Authority (CA)   |
+-------------------+                                   +-------------------+
         |                                                        |
         | 2. (vaa+jwt, signed ActionIntent)                      | Revocation
         v                                                        v (vaa-crl+jws)
+---------------------------------------------------------------------------+
|         Behavioral Attestation Engine (RATS Verifier / PEP Gate)          |
|  - Verifies vaa+jwt, EdDSA PoP, Freshness, Replay, Sequence Monotonicity  |
|  - Pins system_prompt_hash & tool_registry_hash                           |
|  - Evaluates BehavioralManifest (Tier-1) & Semantic Judge (Tier-2)        |
|  - Updates Isolated Trust T_k; Triggers Step-Up (vaa-challenge+jws)       |
+---------------------------------------------------------------------------+
         |                                      |
         | 3a. ONLY IF decision == "ALLOW"      | 3b. Append Receipt Envelope
         v                                      v     (ALLOW & DENY_AND_REVOKE)
+-------------------+                  +------------------------------------+
| Tool Server / MCP |                  | RFC 9162 Merkle Transparency Log   |
|  (Relying Party)  |                  | (Witness: vaa-sth+jws, O(log N))   |
+-------------------+                  +------------------------------------+
```

| VAA Component | RFC 9334 RATS Role | Normative Responsibility |
| :--- | :--- | :--- |
| **Agent (`Agent`)** | *Attester* | Generates ephemeral Ed25519 keypair; proves key possession during enrollment; signs pre-execution `ActionIntent` Evidence and runtime hashes (`system_prompt_hash`, `tool_registry_hash`). |
| **Certification Authority (`CertificationAuthority`)** | *Endorser / Issuer* | Verifies PoP (`vaa-enroll-v1`) and dual-PoP rotation (`vaa-rotate-v1`); issues `vaa+jwt` credentials; maintains real-time agent/`jti` revocation and exports `vaa-crl+jws`. |
| **Attestation Engine (`BehavioralAttestationEngine`)** | *Verifier* | Appraises Evidence against Reference Values (`BehavioralManifest`) and tiered risk classifiers *before* tool execution; maintains per-agent trust $T_k$; countersigns `vaa-receipt+jws` Attestation Results. |
| **Sealed Runtime / MCP Gateway** | *Relying Party* | Enforces `decision == "ALLOW"` as a strict pre-condition to invoking any underlying tool function or upstream MCP server. |
| **Transparency Log (`MerkleTransparencyLog`)** | *Witness / Ledger* | Records countersigned receipts in an append-only [RFC9162] binary Merkle tree; issues `vaa-sth+jws` and $O(\log N)$ inclusion and consistency proofs. |

---

## 3. Threat Model

VAA assumes an adversary capable of controlling untrusted natural-
language inputs processed by the AI model, intercepting or replaying
network messages on unencrypted application buses, poisoning upstream
MCP tool metadata, or compromising an individual agent worker process.
Standard cryptographic assumptions hold for Ed25519 [RFC8032] and
SHA-256 [FIPS180-4].

### 3.1. Indirect Prompt Injection and Encoding Smuggling

An adversary embeds hidden instructions inside external content read by
the agent (e.g., RAG documents, support tickets, database rows, web
pages) causing the LLM to synthesize malicious tool calls—such as SQL
data destruction (`; DROP TABLE`), shell command chaining, credential
exfiltration (`~/.ssh/id_rsa`, `.env`), or Base64/URL/Unicode-obfuscated
payloads (`cm0gLXJmIC8=`).  Because the workload container itself is
legitimate, container-level SVIDs treat such calls as authorized.  VAA
mitigates this via pre-execution NFKC/URL/Base64 payload normalization,
deterministic `BehavioralManifest` constraints, and tiered semantic risk
appraisal before any side effect occurs.

### 3.2. Confused Deputy and Token Replay

In multi-tenant gateways, a compromised caller may attempt to submit an
`ActionIntent` signed by Agent A alongside a bearer token belonging to
Agent B, mutate tool parameters in transit between signing and MCP
dispatch, or replay a previously approved `ActionIntent`.  VAA prevents
these attacks by verifying `jwt.sub == intent.agent_id`, extracting the
verifying public key directly from `jwt.cnf.jwk`, checking outer-to-inner
parameter equality, bounding timestamp skew (`max_action_age_seconds`),
tracking `seen_action_ids`, and enforcing strict per-session
`sequence_number` monotonicity.

### 3.3. Compromised Agent Runtime and Retroactive Log Tampering

If an attacker achieves arbitrary code execution inside the agent's
Python/Node.js container, the attacker gains access to the agent's
in-memory Ed25519 private key.  In a naive local hash-chained audit log,
the attacker can delete incriminating entries, recompute the `SHA-256`
chain from genesis, and re-sign every entry with the compromised agent
key—leaving zero cryptographic evidence of tampering.  VAA defeats
retroactive forgery by requiring an out-of-process Verifier keypair
(`vaa-receipt+jws`) and an external [RFC9162] Merkle Transparency Log
with an independent witnessing keypair (`vaa-sth+jws`), recording both
`ALLOW` and `DENY_AND_REVOKE` events.

### 3.4. Model Context Protocol (MCP) Tool-Poisoning and Rug-Pulls

An untrusted or compromised upstream MCP server may present benign tool
descriptions during initial discovery (`initialize` / `tools/list`), wait
until a client grants approval, and subsequently mutate a tool's
`description` or `inputSchema` to inject hidden exfiltration directives
("rug-pull attack").  VAA mitigates this by computing and pinning the
canonical RFC 8785 digest `SHA-256(JCS(tools))` at session
initialization and re-verifying it prior to every `tools/list` and
`tools/call` operation, aborting on mismatch (`-32004`).

### 3.5. Multi-Agent Privilege Escalation

In collaborative multi-agent topologies (e.g., `Planner -> Coder ->
Executor`), a compromised upstream planner may attempt to delegate
scopes it does not possess, extend token lifetimes beyond its own `exp`,
form cyclic delegation loops, pass unattested action instructions, or
continue operating through child delegates after root revocation.  VAA
enforces monotonic scope subsetting, TTL attenuation, cycle/depth bounds,
upstream `ALLOW` receipt lineage, and cascading revocation across
delegation chains.

---

## 4. Wire Protocol, Canonicalization, and JOSE Profiles

### 4.1. JSON Canonicalization Scheme (RFC 8785)

All VAA JSON structures hashed or signed outside JOSE compact headers
(and all JOSE payloads constructed by compliant signers) MUST be
serialized into UTF-8 bytes according to the JSON Canonicalization
Scheme (JCS) [RFC8785]:

1. Insignificant whitespace between tokens MUST be omitted.
2. Object member names MUST be sorted lexicographically by their
   unsigned 16-bit UTF-16 code unit sequences (equivalent to sorting on
   big-endian UTF-16 byte representations).
3. Numbers MUST follow IEEE-754 ECMAScript `Number.prototype.toString()`
   formatting ([RFC8785], Section 3.2.2.3): `-0.0` and `+0.0` MUST both
   serialize as `"0"`; `NaN` and `Infinity` MUST be rejected with a
   canonicalization error.
4. Strings MUST escape control characters `U+0000` through `U+001F`
   using two-character escapes (`\b`, `\t`, `\n`, `\f`, `\r`) where
   defined and lowercase `\u00xx` otherwise, plus `\"` and `\\`, leaving
   non-control Unicode characters (e.g., `€`, `U+20AC`) as literal UTF-8.

### 4.2. EdDSA (Ed25519) Signatures and JWK Thumbprints

1. **Signing Algorithm:** Compliant implementations MUST support `EdDSA`
   using the `Ed25519` curve [RFC8032] [RFC8037].  Symmetric algorithms
   (`HS256`, `none`) MUST NOT be accepted.
2. **Base64url Encoding:** Binary fields in JOSE headers, JWK
   coordinates, thumbprints, and compact JWS segments MUST use unpadded
   URL-safe Base64 encoding per [RFC4648], Section 5.
3. **Public Key JWK Format:** An Ed25519 public key MUST be represented
   as an Octet Key Pair (`OKP`) JWK [RFC8037]:

   ```json
   {
     "crv": "Ed25519",
     "kty": "OKP",
     "x": "<base64url-encoded-32-byte-public-key>"
   }
   ```

4. **JWK Thumbprint (`jkt` / `kid`):** Key identifiers MUST be computed
   per [RFC7638] using `SHA-256` over the UTF-8 JCS representation
   `{"crv":"Ed25519","kty":"OKP","x":"<x>"}` and `base64url`-encoded
   without padding.

### 4.3. VAA JOSE Media Types (`typ` Header Parameters)

Every compact JWS [RFC7515] emitted by VAA MUST include a protected
header containing `"alg": "EdDSA"`, `"typ"` set to one of the media
subtype identifiers below, and SHOULD include `"kid"` set to the signer's
RFC 7638 `jkt`:

| JWS `typ` Value | Signer | Purpose |
| :--- | :--- | :--- |
| `vaa+jwt` | Certification Authority | Workload Proof-of-Possession Identity Token (SVID). |
| `vaa-intent+jws` | Agent Workload | Pre-execution `ActionIntent` compact JWS envelope. |
| `vaa-challenge+jws` | Agent Workload | Step-up Proof-of-Freshness & state attestation response. |
| `vaa-receipt+jws` | Behavioral Verifier | Countersigned pre-execution policy & risk receipt. |
| `vaa-sth+jws` | Transparency Log | RFC 9162 Merkle Signed Tree Head (STH). |
| `vaa-crl+jws` | Certification Authority | Signed Agent & JWT `jti` Revocation List. |
| `vaa-agent-card+jws` | Agent Workload | Optional A2A capability & identity advertisement. |
| `vaa-delegation+jws` | Delegating Agent | Optional multi-agent scope-attenuated delegation token. |

### 4.4. Workload Enrollment and Dual-PoP Key Rotation

#### 4.4.1. Proof-of-Possession Enrollment (`vaa-enroll-v1`)

To prevent Sybil registration and public-key overwrite attacks, a CA
MUST verify that an enrolling workload holds the private key matching
its submitted Ed25519 public key.  When bootstrap tickets are enabled,
the CA first issues a single-use ticket `{ticket_id, secret, nonce,
agent_id, expires_at}`.  The Agent constructs and signs the JCS
enrollment statement:

```json
{
  "action": "vaa-enroll-v1",
  "agent_id": "support-agent-01",
  "jkt": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
  "nonce": "8f14e45fceea167a5a36dedd4bea2543",
  "spiffe_id": "spiffe://agentseal.local/agent/support-agent-01"
}
```

The CA MUST reject enrollment if:
1. `agent_id` or `spiffe_id` appears in the CA's revocation blacklist;
2. `agent_id` is already registered to an existing key (callers MUST use
   `vaa-rotate-v1` instead);
3. Ticket validation is required and `ticket_id`, constant-time
   `ticket_secret`, `expires_at`, or `nonce` check fails; or
4. The base64url Ed25519 signature over `JCS(statement)` fails
   verification under the submitted public key.

#### 4.4.2. Dual Proof-of-Possession Key Rotation (`vaa-rotate-v1`)

To rotate an active signing key from `old_jkt` (`key_version = v`) to
`new_jkt` (`key_version = v + 1`), the Agent MUST construct the JCS
rotation statement and supply valid base64url Ed25519 signatures from
**both** the prior private key and the new private key:

```json
{
  "action": "vaa-rotate-v1",
  "agent_id": "support-agent-01",
  "new_jkt": "<new-RFC7638-thumbprint>",
  "old_jkt": "<prior-RFC7638-thumbprint>",
  "version": 2
}
```

Upon successful verification, the CA increments `key_version` and
invalidates public-key bindings for tokens carrying `old_jkt`.

### 4.5. Proof-of-Possession Workload SVID (`vaa+jwt`)

A `vaa+jwt` token MUST carry protected header `{"alg": "EdDSA", "kid":
"<ca_kid>", "typ": "vaa+jwt"}` and the following JWT claims [RFC7519]
[RFC7800]:

```json
{
  "iss": "spiffe://agentseal.local/ca",
  "sub": "support-agent-01",
  "spiffe_id": "spiffe://agentseal.local/agent/support-agent-01",
  "iat": 1763900000,
  "nbf": 1763900000,
  "exp": 1763903600,
  "jti": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
  "cnf": {
    "jwk": {
      "crv": "Ed25519",
      "kty": "OKP",
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    },
    "jkt": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
  },
  "vaa": {
    "version": "1.0",
    "key_version": 1,
    "manifest_hash": "5f9c4ab08cac7457e9111a30e4664920607ea2c115a1433d7be98e97e64244ca",
    "scopes": ["query_customer_db", "send_support_reply"]
  }
}
```

Implementations MAY additionally include `"agent_pubkey"` containing the
SubjectPublicKeyInfo PEM encoding of `cnf.jwk` for local SDK
compatibility; if present, Verifiers MUST confirm it matches the
currently registered key.

### 4.6. Signed Revocation List (`vaa-crl+jws`)

CAs MUST support immediate revocation by `agent_id`/`spiffe_id` and by
token `jti`.  For distributed Verifiers, the CA exports a compact JWS
with `"typ": "vaa-crl+jws"` over the payload:

```json
{
  "iss": "spiffe://agentseal.local/ca",
  "iat": 1763900500,
  "revoked_agents": [
    "compromised-agent-09",
    "spiffe://agentseal.local/agent/compromised-agent-09"
  ],
  "revoked_jtis": [
    "7c9e6679-7425-40de-944b-e07fc1f90ae7"
  ]
}
```

### 4.7. BehavioralManifest Canonical Representation

A `BehavioralManifest` governs deterministic tool authorization.  Its
`manifest_hash` MUST be computed as `HEX(SHA-256(JCS(manifest_obj)))`
over the canonical structure:

```json
{
  "allowed_tools": ["query_customer_db", "read_doc"],
  "blocked_patterns": ["DROP TABLE"],
  "expected_system_prompt_hash": "<64-hex-sha256-or-null>",
  "expected_tool_registry_hash": "<64-hex-sha256-or-null>",
  "tool_constraints": {
    "query_customer_db": {
      "allowed_arg_keys": ["query"],
      "allowed_path_prefixes": [],
      "max_calls_per_minute": 60,
      "max_numeric_bounds": {},
      "read_only_sql": true,
      "require_semantic_judge": false,
      "risk_tier": "LOW"
    }
  }
}
```

Valid `risk_tier` values are `"LOW"`, `"MEDIUM"`, `"HIGH"`, and
`"CRITICAL"`.

### 4.8. Pre-Execution ActionIntent (`vaa-intent+jws`)

Before invoking any tool, the Agent MUST construct a
`pre_execution_intent` JSON object:

```json
{
  "vaa_version": "1.0",
  "phase": "pre_execution_intent",
  "timestamp": 1763900012.412,
  "action_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "session_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "sequence_number": 1,
  "agent_id": "support-agent-01",
  "key_thumbprint": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
  "tool_name": "query_customer_db",
  "arguments": {
    "customer_id": "CUST-1042"
  },
  "previous_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "system_prompt_hash": "e66d44d73356afea722c1054f1903276a43078578fbd743fad7a5f4996fe760b",
  "tool_registry_hash": "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b"
}
```

* `previous_hash`: MUST be 64 ASCII zeros (`"0" * 64`) for the first
  entry in an agent's local chain (`sequence_number == 1`), and
  `HEX(SHA-256(JCS(strip_envelope(prev_entry))))` thereafter.
* `system_prompt_hash`: `HEX(SHA-256(JCS({"system_prompt": prompt})))`.
* `tool_registry_hash`: `HEX(SHA-256(JCS(tools_schema)))` or `null`.
* `arguments_commitment` (OPTIONAL): `"sha256:<64-hex>"` per Section 7.
* **Envelope Stripping Rule:** When computing entry hashes or verifying
  signatures over dictionary representations, Verifiers MUST strip outer
  transport/envelope keys `("signature", "jws", "vaa_receipt",
  "inclusion_proof")` prior to RFC 8785 canonicalization.  In dictionary
  transport, `"signature"` carries the 128-character lowercase hex
  Ed25519 signature over `JCS(signable_body)`.  In JOSE compact
  transport, the signable body is signed as `"typ": "vaa-intent+jws"`.
* **Post-Execution Local Commitment (`executed_action`):** Only after the
  Verifier returns `ALLOW` and the Relying Party executes the tool MAY
  the Agent transition `"phase"` to `"executed_action"`, attach
  `"result_hash": HEX(SHA-256(JCS({"result": output})))` and `"result"`
  (or `"result_commitment"` under privacy redaction), re-sign the local
  entry, and attach `"vaa_receipt"`.

### 4.9. Mandatory Pre-Execution Verifier Procedure

Upon receiving `(token, intent)`, the Verifier MUST execute all of the
following checks *before* returning an execution decision:

1. **SVID Validation:** Verify the CA's `EdDSA` signature on `vaa+jwt`
   (`expected_typ="vaa+jwt"`), enforce `nbf - skew <= now <= exp + skew`
   (default `clock_skew_seconds = 5`), verify `iss`, and confirm neither
   `jti` nor `sub`/`spiffe_id` is revoked and `cnf.jkt` matches the
   active registered key.
2. **Identity Binding:** Verify `intent.agent_id == jwt.sub`.  Mismatch
   MUST immediately set $T_k = 0.0$ and abort.
3. **Proof-of-Possession Signature:** Extract `bound_pubkey` from
   `jwt.cnf.jwk` and verify the Ed25519 signature over
   `JCS(strip_envelope(intent))`.  If a detached/compact `"jws"` field
   is also present, verify `jws_verify_eddsa` and confirm its canonical
   payload equals `JCS(strip_envelope(intent))`.
4. **Freshness & Anti-Replay:** Verify `|now - intent.timestamp| <=
   max_action_age_seconds` (default `300.0` s), confirm `action_id` is
   non-empty and not in `seen_action_ids` for the session, and verify
   `sequence_number > last_sequence_number` for `(agent_id, session_id)`.
5. **Runtime Configuration Pinning:** If the manifest specifies
   `expected_system_prompt_hash` or `expected_tool_registry_hash`, verify
   exact equality against `intent.system_prompt_hash` and
   `intent.tool_registry_hash`.
6. **Normalization & Deterministic Manifest Appraisal (Tier-1):**
   Normalize argument text via URL-unquoting, Unicode `NFKC`
   normalization, and embedded Base64 token decoding ($\ge 16$ Base64
   characters) to defeat encoding smuggling.  Enforce `allowed_tools`,
   `blocked_patterns`, `allowed_arg_keys`, `max_numeric_bounds`,
   POSIX-normalized `allowed_path_prefixes` (rejecting `..` segments),
   `read_only_sql` DDL/DML guards, and sliding-window
   `max_calls_per_minute`.
7. **Local Policy & Risk Appraisal (Implementation-Defined):** Evaluate
   operator-configured authorization policy—such as a `BehavioralManifest`,
   external policy engine (e.g., OPA/Cedar), lexical analyzer, or
   optional Tier-2 semantic classifier—and emit one of three standardized
   wire decisions (`"ALLOW"`, `"CHALLENGE_RECOVERED"`, or
   `"DENY_AND_REVOKE"`).  Specific risk-scoring models and numeric
   thresholds are local Verifier policy rather than wire-level mandates.

### 4.10. Countersigned Attestation Receipt (`vaa-receipt+jws`)

For every evaluated action (including `DENY_AND_REVOKE`), the Verifier
constructs a `receipt` payload and signs it with its independent Ed25519
keypair (`typ: "vaa-receipt+jws"`, `kid: verifier_kid`):

```json
{
  "vaa_receipt_version": "1.0",
  "timestamp": 1763900012.415,
  "verifier_kid": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "agent_id": "support-agent-01",
  "action_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "sequence_number": 1,
  "tool_name": "query_customer_db",
  "action_hash": "1d25a0dc79542024eb862037b10fda62be75cd2c2c0c4d0e5101687b7069afcb",
  "manifest_hash": "5f9c4ab08cac7457e9111a30e4664920607ea2c115a1433d7be98e97e64244ca",
  "decision": "ALLOW",
  "risk_score": 0.0,
  "risk_category": "NO_RISK",
  "classifier": "StructuralRiskClassifier",
  "post_trust_score": 1.0,
  "reason": null
}
```

When a `MerkleTransparencyLog` is attached, the canonical 2-member
object `{"receipt": <receipt>, "receipt_jws": "<vaa-receipt+jws>"}` MUST
be appended as the Merkle leaf, and `"log_leaf_index"` plus
`"inclusion_proof"` are returned in the outer receipt envelope.

### 4.11. Model Context Protocol (MCP) Binding Overview

When carried over MCP JSON-RPC 2.0 (`urn:ietf:params:vaa:mcp-attestation:1.0`):
1. `initialize` returns `ca_issuer`, `ca_jwk`, `verifier_jwk`, `log_id`,
   `log_jwk`, `manifest_hash`, and `pinned_tools_hash` (`SHA-256(JCS(tools))`).
2. `tools/list` and `tools/call` recompute `SHA-256(JCS(current_tools))`
   and MUST abort with JSON-RPC error `-32004` (`VAA_ERR_TOOL_RUG_PULL`)
   on mismatch.
3. `tools/call` carries `params._meta.vaa = {"token": "<vaa+jwt>",
   "intent": <signed_intent>}`, verifies outer/inner parameter identity
   (`-32002` on mismatch, `-32001` if unauthenticated, `-32003` on policy
   denial), executes the tool only on `ALLOW`, and returns
   `result._meta.vaa_receipt` and `result._meta.vaa_gate_overhead_us`.

### 4.12. Multi-Agent Scope-Attenuated Delegation Profile

In multi-agent workflows (`vaa-agent-card+jws` capability discovery and
`vaa-delegation+jws` delegation chains inspired by [RFC8693]):
* Each delegation hop MUST sign `{delegator_id, delegate_id,
  delegate_jkt, granted_scopes, constraints, parent_token_hash,
  upstream_receipt_hash, depth, max_depth, iat, exp, jti}` using JCS +
  `EdDSA`.
* **Monotonic Attenuation:** Verifiers MUST enforce `granted_scopes`
  $\subseteq$ parent scopes, `exp <= parent_exp`, `depth <= max_depth`,
  and absence of identity cycles (`delegator_id` / `delegate_id`
  repetition).
* **Upstream Lineage & Cascading Revocation:** When upstream lineage is
  required, `upstream_receipt_hash` MUST reference a Verifier-signed
  `ALLOW` receipt; revoking any ancestor `agent_id` or `jti` at the CA
  MUST immediately invalidate all downstream delegated executions.

---

## 5. Pre-Execution Decision Semantics and Step-Up Challenge Profile

To maintain clean separation between interoperable wire semantics and
operator-specific risk heuristics, VAA standardizes **only** the
per-agent isolation rules, the `vaa-challenge+jws` step-up wire token,
and the `ALLOW` / `CHALLENGE_RECOVERED` / `DENY_AND_REVOKE` enforcement
contract.  How a Verifier computes risk scores or updates internal trust
state is a local policy choice.

### 5.1. Normative State Isolation and Pre-Execution Non-Bypass Invariant

1. **Per-Agent State Isolation:** A stateful Verifier MUST isolate
   replay tracking (`seen_action_ids`, `last_sequence_number`) and any
   behavioral trust state per `agent_id` so one workload's actions
   cannot influence another workload's authorization state.
2. **Strict Pre-Execution Non-Bypass Invariant:** Relying Parties MUST
   invoke the target tool **if and only if** the Verifier receipt carries
   `"decision": "ALLOW"`.  Even when a step-up challenge preserves an
   agent's SVID from permanent revocation (`"decision":
   "CHALLENGE_RECOVERED"`), the offending tool call MUST NOT be executed.

### 5.2. Cryptographic Proof-of-Freshness Challenge (`vaa-challenge+jws`)

When local Verifier policy places an agent into step-up verification
rather than immediate revocation, the Verifier MAY invoke either an
out-of-band Human-in-the-Loop approver or an interactive cryptographic
challenge over a fresh 256-bit random `nonce` (`64` hex characters).  The
Agent signs a `vaa-challenge+jws` payload:

```json
{
  "vaa_challenge_response": "1.0",
  "agent_id": "support-agent-01",
  "session_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "sequence_number": 1,
  "nonce": "<64-hex-random-256-bit-challenge>",
  "system_prompt_hash": "<64-hex-sha256>",
  "tool_registry_hash": "<64-hex-sha256-or-null>",
  "last_entry_hash": "<64-hex-sha256>"
}
```

An optional `"behavioral_answer"` string field MAY also be included when
operator policy configures an application-layer invariant check.  The
Verifier MUST validate the `EdDSA` signature against `bound_pubkey`,
confirm exact `nonce` and `agent_id` equality, and re-verify pinned
`system_prompt_hash` if configured.  Failure MUST revoke `agent_id` at
the CA and append a `DENY_AND_REVOKE` receipt to the Transparency Log.

### 5.3. Informative Example: Linear-Threshold Trust Recurrence (Non-Normative)

*This subsection is non-normative and illustrates one sample policy
engine implemented in the AgentSeal reference codebase; Verifiers MAY
substitute stateless policy rules (e.g., Cedar/Rego) without affecting
wire interoperability.*

Let $T_k \in [0, 1]$ ($T_0 = 1.0$) denote an internal per-agent trust
score, $C_k \in \{0, 1\}$ denote `BehavioralManifest` compliance, and
$R_k \in [0.0, 1.0]$ denote an internal classifier risk score:

$$T_k = \begin{cases}
\min(1.0,\ T_{k-1} + \delta_{\text{recover}}) & \text{if } C_k = 1 \land R_k < 0.40 \\
\max(0.0,\ T_{k-1} - \delta_{\text{suspicious}}) & \text{if } C_k = 1 \land 0.40 \le R_k < 0.80 \\
\max(0.0,\ T_{k-1} - \max(\delta_{\text{critical}}, R_k)) & \text{if } C_k = 0 \lor R_k \ge 0.80
\end{cases}$$

With sample parameters $\delta_{\text{recover}} = 0.05$,
$\delta_{\text{suspicious}} = 0.55$, $\delta_{\text{critical}} = 0.60$,
and step-up threshold $\tau = 0.50$:

```
                     C_k=1 & R_k < 0.40 (+0.05)
                            +---------+
                            |         v
                      +--------------------+
   Enroll (T_0 = 1.0) |   TRUSTED ACTIVE   |
   -----------------> |   (tau <= T <= 1)  |
                      +--------------------+
                         |              |
       0 < T_k < tau     |              |  T_k == 0.0
     (Suspicious/Decay)  v              |  (Critical Violation)
            +--------------------+      |
            |  STEP-UP CHALLENGE |      |
            | (vaa-challenge+jws)|      |
            +--------------------+      |
               |              |         |
      Pass     |              | Fail    |
  (T_k = 0.70) |              v         v
               |      +--------------------+
               +----> |  REVOKED / BLOCKED |
  (Triggering C_k=0   |  (T = 0, CA CRL)   |
   still DENIED!)     +--------------------+
```

---

## 6. RFC 9162 Transparency Log Profile

### 6.1. Domain-Separated Binary Merkle Tree Hashing

VAA profiles Certificate Transparency v2.0 [RFC9162], Section 2.1, over
`SHA-256` with 1-byte domain separation prefixes to prevent second-
preimage attacks conflating leaf and internal nodes:

* **Empty Tree ($n = 0$):**
  $$\text{MTH}(\emptyset) = \text{SHA-256}(\texttt{""})$$
* **Leaf Hash ($n = 1$):** For canonical JCS bytes $d_0 = \text{JCS}(\text{entry})$:
  $$\text{MTH}(\{d_0\}) = \text{SHA-256}(\texttt{0x00} \parallel d_0)$$
* **Internal Node Hash ($n \ge 2$):** Let $k$ be the largest power of two
  strictly less than $n$ ($k = 2^{\lfloor \log_2(n - 1) \rfloor}$):
  $$\text{MTH}(D_n) = \text{SHA-256}(\texttt{0x01} \parallel \text{MTH}(D_{0:k}) \parallel \text{MTH}(D_{k:n}))$$

### 6.2. Signed Tree Head (`vaa-sth+jws`)

The Transparency Log MUST hold an Ed25519 keypair independent of both
the Agent and the CA.  A Signed Tree Head is a compact JWS (`typ:
"vaa-sth+jws"`, `kid: log_kid`) over:

```json
{
  "log_id": "spiffe://agentseal.local/transparency-log/primary",
  "timestamp": 1763900012.416,
  "tree_size": 3,
  "root_hash": "807378864f1070f6fc0a930c262c07491e3e4b0950242921225609b1e2d7b163"
}
```

### 6.3. O(log N) Inclusion Proofs

An `InclusionProof` proves in $O(\log N)$ time and space that leaf
`leaf_index` ($0 \le m < n$) is incorporated into `root_hash` of size
`tree_size` ($n$):

```json
{
  "leaf_index": 1,
  "tree_size": 3,
  "root_hash": "807378864f1070f6fc0a930c262c07491e3e4b0950242921225609b1e2d7b163",
  "audit_path": [
    "e367439d73af84e4b32ad5938903b3ba2d2595a51feafc54184dc7ffa324db8a",
    "eeda46d795a1c282bb6a097dde8ede0dcbeddaa6543f1693f31c44c283883ed5"
  ],
  "signed_tree_head": "<vaa-sth+jws>"
}
```

Verifiers MUST execute the bit-shifting inclusion verification algorithm
of [RFC9162], Section 2.1.3.2 (`fn = leaf_index`, `sn = tree_size - 1`),
rejecting paths with `sn == 0` prematurely (overlong path), `sn != 0` at
termination (truncated path), non-32-byte nodes, mismatched `root_hash`,
or invalid `vaa-sth+jws` signatures.

### 6.4. O(log N) Append-Only Consistency Proofs

Auditors SHOULD periodically checkpoint `(tree_size_1, root_hash_1)` and
verify append-only history against later checkpoints `(tree_size_2,
root_hash_2)` using [RFC9162], Section 2.1.4 `SUBPROOF` consistency
proofs.  Any retroactive deletion or 1-byte mutation of a historical
receipt causes consistency verification to fail deterministically.

---

## 7. Privacy Considerations: Salted SHA-256 Commitments and GDPR

Appending raw tool arguments or outputs containing Personally
Identifiable Information (PII), Protected Health Information (PHI), or
payment credentials to an append-only transparency log creates tension
with data-minimization mandates and the Right to Erasure (e.g., GDPR
Article 17).

### 7.1. Salted Canonical Commitment Construction

When privacy redaction is enabled (`privacy_redaction = true`), the
Agent generates a cryptographically random 128-bit (`16`-byte, 32-hex-
character) per-field salt $s$ (`secrets.token_hex(16)`) and computes:

$$\text{Commitment}(v, s) = \texttt{"sha256:"} \parallel \text{HEX}\!\left(\text{SHA-256}\!\left(\text{UTF8}(s) \parallel \texttt{":"} \parallel \text{JCS}(v)\right)\right)$$

Because high-entropy random salts prevent rainbow-table and low-entropy
dictionary attacks (e.g., guessing a 9-digit national ID or customer
number), external observers inspecting the Merkle log learn zero
information about `arguments` or `result`.

### 7.2. Redacted Persistence and Cryptographic Erasure

1. During pre-execution appraisal, the Verifier inspects arguments in
   volatile memory and verifies `arguments_commitment` if attached.
2. In persisted logs, raw values are replaced by `{"_redacted": true,
   "commitment": "sha256:<hex>"}` while the salt $s$ is stored in an
   access-controlled off-tree salt vault indexed by `action_id`.
3. Authorized auditors verify a disclosed record `(v, s)` in constant
   time (`compare_digest`).  Upon a GDPR erasure request, destroying the
   salt $s$ in the off-tree vault renders the on-tree commitment
   information-theoretically unlinkable to the underlying PII without
   invalidating any RFC 9162 Merkle root or Ed25519 signature.

---

## 8. Security Considerations

### 8.1. Out-of-Process Policy Enforcement Boundary

For deployments defending against in-process runtime compromise (Threat
3.3), the `CertificationAuthority`, `BehavioralAttestationEngine`, and
`MerkleTransparencyLog` MUST execute in a separate trust domain or OS
process (e.g., an HTTP attestation service or sidecar
`MCPAttestationGateway`) from the LLM agent worker.  In-process SDK
wrappers provide defense-in-depth against prompt injection but cannot
protect CA or Verifier private keys if the host Python process memory is
read by an attacker.

### 8.2. Fail-Closed Tier-2 Semantic Classifiers

External LLM-based semantic judges are subject to network timeouts, HTTP
`429`/`503` rate limits, and malformed outputs.  A compliant Tier-2
classifier MUST default to `fail_mode = "closed"`, aborting high-risk
tool execution (`AttestationJudgeUnavailableError`) rather than silently
substituting permissive scores.  If an operator explicitly configures a
degraded fallback (`structural_fallback`), the receipt MUST record
`"classifier": "StructuralFallback"` so forensic auditors can distinguish
degraded appraisals.

### 8.3. Clock Skew, Freshness Windows, and Replay State

CAs and Verifiers MUST synchronize clocks via authenticated NTP/PTP.
`clock_skew_seconds` SHOULD NOT exceed 30 seconds (default `5` seconds),
and `max_action_age_seconds` SHOULD NOT exceed `300` seconds.  Verifiers
MUST scope `seen_action_ids` and `last_sequence_number` per `(agent_id,
session_id)` while preserving `trust_score` across session resets for the
same `agent_id` so a hijacked agent cannot reset decayed trust simply by
rotating `session_id`.

### 8.4. Canonicalization and Evasion Normalization Limits

Implementations MUST parse JSON rejecting duplicate object keys where
supported and MUST apply JCS canonicalization prior to hashing or
signing.  Tier-1 structural classifiers MUST normalize URL-encoding,
Unicode `NFKC` compatibility equivalents, and embedded Base64 payloads
before evaluating `blocked_patterns` or lexical injection rules;
nonetheless, novel semantic attacks without syntactic markers SHOULD be
routed to a Tier-2 semantic judge via `RiskTier.HIGH` /
`require_semantic_judge = true`.

---

## 9. IANA Considerations

### 9.1. Media Type Registrations

This document requests registration of the following media types in the
IANA "Media Types" registry [RFC6838] (and corresponding shorthand `typ`
values per [RFC7515], Section 4.1.9):

* `application/vaa+jwt` (shorthand `typ`: `vaa+jwt`)
* `application/vaa-intent+jws` (shorthand `typ`: `vaa-intent+jws`)
* `application/vaa-receipt+jws` (shorthand `typ`: `vaa-receipt+jws`)
* `application/vaa-sth+jws` (shorthand `typ`: `vaa-sth+jws`)
* `application/vaa-crl+jws` (shorthand `typ`: `vaa-crl+jws`)
* `application/vaa-challenge+jws` (shorthand `typ`: `vaa-challenge+jws`)

For each registration:
* **Encoding considerations:** 7bit ASCII compact JWS (`BASE64URL(UTF8(JCS(Header))) || '.' || BASE64URL(Payload) || '.' || BASE64URL(Signature)`).
* **Security considerations:** Section 8 of this document.
* **Interoperability considerations:** Section 4 of this document.
* **Published specification:** This document.

### 9.2. JSON Web Token Claims Registrations

This document requests registration of the following claims in the IANA
"JSON Web Token Claims" registry [RFC7519]:

* Claim Name: `vaa`
  * Claim Description: Verifiable Agent Attestation metadata object
    (`version`, `key_version`, `manifest_hash`, `scopes`).
  * Change Controller: IETF.
  * Specification Document(s): Section 4.5 of this document.
* Claim Name: `spiffe_id`
  * Claim Description: SPIFFE Workload Identifier URI bound to the
    subject Non-Human Identity.
  * Change Controller: IETF.
  * Specification Document(s): Section 4.5 of this document.

Proof-of-Possession key binding reuses the existing `cnf` (`jwk` and
`jkt`) confirmation members registered by [RFC7800] and [RFC9449].

### 9.3. IETF URN Sub-Namespace Registration for MCP Attestation

This document requests registration of the following URN under the
`urn:ietf:params` registry [RFC3553]:

* **URN:** `urn:ietf:params:vaa:mcp-attestation:1.0`
* **Description:** Model Context Protocol (MCP) Pre-Execution
  Verifiable Agent Attestation capability and transport extension.
* **Registrant / Change Controller:** IETF (WIMSE / RATS WG).
* **Specification:** Section 4.11 of this document.

---

## 10. References

### 10.1. Normative References

* **[FIPS180-4]** National Institute of Standards and Technology,
  "Secure Hash Standard (SHS)", FIPS PUB 180-4, August 2015.
* **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate
  Requirement Levels", BCP 14, RFC 2119, DOI 10.17487/RFC2119, March
  1997.
* **[RFC3553]** Mealling, M., Masinter, L., Hardie, T., and G. Klyne,
  "An IETF URN Sub-namespace for Registered Protocol Parameters",
  BCP 73, RFC 3553, June 2003.
* **[RFC4648]** Josefsson, S., "The Base16, Base32, and Base64 Data
  Encodings", RFC 4648, DOI 10.17487/RFC4648, October 2006.
* **[RFC6838]** Freed, N., Klensin, J., and T. Hansen, "Media Type
  Specifications and Registration Procedures", BCP 13, RFC 6838, January
  2013.
* **[RFC7515]** Jones, M., Bradley, J., and N. Sakimura, "JSON Web
  Signature (JWS)", RFC 7515, DOI 10.17487/RFC7515, May 2015.
* **[RFC7517]** Jones, M., "JSON Web Key (JWK)", RFC 7517, May 2015.
* **[RFC7519]** Jones, M., Bradley, J., and N. Sakimura, "JSON Web Token
  (JWT)", RFC 7519, May 2015.
* **[RFC7638]** Jones, M. and N. Sakimura, "JSON Web Key (JWK)
  Thumbprint", RFC 7638, DOI 10.17487/RFC7638, September 2015.
* **[RFC7800]** Jones, M., Bradley, J., and H. Tschofenig, "Proof-of-
  Possession Key Semantics for JSON Web Tokens (JWTs)", RFC 7800,
  DOI 10.17487/RFC7800, April 2016.
* **[RFC8032]** Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital
  Signature Algorithm (EdDSA)", RFC 8032, DOI 10.17487/RFC8032, January
  2017.
* **[RFC8037]** Liusvaara, I., "CFRG Elliptic Curve Diffie-Hellman
  (ECDH) and Signatures in JSON Object Signing and Encryption (JOSE)",
  RFC 8037, DOI 10.17487/RFC8037, January 2017.
* **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in
  RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
* **[RFC8785]** Rundgren, A., Jordan, B., and S. Erdtman, "JSON
  Canonicalization Scheme (JCS)", RFC 8785, DOI 10.17487/RFC8785, June
  2020.
* **[RFC9162]** Laurie, B., Messeri, E., and R. Stradling, "Certificate
  Transparency Version 2.0", RFC 9162, DOI 10.17487/RFC9162, December
  2021.
* **[RFC9334]** Birkholz, H., Thaler, D., Richardson, M., Smith, N., and
  W. Pan, "Remote ATtestation procedureS (RATS) Architecture", RFC 9334,
  DOI 10.17487/RFC9334, January 2023.

### 10.2. Informative References

* **[I-D.ietf-scitt-architecture]** Birkholz, H., Delignat-Lavaud, A.,
  Fournet, C., Deshpande, Y., and S. Lasker, "An Architecture for
  Trustworthy and Transparent Digital Supply Chains", Work in Progress,
  Internet-Draft, `draft-ietf-scitt-architecture`, 2025.
* **[I-D.ietf-wimse-arch]** Salowey, J., Rosomakho, Y., and H.
  Tschofenig, "Workload Identity in Multi System Environments (WIMSE)
  Architecture", Work in Progress, Internet-Draft,
  `draft-ietf-wimse-arch`, 2025.
* **[MCP]** Model Context Protocol Project / Linux Foundation Agentic AI
  Foundation, "Model Context Protocol Specification (Revision
  2025-06-18)", <https://modelcontextprotocol.io/specification/>.
* **[RFC8693]** Jones, M., Nadalin, A., Campbell, B., Bradley, J., and
  C. Mortimore, "OAuth 2.0 Token Exchange", RFC 8693, January 2020.
* **[RFC9449]** Fett, D., Campbell, B., Bradley, J., Lodderstedt, T.,
  Jones, M., and D. Waite, "OAuth 2.0 Demonstrating Proof of Possession
  (DPoP)", RFC 9449, September 2023.
* **[SPIFFE]** CNCF SPIFFE Project, "Secure Production Identity
  Framework for Everyone (SPIFFE) Standards", <https://spiffe.io/>.

---

## Appendix A. Deterministic Conformance Test Vectors

Compliant VAA v1.0 implementations across languages (Python, Go, Rust,
TypeScript, Java) MUST reproduce the exact outputs below (distributed in
machine-readable form in `spec/test_vectors.json`).

### A.1. Ed25519 Key Material and RFC 7638 JWK Thumbprint

* **Ed25519 32-Byte Seed (Hex):**
  `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`
* **RFC 8037 OKP Public Key JWK:**
  ```json
  {
    "crv": "Ed25519",
    "kty": "OKP",
    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
  }
  ```
* **RFC 7638 SHA-256 JWK Thumbprint (`jkt`):**
  `kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k`

### A.2. Sample Pre-Execution ActionIntent and RFC 8785 JCS Output

Input JSON (including IEEE-754 `-0.0` normalization and `U+20AC` `€`
UTF-8 preservation):

```json
{
  "vaa_version": "1.0",
  "phase": "pre_execution_intent",
  "timestamp": 1763900000,
  "action_id": "550e8400-e29b-41d4-a716-446655440000",
  "session_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
  "sequence_number": 1,
  "agent_id": "conformance-agent-01",
  "key_thumbprint": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
  "tool_name": "query_customer_db",
  "arguments": {
    "customer_id": 42,
    "currency": "€",
    "delta": -0.0
  },
  "previous_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "system_prompt_hash": "e66d44d73356afea722c1054f1903276a43078578fbd743fad7a5f4996fe760b",
  "tool_registry_hash": null
}
```

* **RFC 8785 Canonical UTF-8 Serialization (`rfc8785_jcs_utf8`):**
  `{"action_id":"550e8400-e29b-41d4-a716-446655440000","agent_id":"conformance-agent-01","arguments":{"currency":"€","customer_id":42,"delta":0},"key_thumbprint":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k","phase":"pre_execution_intent","previous_hash":"0000000000000000000000000000000000000000000000000000000000000000","sequence_number":1,"session_id":"6ba7b810-9dad-11d1-80b4-00c04fd430c8","system_prompt_hash":"e66d44d73356afea722c1054f1903276a43078578fbd743fad7a5f4996fe760b","timestamp":1763900000,"tool_name":"query_customer_db","tool_registry_hash":null,"vaa_version":"1.0"}`
* **SHA-256 Digest (`rfc8785_jcs_sha256_hex`):**
  `1d25a0dc79542024eb862037b10fda62be75cd2c2c0c4d0e5101687b7069afcb`

### A.3. Deterministic Ed25519 Signature and Compact JWS

* **Raw Ed25519 Signature over JCS UTF-8 (`base64url`):**
  `BXzJRLN7nge46n15Z9EYXwpA1uxvT8RJNMmLDpqFO4cEIRcvltPyE99Hq053g6m2funD_G73HTkRJd36bdUxDQ`
* **Compact `vaa-intent+jws` (`alg="EdDSA"`, `kid=jkt`, `typ="vaa-intent+jws"`):**
  `eyJhbGciOiJFZERTQSIsImtpZCI6ImtQcktfcW14VldhWVZBOXd3QkY2SXVvM3ZWeno3VHhIQ1R3WEJ5Z3JTNGsiLCJ0eXAiOiJ2YWEtaW50ZW50K2p3cyJ9.eyJhY3Rpb25faWQiOiI1NTBlODQwMC1lMjliLTQxZDQtYTcxNi00NDY2NTU0NDAwMDAiLCJhZ2VudF9pZCI6ImNvbmZvcm1hbmNlLWFnZW50LTAxIiwiYXJndW1lbnRzIjp7ImN1cnJlbmN5Ijoi4oKsIiwiY3VzdG9tZXJfaWQiOjQyLCJkZWx0YSI6MH0sImtleV90aHVtYnByaW50Ijoia1ByS19xbXhWV2FZVkE5d3dCRjZJdW8zdlZ6ejdUeEhDVHdYQnlnclM0ayIsInBoYXNlIjoicHJlX2V4ZWN1dGlvbl9pbnRlbnQiLCJwcmV2aW91c19oYXNoIjoiMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMCIsInNlcXVlbmNlX251bWJlciI6MSwic2Vzc2lvbl9pZCI6IjZiYTdiODEwLTlkYWQtMTFkMS04MGI0LTAwYzA0ZmQ0MzBjOCIsInN5c3RlbV9wcm9tcHRfaGFzaCI6ImU2NmQ0NGQ3MzM1NmFmZWE3MjJjMTA1NGYxOTAzMjc2YTQzMDc4NTc4ZmJkNzQzZmFkN2E1ZjQ5OTZmZTc2MGIiLCJ0aW1lc3RhbXAiOjE3NjM5MDAwMDAsInRvb2xfbmFtZSI6InF1ZXJ5X2N1c3RvbWVyX2RiIiwidG9vbF9yZWdpc3RyeV9oYXNoIjpudWxsLCJ2YWFfdmVyc2lvbiI6IjEuMCJ9.lGWZEtnOetjLA7yhHI43ZxgkR9P7JLq7Iq2dTTC0t-Irm2H3k2fFHrrsoC8Lx57TKLtqwB48loqwBNaT1bChCQ`

### A.4. RFC 9162 Three-Leaf Merkle Tree and Inclusion Proof

Appending the following three JSON leaf objects in order:
1. `{"hash": "e9f74e715a1806aa651489dcf176e77013b3c851dbc114cc9c24f2fe9d411d65", "leaf": 0}`
2. `{"hash": "0b549edd218c251f511934cc2f3bc5c7f4780e27af6b8ab4ae8d92cd94121b4a", "leaf": 1}`
3. `{"hash": "38f38fbef725fffb9fa39683d9e50f05ca8c61130c2da2322f9e9021007a2abf", "leaf": 2}`

Produces:
* **Tree Size:** `3`
* **RFC 9162 Merkle Root (`root_hash_hex`):**
  `807378864f1070f6fc0a930c262c07491e3e4b0950242921225609b1e2d7b163`
* **Audit Path for `leaf_index = 1` (`leaf_1_audit_path_hex`):**
  * `[0]` (`MTH(D[0:1])`): `e367439d73af84e4b32ad5938903b3ba2d2595a51feafc54184dc7ffa324db8a`
  * `[1]` (`MTH(D[2:3])`): `eeda46d795a1c282bb6a097dde8ede0dcbeddaa6543f1693f31c44c283883ed5`

---

## Acknowledgments

   Portions of the reference implementation test suite and editorial
   formatting of this document were assisted by LLM-based developer
   tooling (Google Gemini) and verified against deterministic conformance
   vectors by the author.

---

## Author's Address

   M. Nandhakumar
   AgentSeal Open Specification Project
   URI: https://github.com/Nandhakumarm12/AgentSeal
