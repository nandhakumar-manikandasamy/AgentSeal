# Security Policy & Threat Boundaries

## Supported Versions

| Version | VAA Spec | Supported |
| :--- | :--- | :--- |
| `1.0.x` | `VAA v1.0` | Yes |
| `< 1.0` | Prototype | No |

## Architectural Security Guarantees & Deployment Assumptions

1. **Process Boundary Isolation:** For production deployments defending against compromised agent runtimes, the `CertificationAuthority`, `BehavioralAttestationEngine` (Verifier), and `MerkleTransparencyLog` **MUST** run out-of-process (e.g., via `MCPAttestationGateway` over IPC/HTTP) so that an attacker with memory access inside the LLM agent process cannot access CA/Verifier/Log signing keys or mutate committed Merkle leaves.
2. **Fail-Closed Semantic Judges:** `GeminiRiskClassifier` defaults to `fail_mode="closed"`, rejecting high-risk actions if the upstream semantic LLM judge is unreachable rather than silently allowing unverified execution.
3. **Secret Hygiene:** Never commit `.env`, private keys (`*.pem`, `*.key`), or raw unredacted PII transparency logs to version control. Enable `privacy_redaction=True` on `Agent` when handling regulated customer data so external logs store salted SHA-256 commitments (`sha256:<hex>`).

## Reporting a Vulnerability

Please report cryptographic, canonicalization, or policy-bypass vulnerabilities privately via GitHub Security Advisories on the repository rather than opening a public issue. Include a minimal reproduction script or VAA test vector.
