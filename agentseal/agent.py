"""VAA v1.0 Cryptographic Agent Identity & Signed Intent/Action Client.

Implements Ed25519 Proof-of-Possession (PoP) enrollment, key rotation, RFC 8785 (JCS)
canonicalized pre-execution intent signing, post-execution hash-chained receipts,
privacy-preserving salted commitments, and cryptographic nonce challenge responses.
"""

from __future__ import annotations

import secrets
import time
import uuid
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from agentseal.ca import CertificationAuthority
from agentseal.canonical import (
    b64url_encode,
    canonicalize_json,
    compute_jwk_thumbprint,
    compute_salted_commitment,
    ed25519_public_key_to_jwk,
    jcs_sha256_hex,
    jws_sign_eddsa,
)


class LogChainException(Exception):
    """Raised when action signature or hash-chain verification fails."""


_GENESIS_HASH = "0" * 64


class Agent:
    """Autonomous AI Agent cryptographic identity and VAA signing client."""

    def __init__(
        self,
        agent_id: str,
        *,
        system_prompt: str = "",
        privacy_redaction: bool = False,
    ) -> None:
        self.agent_id = agent_id
        self.session_id = str(uuid.uuid4())
        self.privacy_redaction = privacy_redaction

        self._private_key = ed25519.Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

        self.token: Optional[str] = None
        self.sequence_number: int = 0
        self.system_prompt_hash: str = jcs_sha256_hex({"system_prompt": system_prompt})
        self.tool_registry_hash: Optional[str] = None

        # Local append-only copy of signed intents/actions (mirrored externally by TransparencyLog)
        self.audit_log: List[Dict[str, Any]] = []
        # Local vault of salts for privacy-redacted arguments (kept private to authorized auditors)
        self._commitment_salts: Dict[str, str] = {}

    def set_system_prompt(self, system_prompt: str) -> str:
        """Updates and returns the canonical SHA-256 digest of the agent's system prompt."""
        self.system_prompt_hash = jcs_sha256_hex({"system_prompt": system_prompt})
        return self.system_prompt_hash

    def pin_tool_registry(self, tools_schema: Any) -> str:
        """Computes and pins the canonical RFC 8785 SHA-256 digest of declared tool schemas."""
        self.tool_registry_hash = jcs_sha256_hex(tools_schema)
        return self.tool_registry_hash

    def get_public_key_pem(self) -> str:
        """Returns the Ed25519 public key in SubjectPublicKeyInfo PEM format."""
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def get_public_key_jwk(self) -> Dict[str, str]:
        """Returns the Ed25519 public key as an RFC 8037 OKP JWK."""
        return ed25519_public_key_to_jwk(self._public_key)

    def get_jwk_thumbprint(self) -> str:
        """Returns the RFC 7638 SHA-256 JWK thumbprint (`jkt`)."""
        return compute_jwk_thumbprint(self.get_public_key_jwk())

    def authenticate(
        self,
        ca: CertificationAuthority,
        *,
        enrollment_ticket: Optional[Dict[str, Any]] = None,
        manifest_hash: Optional[str] = None,
        scopes: Optional[List[str]] = None,
        lifetime_seconds: int = 3600,
    ) -> str:
        """Enrolls with cryptographic Proof-of-Possession (PoP) and obtains a `vaa+jwt` SVID."""
        pubkey_pem = self.get_public_key_pem()
        jkt = self.get_jwk_thumbprint()
        spiffe_id = ca.normalize_spiffe_id(self.agent_id)

        nonce = enrollment_ticket["nonce"] if enrollment_ticket else secrets.token_hex(16)
        pop_stmt = canonicalize_json(
            {
                "action": "vaa-enroll-v1",
                "agent_id": self.agent_id,
                "jkt": jkt,
                "nonce": nonce,
                "spiffe_id": spiffe_id,
            }
        )
        pop_sig_b64 = b64url_encode(self._private_key.sign(pop_stmt))

        # Only skip PoP enrollment if this exact public key is already registered and no ticket was supplied
        if ca.registered_agents.get(self.agent_id) != pubkey_pem or enrollment_ticket is not None:
            ca.enroll_agent_with_pop(
                self.agent_id,
                pubkey_pem,
                nonce,
                pop_sig_b64,
                ticket_id=enrollment_ticket["ticket_id"] if enrollment_ticket else None,
                ticket_secret=enrollment_ticket["secret"] if enrollment_ticket else None,
                manifest_hash=manifest_hash,
                scopes=scopes,
            )

        self.token = ca.issue_token(
            self.agent_id,
            lifetime_seconds=lifetime_seconds,
            manifest_hash=manifest_hash,
            scopes=scopes,
        )
        return self.token

    def rotate_signing_key(self, ca: CertificationAuthority, lifetime_seconds: int = 3600) -> str:
        """Rotates the agent's Ed25519 keypair via dual PoP signatures and refreshes its JWT."""
        old_private = self._private_key
        old_jkt = self.get_jwk_thumbprint()

        new_private = ed25519.Ed25519PrivateKey.generate()
        new_public = new_private.public_key()
        new_pem = new_public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        new_jkt = compute_jwk_thumbprint(ed25519_public_key_to_jwk(new_public))

        # Retrieve current key_version from token claims if present
        current_version = 1
        if self.token:
            claims = ca.verify_token(self.token)
            current_version = int(claims.get("vaa", {}).get("key_version", 1))

        rotation_stmt = canonicalize_json(
            {
                "action": "vaa-rotate-v1",
                "agent_id": self.agent_id,
                "new_jkt": new_jkt,
                "old_jkt": old_jkt,
                "version": current_version + 1,
            }
        )
        old_sig = b64url_encode(old_private.sign(rotation_stmt))
        new_sig = b64url_encode(new_private.sign(rotation_stmt))

        ca.rotate_agent_key(self.agent_id, new_pem, old_sig, new_sig)
        self._private_key = new_private
        self._public_key = new_public
        self.token = ca.issue_token(self.agent_id, lifetime_seconds=lifetime_seconds)
        return self.token

    @staticmethod
    def _strip_envelope_fields(entry: Dict[str, Any]) -> Dict[str, Any]:
        """Extracts the canonical signable body of an action/intent dictionary."""
        return {
            k: v
            for k, v in entry.items()
            if k not in ("signature", "jws", "vaa_receipt", "inclusion_proof")
        }

    @classmethod
    def calculate_entry_hash(cls, entry: Dict[str, Any]) -> str:
        """Calculates the RFC 8785 (JCS) SHA-256 digest of an action/intent entry."""
        content = cls._strip_envelope_fields(entry)
        return jcs_sha256_hex(content)

    def create_signed_intent(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        redact_arguments: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Creates a signed PRE-EXECUTION `ActionIntent` envelope before a tool runs."""
        if not self.token:
            raise LogChainException("Agent is not authenticated. Authenticate with a CA first.")

        previous_hash = _GENESIS_HASH
        if self.audit_log:
            previous_hash = self.calculate_entry_hash(self.audit_log[-1])

        next_seq = self.sequence_number + 1
        action_id = str(uuid.uuid4())
        use_redaction = self.privacy_redaction if redact_arguments is None else redact_arguments

        intent: Dict[str, Any] = {
            "vaa_version": "1.0",
            "phase": "pre_execution_intent",
            "timestamp": time.time(),
            "action_id": action_id,
            "session_id": self.session_id,
            "sequence_number": next_seq,
            "agent_id": self.agent_id,
            "key_thumbprint": self.get_jwk_thumbprint(),
            "tool_name": tool_name,
            "arguments": arguments,
            "previous_hash": previous_hash,
            "system_prompt_hash": self.system_prompt_hash,
            "tool_registry_hash": self.tool_registry_hash,
        }
        if use_redaction:
            commitment, salt = compute_salted_commitment(arguments)
            intent["arguments_commitment"] = commitment
            self._commitment_salts[action_id] = salt

        canonical_bytes = canonicalize_json(intent)
        sig_bytes = self._private_key.sign(canonical_bytes)
        intent["signature"] = sig_bytes.hex()
        return intent

    def export_action_jws(self, entry: Dict[str, Any], *, typ: str = "vaa-intent+jws") -> str:
        """Exports an intent or executed action as a compact RFC 7515 EdDSA JWS."""
        signable = self._strip_envelope_fields(entry)
        return jws_sign_eddsa(signable, self._private_key, typ=typ, kid=self.get_jwk_thumbprint())

    def commit_executed_intent(
        self,
        signed_intent: Dict[str, Any],
        result: Any,
        *,
        vaa_receipt: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Finalizes an approved `ActionIntent` into the local signed hash-chained log."""
        if not self.token:
            raise LogChainException("Agent is not authenticated.")

        entry = self._strip_envelope_fields(signed_intent)
        entry["phase"] = "executed_action"
        entry["result_hash"] = jcs_sha256_hex({"result": result})

        if self.privacy_redaction:
            res_commitment, salt = compute_salted_commitment({"result": result})
            entry["result_commitment"] = res_commitment
            self._commitment_salts[f"{entry['action_id']}:result"] = salt
            # Redact raw plaintext arguments in stored log while preserving commitments
            if "arguments_commitment" in entry:
                entry["arguments"] = {"_redacted": True, "commitment": entry["arguments_commitment"]}
            entry["result"] = {"_redacted": True, "commitment": res_commitment}
        else:
            entry["result"] = result

        canonical_bytes = canonicalize_json(entry)
        sig_bytes = self._private_key.sign(canonical_bytes)
        entry["signature"] = sig_bytes.hex()
        if vaa_receipt is not None:
            entry["vaa_receipt"] = vaa_receipt

        self.sequence_number = int(entry["sequence_number"])
        self.audit_log.append(entry)
        return entry

    def execute_action(self, tool_name: str, arguments: Dict[str, Any], result: Any) -> Dict[str, Any]:
        """Signs and appends a tool action record to the local hash-chained log.

        Note: For true pre-execution runtime gating where unauthorized tools are
        blocked BEFORE side effects occur, invoke tools via `SealedAgentRuntime`
        or `MCPAttestationGateway`.
        """
        intent = self.create_signed_intent(tool_name, arguments, redact_arguments=False)
        return self.commit_executed_intent(intent, result)

    def sign_challenge_nonce(self, challenge: Dict[str, Any]) -> Dict[str, Any]:
        """Produces a cryptographic Proof-of-Freshness + Runtime State Attestation response."""
        last_hash = self.calculate_entry_hash(self.audit_log[-1]) if self.audit_log else _GENESIS_HASH
        response_body: Dict[str, Any] = {
            "vaa_challenge_response": "1.0",
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "sequence_number": self.sequence_number,
            "nonce": challenge["nonce"],
            "system_prompt_hash": self.system_prompt_hash,
            "tool_registry_hash": self.tool_registry_hash,
            "last_entry_hash": last_hash,
        }

        solve_func = getattr(self, "solve_challenge", None)
        if callable(solve_func) and "question" in challenge:
            response_body["behavioral_answer"] = str(solve_func(challenge["question"])).strip()

        jws = jws_sign_eddsa(
            response_body,
            self._private_key,
            typ="vaa-challenge+jws",
            kid=self.get_jwk_thumbprint(),
        )
        return {"payload": response_body, "jws": jws}

    def verify_log_chain(self, public_key: Optional[ed25519.Ed25519PublicKey] = None) -> bool:
        """Verifies RFC 8785 hash chaining, sequence monotonicity, and Ed25519 signatures."""
        verifier_key = public_key or self._public_key
        for i, entry in enumerate(self.audit_log):
            expected_prev_hash = _GENESIS_HASH if i == 0 else self.calculate_entry_hash(self.audit_log[i - 1])
            if entry.get("previous_hash") != expected_prev_hash:
                raise LogChainException(
                    f"Hash chain broken at index {i}. Expected previous hash "
                    f"'{expected_prev_hash}', got '{entry.get('previous_hash')}'"
                )

            if "sequence_number" in entry and entry["sequence_number"] != i + 1:
                raise LogChainException(
                    f"Sequence monotonicity violated at index {i}: expected {i + 1}, got {entry['sequence_number']}."
                )

            signature_hex = entry.get("signature")
            if not signature_hex:
                raise LogChainException(f"Missing signature at index {i}.")

            content = self._strip_envelope_fields(entry)
            canonical_bytes = canonicalize_json(content)
            try:
                sig_bytes = bytes.fromhex(signature_hex)
                verifier_key.verify(sig_bytes, canonical_bytes)
            except (ValueError, InvalidSignature) as exc:
                raise LogChainException(f"Invalid signature at index {i}: {exc}") from exc

        return True
