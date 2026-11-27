"""VAA v1.0 Attestation & Certification Authority (CA).

Issues RFC 7800 Proof-of-Possession (PoP) Workload Identity Tokens (`vaa+jwt`)
bound to SPIFFE-compatible Agent IDs and Ed25519 signing keys, with anti-spoofing
PoP enrollment, key rotation, and real-time revocation.
"""

from __future__ import annotations

import hmac
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from agentseal.canonical import (
    SignatureVerificationError,
    b64url_decode,
    canonicalize_json,
    compute_jwk_thumbprint,
    ed25519_public_key_to_jwk,
    jwk_to_ed25519_public_key,
    jws_sign_eddsa,
    jws_verify_eddsa,
)


class CAException(Exception):
    """Raised when CA enrollment, issuance, verification, or revocation fails."""


@dataclass
class AgentRegistrationRecord:
    """Authoritative CA record for an enrolled Non-Human Identity (NHI)."""

    agent_id: str
    spiffe_id: str
    public_key_pem: str
    public_key_jwk: Dict[str, str]
    jkt: str
    registered_at: float
    manifest_hash: Optional[str] = None
    scopes: List[str] = field(default_factory=list)
    key_version: int = 1


class CertificationAuthority:
    """VAA v1.0 Workload Identity & Attestation Authority.

    Signs `vaa+jwt` Proof-of-Possession SVIDs using Ed25519 (`EdDSA`), embedding
    RFC 7800 `cnf` (`jwk` + RFC 7638 `jkt`) claims to cryptographically bind
    workload credentials to the agent's private signing key.
    """

    def __init__(
        self,
        trust_domain: str = "agentseal.local",
        require_enrollment_ticket: bool = False,
        clock_skew_seconds: int = 5,
    ) -> None:
        self.trust_domain = trust_domain
        self.issuer = f"spiffe://{trust_domain}/ca"
        self.require_enrollment_ticket = require_enrollment_ticket
        self.clock_skew_seconds = clock_skew_seconds

        self._private_key = ed25519.Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self.ca_jwk = ed25519_public_key_to_jwk(self._public_key)
        self.ca_kid = compute_jwk_thumbprint(self.ca_jwk)

        # Authoritative registry: normalized agent_id -> registration record
        self._records: Dict[str, AgentRegistrationRecord] = {}
        self._pubkey_cache: Dict[str, ed25519.Ed25519PublicKey] = {}
        # Legacy PEM map view for inspection / compatibility
        self.registered_agents: Dict[str, str] = {}

        # Revocation state: revoked agent IDs, revoked JWT `jti` IDs, and raw token strings
        self.revoked_agents: Set[str] = set()
        self.revoked_jtis: Set[str] = set()
        self.revoked_tokens: Set[str] = set()

        # One-time bootstrap enrollment tickets: ticket_id -> (agent_id, secret, expires_at)
        self._enrollment_tickets: Dict[str, tuple[str, str, float]] = {}

    def normalize_spiffe_id(self, agent_id: str) -> str:
        """Normalizes an agent identifier to a SPIFFE ID URI."""
        if not agent_id or not isinstance(agent_id, str):
            raise CAException("Agent ID must be a non-empty string.")
        if agent_id.startswith("spiffe://"):
            return agent_id
        clean = agent_id.strip().strip("/")
        return f"spiffe://{self.trust_domain}/agent/{clean}"

    @staticmethod
    def _pem_to_ed25519_public_key(public_key_pem: str) -> ed25519.Ed25519PublicKey:
        try:
            loaded = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        except Exception as exc:
            raise CAException(f"Invalid public key PEM: {exc}") from exc
        if not isinstance(loaded, ed25519.Ed25519PublicKey):
            raise CAException("Agent public key must be an Ed25519 public key.")
        return loaded

    def create_enrollment_ticket(self, agent_id: str, ttl_seconds: int = 300) -> Dict[str, Any]:
        """Issues a one-time bootstrap ticket for authenticated agent enrollment."""
        if agent_id in self.revoked_agents or self.normalize_spiffe_id(agent_id) in self.revoked_agents:
            raise CAException(f"Cannot issue enrollment ticket for revoked agent {agent_id}.")
        ticket_id = str(uuid.uuid4())
        secret = secrets.token_urlsafe(32)
        nonce = secrets.token_hex(16)
        expires_at = time.time() + ttl_seconds
        self._enrollment_tickets[ticket_id] = (agent_id, f"{secret}:{nonce}", expires_at)
        return {
            "ticket_id": ticket_id,
            "secret": secret,
            "nonce": nonce,
            "agent_id": agent_id,
            "expires_at": expires_at,
        }

    def enroll_agent_with_pop(
        self,
        agent_id: str,
        public_key_pem: str,
        pop_nonce: str,
        pop_signature_b64: str,
        *,
        ticket_id: Optional[str] = None,
        ticket_secret: Optional[str] = None,
        manifest_hash: Optional[str] = None,
        scopes: Optional[List[str]] = None,
    ) -> AgentRegistrationRecord:
        """Registers an agent after verifying cryptographic Proof-of-Possession (PoP).

        Prevents Sybil key-overwrite attacks and proves the enrolling workload
        actually holds the private key corresponding to `public_key_pem`.
        """
        spiffe_id = self.normalize_spiffe_id(agent_id)
        if agent_id in self.revoked_agents or spiffe_id in self.revoked_agents:
            raise CAException(f"Cannot register agent {agent_id}: permanently blacklisted/revoked.")

        if agent_id in self._records:
            raise CAException(
                f"Agent {agent_id} is already registered. Use rotate_agent_key() with PoP to rotate keys."
            )

        if self.require_enrollment_ticket or ticket_id is not None:
            if not ticket_id or ticket_id not in self._enrollment_tickets:
                raise CAException("Missing or invalid bootstrap enrollment ticket.")
            bound_agent, secret_and_nonce, exp_ts = self._enrollment_tickets.pop(ticket_id)
            expected_secret, expected_nonce = secret_and_nonce.split(":", 1)
            if time.time() > exp_ts:
                raise CAException("Bootstrap enrollment ticket has expired.")
            if bound_agent != agent_id:
                raise CAException("Enrollment ticket is bound to a different agent_id.")
            if not ticket_secret or not hmac.compare_digest(ticket_secret, expected_secret):
                raise CAException("Invalid bootstrap enrollment ticket secret.")
            if pop_nonce != expected_nonce:
                raise CAException("PoP nonce does not match enrollment ticket challenge.")

        pubkey = self._pem_to_ed25519_public_key(public_key_pem)
        jwk = ed25519_public_key_to_jwk(pubkey)
        jkt = compute_jwk_thumbprint(jwk)

        pop_message = canonicalize_json(
            {
                "action": "vaa-enroll-v1",
                "agent_id": agent_id,
                "jkt": jkt,
                "nonce": pop_nonce,
                "spiffe_id": spiffe_id,
            }
        )
        try:
            sig_bytes = b64url_decode(pop_signature_b64)
            pubkey.verify(sig_bytes, pop_message)
        except (SignatureVerificationError, InvalidSignature) as exc:
            raise CAException(f"Enrollment Proof-of-Possession signature invalid: {exc}") from exc

        record = AgentRegistrationRecord(
            agent_id=agent_id,
            spiffe_id=spiffe_id,
            public_key_pem=public_key_pem,
            public_key_jwk=jwk,
            jkt=jkt,
            registered_at=time.time(),
            manifest_hash=manifest_hash,
            scopes=list(scopes or []),
        )
        self._records[agent_id] = record
        self.registered_agents[agent_id] = public_key_pem
        return record

    def register_agent(
        self,
        agent_id: str,
        public_key_pem: str,
        *,
        manifest_hash: Optional[str] = None,
        scopes: Optional[List[str]] = None,
    ) -> AgentRegistrationRecord:
        """Registers an agent's identity and Ed25519 public key (local SDK convenience).

        Strictly blocks silent overwrite of an already-registered agent identity.
        """
        if self.require_enrollment_ticket:
            raise CAException("CA requires authenticated PoP enrollment via enroll_agent_with_pop().")
        spiffe_id = self.normalize_spiffe_id(agent_id)
        if agent_id in self.revoked_agents or spiffe_id in self.revoked_agents:
            raise CAException(f"Cannot register agent {agent_id}: it has been permanently blacklisted/revoked.")
        if agent_id in self._records:
            existing = self._records[agent_id]
            if existing.public_key_pem != public_key_pem:
                raise CAException(
                    f"Agent {agent_id} is already registered with a different public key; overwrite denied."
                )
            return existing

        pubkey = self._pem_to_ed25519_public_key(public_key_pem)
        jwk = ed25519_public_key_to_jwk(pubkey)
        jkt = compute_jwk_thumbprint(jwk)
        record = AgentRegistrationRecord(
            agent_id=agent_id,
            spiffe_id=spiffe_id,
            public_key_pem=public_key_pem,
            public_key_jwk=jwk,
            jkt=jkt,
            registered_at=time.time(),
            manifest_hash=manifest_hash,
            scopes=list(scopes or []),
        )
        self._records[agent_id] = record
        self.registered_agents[agent_id] = public_key_pem
        return record

    def rotate_agent_key(
        self,
        agent_id: str,
        new_public_key_pem: str,
        old_key_signature_b64: str,
        new_key_pop_signature_b64: str,
    ) -> AgentRegistrationRecord:
        """Cryptographically rotates an agent's signing key using dual PoP signatures."""
        if agent_id not in self._records or agent_id in self.revoked_agents:
            raise CAException(f"Cannot rotate key for unregistered or revoked agent {agent_id}.")
        record = self._records[agent_id]
        old_pubkey = jwk_to_ed25519_public_key(record.public_key_jwk)
        new_pubkey = self._pem_to_ed25519_public_key(new_public_key_pem)
        new_jwk = ed25519_public_key_to_jwk(new_pubkey)
        new_jkt = compute_jwk_thumbprint(new_jwk)

        rotation_stmt = canonicalize_json(
            {
                "action": "vaa-rotate-v1",
                "agent_id": agent_id,
                "new_jkt": new_jkt,
                "old_jkt": record.jkt,
                "version": record.key_version + 1,
            }
        )
        try:
            old_pubkey.verify(b64url_decode(old_key_signature_b64), rotation_stmt)
            new_pubkey.verify(b64url_decode(new_key_pop_signature_b64), rotation_stmt)
        except (SignatureVerificationError, InvalidSignature) as exc:
            raise CAException(f"Key rotation dual Proof-of-Possession failed: {exc}") from exc

        record.public_key_pem = new_public_key_pem
        record.public_key_jwk = new_jwk
        record.jkt = new_jkt
        record.key_version += 1
        self.registered_agents[agent_id] = new_public_key_pem
        return record

    def issue_token(
        self,
        agent_id: str,
        lifetime_seconds: int = 3600,
        *,
        manifest_hash: Optional[str] = None,
        scopes: Optional[List[str]] = None,
    ) -> str:
        """Issues an RFC 7800 PoP-bound `vaa+jwt` signed with EdDSA (Ed25519)."""
        if agent_id not in self._records:
            raise CAException(f"Agent {agent_id} is not registered with the CA.")
        record = self._records[agent_id]
        if agent_id in self.revoked_agents or record.spiffe_id in self.revoked_agents:
            raise CAException(f"Agent {agent_id} is revoked and cannot be issued tokens.")

        if lifetime_seconds <= 0:
            raise CAException("Token lifetime_seconds must be positive.")

        now = int(time.time())
        effective_manifest = manifest_hash if manifest_hash is not None else record.manifest_hash
        effective_scopes = scopes if scopes is not None else record.scopes

        payload: Dict[str, Any] = {
            "iss": self.issuer,
            "sub": agent_id,
            "spiffe_id": record.spiffe_id,
            "iat": now,
            "nbf": now,
            "exp": now + lifetime_seconds,
            "jti": str(uuid.uuid4()),
            "cnf": {
                "jwk": record.public_key_jwk,
                "jkt": record.jkt,
            },
            # Preserved for backward-compatible inspection
            "agent_pubkey": record.public_key_pem,
            "vaa": {
                "version": "1.0",
                "key_version": record.key_version,
                "manifest_hash": effective_manifest,
                "scopes": effective_scopes,
            },
        }
        return jws_sign_eddsa(payload, self._private_key, typ="vaa+jwt", kid=self.ca_kid)

    def verify_token(self, token: str) -> Dict[str, Any]:
        """Verifies a `vaa+jwt` token's EdDSA signature, lifetime, PoP binding, and revocation state."""
        if not token or not isinstance(token, str):
            raise CAException("Missing or malformed token.")
        if token in self.revoked_tokens:
            raise CAException("Token has been revoked.")

        try:
            _, payload = jws_verify_eddsa(token, self._public_key, expected_typ="vaa+jwt")
        except SignatureVerificationError as exc:
            raise CAException(f"Invalid token: {exc}") from exc

        now = time.time()
        exp = payload.get("exp")
        nbf = payload.get("nbf", 0)
        if not isinstance(exp, (int, float)) or now > exp + self.clock_skew_seconds:
            raise CAException("Token has expired.")
        if now + self.clock_skew_seconds < nbf:
            raise CAException("Token is not yet valid (nbf).")

        if payload.get("iss") != self.issuer:
            raise CAException(f"Untrusted token issuer: {payload.get('iss')!r}")

        jti = payload.get("jti")
        if not jti or jti in self.revoked_jtis:
            raise CAException("Token has been revoked.")

        agent_id = payload.get("sub")
        spiffe_id = payload.get("spiffe_id")
        if not agent_id or agent_id in self.revoked_agents or spiffe_id in self.revoked_agents:
            raise CAException(f"Agent identity {agent_id} is revoked.")

        record = self._records.get(agent_id)
        if not record:
            raise CAException(f"Agent identity {agent_id} is not registered.")

        cnf = payload.get("cnf", {})
        if cnf.get("jkt") != record.jkt or payload.get("agent_pubkey") != record.public_key_pem:
            raise CAException("Token public key binding does not match current registered key.")

        return payload

    def get_agent_public_key_from_token(self, token: str) -> tuple[Dict[str, Any], ed25519.Ed25519PublicKey]:
        """Verifies a `vaa+jwt` token and returns `(claims, bound_ed25519_public_key)`."""
        claims = self.verify_token(token)
        jkt = claims["cnf"]["jkt"]
        cached = self._pubkey_cache.get(jkt)
        if cached is not None:
            return claims, cached
        jwk = claims["cnf"]["jwk"]
        try:
            pubkey = jwk_to_ed25519_public_key(jwk)
        except SignatureVerificationError as exc:
            raise CAException(f"Corrupted cnf.jwk in token: {exc}") from exc
        self._pubkey_cache[jkt] = pubkey
        return claims, pubkey

    def revoke_agent(self, agent_id: str) -> None:
        """Permanently revokes an agent's identity across all active tokens."""
        spiffe_id = self.normalize_spiffe_id(agent_id)
        self.revoked_agents.add(agent_id)
        self.revoked_agents.add(spiffe_id)
        self._records.pop(agent_id, None)
        self.registered_agents.pop(agent_id, None)

    def revoke_token(self, token: str) -> None:
        """Revokes a specific JWT instance (both raw string and decoded `jti` if valid)."""
        self.revoked_tokens.add(token)
        try:
            _, payload = jws_verify_eddsa(token, self._public_key, expected_typ="vaa+jwt")
            if "jti" in payload:
                self.revoked_jtis.add(payload["jti"])
        except SignatureVerificationError:
            pass

    def revoke_jti(self, jti: str) -> None:
        """Revokes a token by its unique `jti` claim."""
        self.revoked_jtis.add(jti)

    def export_signed_crl(self) -> str:
        """Exports a cryptographically signed Revocation List (`vaa-crl+jws`)."""
        crl_payload = {
            "iss": self.issuer,
            "iat": int(time.time()),
            "revoked_agents": sorted(self.revoked_agents),
            "revoked_jtis": sorted(self.revoked_jtis),
        }
        return jws_sign_eddsa(crl_payload, self._private_key, typ="vaa-crl+jws", kid=self.ca_kid)
