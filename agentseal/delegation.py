"""VAA v1.0 Multi-Agent Collaborative Attestation, Scope-Attenuated Delegation, and Signed A2A Agent Cards.

Implements IETF WIMSE / RFC 8693 / Google A2A-aligned multi-agent security primitives:
1. `AgentCard` (`vaa-agent-card+jws`): Ed25519-signed capability & workload identity
   advertisement cross-verified against an authoritative CA `vaa+jwt` PoP SVID.
2. `DelegationToken` (`vaa-delegation+jws`): Cryptographically hash-chained, RFC 8785 (JCS)
   canonicalized multi-hop delegation tokens (`Planner -> Coder -> Executor`).
3. `DelegationChainVerifier`: Enforces monotonic scope & constraint attenuation, monotonic
   TTL bounds (`exp <= parent_exp`), `max_depth` limits, cycle & Sybil key-collusion freedom,
   upstream Verifier behavioral receipt lineage (`vaa-receipt+jws` + RFC 9162 Merkle inclusion),
   and real-time cascading revocation across all ancestor agents and token `jti`s.
4. `DelegatedExecutionGate`: Pre-execution Policy Enforcement Point (PEP) validating the full
   delegation chain and the final Executor's signed `ActionIntent` before any tool runs.
"""

from __future__ import annotations

import copy
import posixpath
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set

from cryptography.hazmat.primitives.asymmetric import ed25519

from agentseal.agent import Agent
from agentseal.attestation import (
    BehavioralAttestationEngine,
)
from agentseal.ca import CAException, CertificationAuthority
from agentseal.canonical import (
    SignatureVerificationError,
    canonicalize_json,
    compute_jwk_thumbprint,
    jcs_sha256_hex,
    jwk_to_ed25519_public_key,
    jws_sign_eddsa,
    jws_verify_eddsa,
    sha256_hex,
)
from agentseal.runtime import SealedAgentRuntime
from agentseal.transparency import MerkleTransparencyLog, TransparencyLogError


class DelegationError(Exception):
    """Base exception raised when A2A AgentCard or multi-hop delegation verification fails."""


class AgentCardVerificationError(DelegationError):
    """Raised when a `vaa-agent-card+jws` fails signature, SVID binding, or capability checks."""


class ScopeEscalationError(DelegationError):
    """Raised when a delegation hop or tool intent escalates scopes or loosens constraints."""


class DelegationDepthError(DelegationError):
    """Raised when delegation hop `depth` or `max_depth` bounds are violated."""


class DelegationCycleError(DelegationError):
    """Raised when a delegation cycle (`A -> B -> A`), self-delegation, or key collusion occurs."""


class DelegationExpirationError(DelegationError):
    """Raised when a delegation token is expired, premature, or escalates parent TTL (`exp`)."""


class UpstreamLineageError(DelegationError):
    """Raised when upstream Verifier receipt (`vaa-receipt+jws`) or Merkle proof fails validation."""


class CascadingRevocationError(DelegationError):
    """Raised when any ancestor agent, SVID, or delegation `jti` in the chain is revoked."""


_SQL_MUTATION_RE = re.compile(
    r"\b(drop|delete|truncate|alter|update|insert|grant|revoke|exec|execute|xp_cmdshell|into\s+outfile)\b",
    re.IGNORECASE,
)


def hash_jws_token(compact_jws: str) -> str:
    """Computes the lowercase SHA-256 hex digest of a compact JWS string (`vaa+jwt` or `vaa-delegation+jws`)."""
    if not isinstance(compact_jws, str) or compact_jws.count(".") != 2:
        raise DelegationError("Compact JWS token must be a 3-segment dot-separated string.")
    return sha256_hex(compact_jws.encode("ascii"))


def compute_receipt_hash(vaa_receipt: Dict[str, Any]) -> str:
    """Computes the canonical RFC 8785 SHA-256 hash of a Verifier `vaa-receipt+jws` envelope.

    Hashes the exact core Merkle leaf object `{"receipt": ..., "receipt_jws": ...}` produced
    by `BehavioralAttestationEngine` so the digest matches the RFC 9162 log entry payload.
    """
    if not isinstance(vaa_receipt, dict) or "receipt" not in vaa_receipt or "receipt_jws" not in vaa_receipt:
        raise UpstreamLineageError("Malformed VAA receipt envelope: expected 'receipt' and 'receipt_jws'.")
    core_envelope = {
        "receipt": vaa_receipt["receipt"],
        "receipt_jws": vaa_receipt["receipt_jws"],
    }
    return jcs_sha256_hex(core_envelope)


def _normalize_prefix(prefix: str) -> str:
    cleaned = prefix.replace("\\", "/")
    norm = posixpath.normpath("/" + cleaned.lstrip("/"))
    return norm.rstrip("/") or "/"


def _is_subpath(child_path: str, allowed_prefix: str) -> bool:
    norm_child = _normalize_prefix(child_path)
    norm_parent = _normalize_prefix(allowed_prefix)
    if norm_parent == "/":
        return True
    return norm_child == norm_parent or norm_child.startswith(norm_parent + "/")


def _merge_and_verify_constraints(
    parent_constraints: Dict[str, Any],
    child_constraints: Dict[str, Any],
) -> Dict[str, Any]:
    """Enforces monotonic constraint attenuation from parent hop to child hop.

    Child constraints may tighten parent constraints (smaller numeric bounds, narrower
    path prefixes, additional pinned arguments, enabling `read_only_sql`), but MUST NOT
    loosen or contradict any parent constraint.
    """
    if not isinstance(parent_constraints, dict) or not isinstance(child_constraints, dict):
        raise ScopeEscalationError("Delegation constraints must be JSON objects.")

    merged: Dict[str, Any] = copy.deepcopy(parent_constraints)

    # 1. Numeric upper bounds: child bound must be <= parent bound
    parent_bounds = parent_constraints.get("max_numeric_bounds", {})
    child_bounds = child_constraints.get("max_numeric_bounds", {})
    if parent_bounds or child_bounds:
        if not isinstance(parent_bounds, dict) or not isinstance(child_bounds, dict):
            raise ScopeEscalationError("'max_numeric_bounds' must be a mapping of parameter -> number.")
        effective_bounds = dict(parent_bounds)
        for key, child_val in child_bounds.items():
            if not isinstance(child_val, (int, float)) or isinstance(child_val, bool):
                raise ScopeEscalationError(f"Numeric bound for '{key}' must be int or float.")
            if key in effective_bounds and float(child_val) > float(effective_bounds[key]):
                raise ScopeEscalationError(
                    f"Constraint escalation on '{key}': child max {child_val} exceeds parent max {effective_bounds[key]}."
                )
            effective_bounds[key] = float(child_val) if key not in effective_bounds else min(
                float(effective_bounds[key]), float(child_val)
            )
        merged["max_numeric_bounds"] = effective_bounds

    # 2. Allowed workspace path prefixes: every child prefix must be inside a parent prefix
    parent_prefixes = parent_constraints.get("allowed_path_prefixes")
    child_prefixes = child_constraints.get("allowed_path_prefixes")
    if child_prefixes is not None:
        if not isinstance(child_prefixes, list) or not all(isinstance(p, str) for p in child_prefixes):
            raise ScopeEscalationError("'allowed_path_prefixes' must be a list of path strings.")
        if parent_prefixes is not None:
            if not child_prefixes:
                raise ScopeEscalationError("Child cannot clear non-empty parent 'allowed_path_prefixes'.")
            for cp in child_prefixes:
                if ".." in cp.replace("\\", "/").split("/") or not any(
                    _is_subpath(cp, pp) for pp in parent_prefixes
                ):
                    raise ScopeEscalationError(
                        f"Constraint escalation: child path prefix '{cp}' escapes parent prefixes {parent_prefixes}."
                    )
        merged["allowed_path_prefixes"] = list(child_prefixes)

    # 3. Pinned argument values: child cannot overwrite a parent-pinned argument
    parent_pinned = parent_constraints.get("pinned_arguments", {})
    child_pinned = child_constraints.get("pinned_arguments", {})
    if parent_pinned or child_pinned:
        if not isinstance(parent_pinned, dict) or not isinstance(child_pinned, dict):
            raise ScopeEscalationError("'pinned_arguments' must be a JSON object.")
        effective_pinned = copy.deepcopy(parent_pinned)
        for key, val in child_pinned.items():
            if key in effective_pinned and canonicalize_json(effective_pinned[key]) != canonicalize_json(val):
                raise ScopeEscalationError(
                    f"Constraint escalation: child overrides parent pinned argument '{key}'."
                )
            effective_pinned[key] = val
        merged["pinned_arguments"] = effective_pinned

    # 4. Read-only SQL lock: once enabled by an ancestor, no downstream hop can disable it
    if parent_constraints.get("read_only_sql") is True:
        if child_constraints.get("read_only_sql") is False:
            raise ScopeEscalationError("Constraint escalation: child cannot disable parent 'read_only_sql=True'.")
        merged["read_only_sql"] = True
    elif "read_only_sql" in child_constraints:
        if not isinstance(child_constraints["read_only_sql"], bool):
            raise ScopeEscalationError("'read_only_sql' constraint must be boolean.")
        merged["read_only_sql"] = child_constraints["read_only_sql"]

    # Preserve any additional custom constraint keys if unchanged, rejecting conflicting overrides
    for extra_key, extra_val in child_constraints.items():
        if extra_key in ("max_numeric_bounds", "allowed_path_prefixes", "pinned_arguments", "read_only_sql"):
            continue
        if extra_key in parent_constraints and canonicalize_json(parent_constraints[extra_key]) != canonicalize_json(
            extra_val
        ):
            raise ScopeEscalationError(
                f"Constraint escalation: child attempted to mutate custom parent constraint '{extra_key}'."
            )
        merged[extra_key] = copy.deepcopy(extra_val)

    return merged


def _enforce_constraints_on_arguments(
    tool_name: str,
    arguments: Dict[str, Any],
    constraints: Dict[str, Any],
    *,
    tool_param_names: Optional[Set[str]] = None,
) -> None:
    """Enforces accumulated delegation chain constraints against final `ActionIntent` arguments."""
    if not constraints:
        return

    for key, upper_bound in constraints.get("max_numeric_bounds", {}).items():
        if key in arguments:
            raw_val = arguments[key]
            if isinstance(raw_val, bool):
                raise ScopeEscalationError(f"Argument '{key}' for '{tool_name}' must be numeric.")
            try:
                numeric_val = float(raw_val)
            except (TypeError, ValueError) as exc:
                raise ScopeEscalationError(f"Argument '{key}' for '{tool_name}' must be numeric.") from exc
            if numeric_val > float(upper_bound):
                raise ScopeEscalationError(
                    f"Delegated constraint violation on '{tool_name}': '{key}'={numeric_val} exceeds delegated max {upper_bound}."
                )

    allowed_prefixes = constraints.get("allowed_path_prefixes")
    if allowed_prefixes:
        for key, val in arguments.items():
            if isinstance(val, str) and ("path" in key.lower() or "file" in key.lower()):
                cleaned = val.replace("\\", "/")
                if ".." in cleaned.split("/") or not any(_is_subpath(cleaned, p) for p in allowed_prefixes):
                    raise ScopeEscalationError(
                        f"Delegated constraint violation on '{tool_name}': path '{val}' escapes {allowed_prefixes}."
                    )

    pinned_args = constraints.get("pinned_arguments", {})
    for key, expected_val in pinned_args.items():
        applies_to_tool = (key in arguments) or (tool_param_names is None) or (key in tool_param_names)
        if not applies_to_tool:
            continue
        if key not in arguments or canonicalize_json(arguments[key]) != canonicalize_json(expected_val):
            raise ScopeEscalationError(
                f"Delegated constraint violation on '{tool_name}': argument '{key}' must equal pinned value {expected_val!r}."
            )

    if constraints.get("read_only_sql") is True:
        for val in arguments.values():
            if isinstance(val, str) and _SQL_MUTATION_RE.search(val):
                raise ScopeEscalationError(
                    f"Delegated constraint violation on '{tool_name}': mutating SQL blocked by delegated read_only_sql."
                )


# ---------------------------------------------------------------------------
# 1. Signed A2A Agent Card (`vaa-agent-card+jws`)
# ---------------------------------------------------------------------------


@dataclass
class AgentCard:
    """Signed A2A capability & workload identity advertisement (`vaa-agent-card+jws`).

    Binds advertised A2A capabilities and `allowed_tools` to an agent's SPIFFE ID and
    Ed25519 Proof-of-Possession key (`jwk`/`jkt`), cross-verified against a CA `vaa+jwt` SVID.
    """

    agent_id: str
    spiffe_id: str
    jwk: Dict[str, str]
    jkt: str
    capabilities: List[str]
    allowed_tools: List[str]
    vaa_version: str = "1.0"
    issued_at: int = field(default_factory=lambda: int(time.time()))
    expires_at: int = field(default_factory=lambda: int(time.time()) + 3600)
    jws: Optional[str] = None
    svid_token: Optional[str] = None

    def to_payload(self) -> Dict[str, Any]:
        """Returns the canonical signable JSON payload of the AgentCard."""
        return {
            "agent_id": self.agent_id,
            "spiffe_id": self.spiffe_id,
            "jwk": dict(self.jwk),
            "jkt": self.jkt,
            "capabilities": list(self.capabilities),
            "allowed_tools": list(self.allowed_tools),
            "vaa_version": self.vaa_version,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def card_hash(self) -> str:
        """Computes the RFC 8785 (JCS) SHA-256 digest of the AgentCard payload."""
        return jcs_sha256_hex(self.to_payload())

    def sign(self, private_key: ed25519.Ed25519PrivateKey) -> str:
        """Signs the canonical AgentCard payload with Ed25519 (`typ='vaa-agent-card+jws'`)."""
        self.jws = jws_sign_eddsa(
            self.to_payload(),
            private_key,
            typ="vaa-agent-card+jws",
            kid=self.jkt,
        )
        return self.jws

    def to_jws(self) -> str:
        """Returns the signed compact `vaa-agent-card+jws` string."""
        if not self.jws:
            raise AgentCardVerificationError("AgentCard has not been signed yet.")
        return self.jws

    def to_dict(self) -> Dict[str, Any]:
        """Serializes the AgentCard envelope (`card`, `jws`, and optional `svid`)."""
        out: Dict[str, Any] = {
            "card": self.to_payload(),
            "jws": self.to_jws(),
        }
        if self.svid_token is not None:
            out["svid"] = self.svid_token
        return out

    @classmethod
    def create(
        cls,
        agent: Agent,
        ca: CertificationAuthority,
        *,
        capabilities: Sequence[str],
        allowed_tools: Optional[Sequence[str]] = None,
        ttl_seconds: int = 3600,
        svid_token: Optional[str] = None,
        issued_at: Optional[int] = None,
        expires_at: Optional[int] = None,
    ) -> AgentCard:
        """Creates and signs an `AgentCard` for an enrolled `Agent` backed by a CA `vaa+jwt` SVID."""
        effective_svid = svid_token if svid_token is not None else agent.token
        if not effective_svid:
            raise AgentCardVerificationError(
                f"Agent '{agent.agent_id}' lacks a CA vaa+jwt SVID; authenticate with the CA first."
            )

        try:
            svid_claims = ca.verify_token(effective_svid)
        except CAException as exc:
            if "revoked" in str(exc).lower():
                raise CascadingRevocationError(f"Cannot create AgentCard with revoked SVID: {exc}") from exc
            raise AgentCardVerificationError(f"Invalid CA SVID for AgentCard creation: {exc}") from exc

        svid_scopes = list(svid_claims.get("vaa", {}).get("scopes") or [])
        effective_tools = list(allowed_tools) if allowed_tools is not None else svid_scopes

        now = int(time.time()) if issued_at is None else int(issued_at)
        if expires_at is not None:
            effective_exp = int(expires_at)
        else:
            svid_exp = int(svid_claims["exp"])
            effective_exp = min(now + ttl_seconds, svid_exp)

        jwk = agent.get_public_key_jwk()
        jkt = compute_jwk_thumbprint(jwk)
        spiffe_id = ca.normalize_spiffe_id(agent.agent_id)

        card = cls(
            agent_id=agent.agent_id,
            spiffe_id=spiffe_id,
            jwk=jwk,
            jkt=jkt,
            capabilities=list(capabilities),
            allowed_tools=effective_tools,
            vaa_version="1.0",
            issued_at=now,
            expires_at=effective_exp,
            svid_token=effective_svid,
        )
        card.sign(agent._private_key)
        return card

    @classmethod
    def verify(
        cls,
        card_or_jws: AgentCard | str | Dict[str, Any],
        *,
        ca: CertificationAuthority,
        svid_token: Optional[str] = None,
        clock_skew_seconds: int = 5,
    ) -> AgentCard:
        """Verifies a `vaa-agent-card+jws` signature and cross-verifies it against a CA `vaa+jwt` SVID."""
        detached_payload: Optional[Dict[str, Any]] = None
        resolved_svid = svid_token

        if isinstance(card_or_jws, cls):
            jws_str = card_or_jws.to_jws()
            detached_payload = card_or_jws.to_payload()
            if resolved_svid is None:
                resolved_svid = card_or_jws.svid_token
        elif isinstance(card_or_jws, str):
            jws_str = card_or_jws
        elif isinstance(card_or_jws, dict):
            if "jws" not in card_or_jws or not isinstance(card_or_jws["jws"], str):
                raise AgentCardVerificationError("AgentCard dictionary missing 'jws' string.")
            jws_str = card_or_jws["jws"]
            if "card" in card_or_jws:
                if not isinstance(card_or_jws["card"], dict):
                    raise AgentCardVerificationError("Malformed 'card' object in AgentCard envelope.")
                detached_payload = card_or_jws["card"]
            if resolved_svid is None and isinstance(card_or_jws.get("svid"), str):
                resolved_svid = card_or_jws["svid"]
        else:
            raise AgentCardVerificationError(f"Unsupported AgentCard input type: {type(card_or_jws).__name__}.")

        if not resolved_svid:
            raise AgentCardVerificationError("Missing CA vaa+jwt SVID required to cross-verify AgentCard.")

        # 1. Verify CA vaa+jwt SVID and extract CA-bound Ed25519 public key (RFC 7800 PoP)
        try:
            svid_claims, bound_pubkey = ca.get_agent_public_key_from_token(resolved_svid)
        except CAException as exc:
            if "revoked" in str(exc).lower():
                raise CascadingRevocationError(f"AgentCard backing SVID or identity is revoked: {exc}") from exc
            raise AgentCardVerificationError(f"CA SVID cross-verification failed: {exc}") from exc

        # 2. Verify Ed25519 signature over JCS-encoded AgentCard (`typ='vaa-agent-card+jws'`)
        try:
            header, payload = jws_verify_eddsa(
                jws_str,
                bound_pubkey,
                expected_typ="vaa-agent-card+jws",
            )
        except SignatureVerificationError as exc:
            raise AgentCardVerificationError(f"AgentCard JWS signature verification failed: {exc}") from exc

        required_fields = {
            "agent_id",
            "spiffe_id",
            "jwk",
            "jkt",
            "capabilities",
            "allowed_tools",
            "vaa_version",
            "issued_at",
            "expires_at",
        }
        missing = required_fields - set(payload.keys())
        if missing:
            raise AgentCardVerificationError(f"AgentCard missing required claims: {sorted(missing)}.")

        if detached_payload is not None and canonicalize_json(detached_payload) != canonicalize_json(payload):
            raise AgentCardVerificationError("Detached AgentCard fields do not match signed JWS payload.")

        if payload.get("vaa_version") != "1.0":
            raise AgentCardVerificationError(f"Unsupported AgentCard vaa_version: {payload.get('vaa_version')!r}.")

        # 3. Cross-verify identity & PoP key thumbprint against authoritative CA SVID claims
        if payload["agent_id"] != svid_claims.get("sub"):
            raise AgentCardVerificationError(
                f"AgentCard identity spoofing detected: card agent_id='{payload['agent_id']}' "
                f"!= SVID sub='{svid_claims.get('sub')}'."
            )
        if payload["spiffe_id"] != svid_claims.get("spiffe_id"):
            raise AgentCardVerificationError(
                f"AgentCard SPIFFE ID mismatch: card='{payload['spiffe_id']}' "
                f"!= SVID='{svid_claims.get('spiffe_id')}'."
            )

        try:
            jwk_to_ed25519_public_key(payload["jwk"])
            computed_jkt = compute_jwk_thumbprint(payload["jwk"])
        except Exception as exc:
            raise AgentCardVerificationError(f"Invalid OKP Ed25519 JWK in AgentCard: {exc}") from exc

        svid_cnf = svid_claims.get("cnf", {})
        if (
            computed_jkt != payload["jkt"]
            or payload["jkt"] != svid_cnf.get("jkt")
            or canonicalize_json(payload["jwk"]) != canonicalize_json(svid_cnf.get("jwk"))
        ):
            raise AgentCardVerificationError("AgentCard JWK/jkt does not match CA SVID cnf binding.")

        if "kid" in header and header["kid"] != payload["jkt"]:
            raise AgentCardVerificationError("AgentCard JWS header 'kid' disagrees with payload 'jkt'.")

        # 4. Cross-verify advertised tools against CA-authorized scopes
        capabilities = payload["capabilities"]
        allowed_tools = payload["allowed_tools"]
        if not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities):
            raise AgentCardVerificationError("AgentCard 'capabilities' must be a list of strings.")
        if not isinstance(allowed_tools, list) or not all(isinstance(t, str) for t in allowed_tools):
            raise AgentCardVerificationError("AgentCard 'allowed_tools' must be a list of strings.")

        svid_scopes = set(svid_claims.get("vaa", {}).get("scopes") or [])
        overclaimed_tools = set(allowed_tools) - svid_scopes
        if overclaimed_tools:
            raise AgentCardVerificationError(
                f"AgentCard capability spoofing: advertised tools {sorted(overclaimed_tools)} "
                f"exceed CA SVID scopes {sorted(svid_scopes)}."
            )

        # 5. Validate card timestamps and ensure card does not outlive its backing CA SVID
        issued_at = payload["issued_at"]
        expires_at = payload["expires_at"]
        if (
            not isinstance(issued_at, (int, float))
            or not isinstance(expires_at, (int, float))
            or isinstance(issued_at, bool)
            or isinstance(expires_at, bool)
        ):
            raise AgentCardVerificationError("AgentCard 'issued_at' and 'expires_at' must be numeric timestamps.")

        now = time.time()
        if expires_at < issued_at:
            raise AgentCardVerificationError("AgentCard 'expires_at' precedes 'issued_at'.")
        if issued_at > now + clock_skew_seconds:
            raise AgentCardVerificationError("AgentCard 'issued_at' is in the future.")
        if now > expires_at + clock_skew_seconds:
            raise AgentCardVerificationError("AgentCard has expired.")
        if expires_at > float(svid_claims["exp"]) + clock_skew_seconds:
            raise AgentCardVerificationError("AgentCard 'expires_at' exceeds backing CA SVID expiration.")

        return cls(
            agent_id=payload["agent_id"],
            spiffe_id=payload["spiffe_id"],
            jwk=dict(payload["jwk"]),
            jkt=payload["jkt"],
            capabilities=list(capabilities),
            allowed_tools=list(allowed_tools),
            vaa_version=payload["vaa_version"],
            issued_at=int(issued_at),
            expires_at=int(expires_at),
            jws=jws_str,
            svid_token=resolved_svid,
        )


# ---------------------------------------------------------------------------
# 2. Scope-Attenuated Delegation Token (`vaa-delegation+jws`)
# ---------------------------------------------------------------------------


@dataclass
class DelegationToken:
    """Single hop in an RFC 8693 / IETF WIMSE VAA Delegation Chain (`vaa-delegation+jws`).

    Signs `{delegator_id, delegate_id, delegate_jkt, granted_scopes, constraints,
    parent_token_hash, upstream_receipt_hash, depth, max_depth, iat, exp, jti}`
    canonicalized under RFC 8785 (JCS) with the delegator's Ed25519 private key.
    """

    delegator_id: str
    delegate_id: str
    delegate_jkt: str
    granted_scopes: List[str]
    constraints: Dict[str, Any]
    parent_token_hash: str
    upstream_receipt_hash: Optional[str]
    depth: int
    max_depth: int
    iat: int
    exp: int
    jti: str = field(default_factory=lambda: str(uuid.uuid4()))
    jws: Optional[str] = None

    # Optional sidecar references carried for verifier convenience (excluded from signed 12-claim JCS body)
    delegator_svid: Optional[str] = field(default=None, repr=False)
    delegate_svid: Optional[str] = field(default=None, repr=False)
    upstream_receipt: Optional[Dict[str, Any]] = field(default=None, repr=False)

    REQUIRED_CLAIMS: tuple[str, ...] = (
        "delegator_id",
        "delegate_id",
        "delegate_jkt",
        "granted_scopes",
        "constraints",
        "parent_token_hash",
        "upstream_receipt_hash",
        "depth",
        "max_depth",
        "iat",
        "exp",
        "jti",
    )

    def to_payload(self) -> Dict[str, Any]:
        """Returns the exact 12-claim canonicalizable delegation payload."""
        return {
            "delegator_id": self.delegator_id,
            "delegate_id": self.delegate_id,
            "delegate_jkt": self.delegate_jkt,
            "granted_scopes": list(self.granted_scopes),
            "constraints": copy.deepcopy(self.constraints),
            "parent_token_hash": self.parent_token_hash,
            "upstream_receipt_hash": self.upstream_receipt_hash,
            "depth": self.depth,
            "max_depth": self.max_depth,
            "iat": self.iat,
            "exp": self.exp,
            "jti": self.jti,
        }

    @property
    def payload_hash(self) -> str:
        """Returns the RFC 8785 JCS SHA-256 hex digest of the 12 delegation claims."""
        return jcs_sha256_hex(self.to_payload())

    @property
    def token_hash(self) -> str:
        """Returns the SHA-256 hex digest of the signed compact `vaa-delegation+jws` token."""
        return hash_jws_token(self.to_jws())

    def sign(self, delegator_private_key: ed25519.Ed25519PrivateKey, *, kid: Optional[str] = None) -> str:
        """Signs the RFC 8785 canonicalized payload with Ed25519 (`typ='vaa-delegation+jws'`)."""
        self.jws = jws_sign_eddsa(
            self.to_payload(),
            delegator_private_key,
            typ="vaa-delegation+jws",
            kid=kid,
        )
        return self.jws

    def to_jws(self) -> str:
        if not self.jws:
            raise DelegationError("DelegationToken has not been signed.")
        return self.jws

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "claims": self.to_payload(),
            "jws": self.to_jws(),
        }
        if self.delegator_svid is not None:
            out["delegator_svid"] = self.delegator_svid
        if self.delegate_svid is not None:
            out["delegate_svid"] = self.delegate_svid
        if self.upstream_receipt is not None:
            out["upstream_receipt"] = self.upstream_receipt
        return out

    @classmethod
    def from_jws(
        cls,
        compact_jws: str,
        delegator_public_key: ed25519.Ed25519PublicKey,
    ) -> DelegationToken:
        """Verifies a compact `vaa-delegation+jws` against `delegator_public_key` and parses claims."""
        try:
            _, payload = jws_verify_eddsa(
                compact_jws,
                delegator_public_key,
                expected_typ="vaa-delegation+jws",
            )
        except SignatureVerificationError as exc:
            raise DelegationError(f"Invalid DelegationToken JWS signature: {exc}") from exc

        missing = set(cls.REQUIRED_CLAIMS) - set(payload.keys())
        if missing:
            raise DelegationError(f"DelegationToken missing required claims: {sorted(missing)}.")

        return cls(
            delegator_id=payload["delegator_id"],
            delegate_id=payload["delegate_id"],
            delegate_jkt=payload["delegate_jkt"],
            granted_scopes=list(payload["granted_scopes"]),
            constraints=copy.deepcopy(payload["constraints"]),
            parent_token_hash=payload["parent_token_hash"],
            upstream_receipt_hash=payload["upstream_receipt_hash"],
            depth=payload["depth"],
            max_depth=payload["max_depth"],
            iat=payload["iat"],
            exp=payload["exp"],
            jti=payload["jti"],
            jws=compact_jws,
        )

    @classmethod
    def issue(
        cls,
        *,
        delegator: Agent,
        delegate: Agent | AgentCard | str,
        granted_scopes: Sequence[str],
        delegate_jkt: Optional[str] = None,
        parent_token: Optional[DelegationToken | str] = None,
        delegator_svid: Optional[str] = None,
        delegate_svid: Optional[str] = None,
        upstream_receipt: Optional[Dict[str, Any]] = None,
        upstream_receipt_hash: Optional[str] = None,
        constraints: Optional[Dict[str, Any]] = None,
        depth: Optional[int] = None,
        max_depth: Optional[int] = None,
        ttl_seconds: int = 1800,
        iat: Optional[int] = None,
        exp: Optional[int] = None,
        jti: Optional[str] = None,
        parent_token_hash: Optional[str] = None,
    ) -> DelegationToken:
        """Constructs and signs a `DelegationToken` hop from `delegator` to `delegate`."""
        resolved_delegator_svid = delegator_svid if delegator_svid is not None else delegator.token
        resolved_delegate_svid = delegate_svid

        if isinstance(delegate, Agent):
            resolved_delegate_id = delegate.agent_id
            resolved_delegate_jkt = delegate_jkt if delegate_jkt is not None else delegate.get_jwk_thumbprint()
            if resolved_delegate_svid is None:
                resolved_delegate_svid = delegate.token
        elif isinstance(delegate, AgentCard):
            resolved_delegate_id = delegate.agent_id
            resolved_delegate_jkt = delegate_jkt if delegate_jkt is not None else delegate.jkt
            if resolved_delegate_svid is None:
                resolved_delegate_svid = delegate.svid_token
        elif isinstance(delegate, str):
            if not delegate_jkt:
                raise DelegationError("When 'delegate' is passed as a string ID, 'delegate_jkt' is required.")
            resolved_delegate_id = delegate
            resolved_delegate_jkt = delegate_jkt
        else:
            raise DelegationError(f"Unsupported delegate type: {type(delegate).__name__}.")

        now = int(time.time()) if iat is None else int(iat)

        # Resolve parent linkage, default depth, default max_depth, and safe default expiration
        if parent_token is None:
            if parent_token_hash is not None:
                resolved_parent_hash = parent_token_hash
            elif resolved_delegator_svid:
                resolved_parent_hash = hash_jws_token(resolved_delegator_svid)
            else:
                raise DelegationError("Root delegation hop requires a delegator SVID or explicit parent_token_hash.")
            resolved_depth = 1 if depth is None else depth
            resolved_max_depth = 3 if max_depth is None else max_depth
            default_exp = now + ttl_seconds
        elif isinstance(parent_token, cls):
            resolved_parent_hash = parent_token_hash if parent_token_hash is not None else parent_token.token_hash
            resolved_depth = (parent_token.depth + 1) if depth is None else depth
            resolved_max_depth = parent_token.max_depth if max_depth is None else max_depth
            default_exp = min(now + ttl_seconds, parent_token.exp)
        elif isinstance(parent_token, str):
            resolved_parent_hash = parent_token_hash if parent_token_hash is not None else hash_jws_token(parent_token)
            resolved_depth = 2 if depth is None else depth
            resolved_max_depth = 3 if max_depth is None else max_depth
            default_exp = now + ttl_seconds
        else:
            raise DelegationError(f"Unsupported parent_token type: {type(parent_token).__name__}.")

        resolved_exp = default_exp if exp is None else int(exp)

        if upstream_receipt_hash is not None:
            resolved_receipt_hash: Optional[str] = upstream_receipt_hash
        elif upstream_receipt is not None:
            resolved_receipt_hash = compute_receipt_hash(upstream_receipt)
        else:
            resolved_receipt_hash = None

        token = cls(
            delegator_id=delegator.agent_id,
            delegate_id=resolved_delegate_id,
            delegate_jkt=resolved_delegate_jkt,
            granted_scopes=list(granted_scopes),
            constraints=copy.deepcopy(constraints) if constraints is not None else {},
            parent_token_hash=resolved_parent_hash,
            upstream_receipt_hash=resolved_receipt_hash,
            depth=resolved_depth,
            max_depth=resolved_max_depth,
            iat=now,
            exp=resolved_exp,
            jti=jti if jti is not None else str(uuid.uuid4()),
            delegator_svid=resolved_delegator_svid,
            delegate_svid=resolved_delegate_svid,
            upstream_receipt=upstream_receipt,
        )
        token.sign(delegator._private_key, kid=delegator.get_jwk_thumbprint())
        return token


# ---------------------------------------------------------------------------
# 3. Delegation Chain Verifier (WIMSE / RFC 8693 Multi-Hop Validation)
# ---------------------------------------------------------------------------


@dataclass
class VerifiedDelegationChain:
    """Verified multi-hop delegation lineage and effective attenuated permissions."""

    root_delegator_id: str
    final_delegate_id: str
    final_delegate_jkt: str
    effective_scopes: Set[str]
    effective_constraints: Dict[str, Any]
    effective_exp: int
    depth: int
    max_depth: int
    actor_path: List[str]
    verified_hops: List[DelegationToken]
    upstream_receipt_hashes: List[Optional[str]]

    def to_rfc8693_act_claim(self, trust_domain: str = "agentseal.local") -> Dict[str, Any]:
        """Formats the verified delegation lineage as nested RFC 8693 Section 4.1 `act` claims."""
        # Actor path is [root_delegator, ..., intermediate, final_delegate].
        # RFC 8693 represents the current subject (`final_delegate`) with nested `act` claims
        # tracing back through each delegating ancestor to the root.
        nested_act: Optional[Dict[str, Any]] = None
        for agent_id in self.actor_path[:-1]:
            spiffe = agent_id if agent_id.startswith("spiffe://") else f"spiffe://{trust_domain}/agent/{agent_id}"
            claim: Dict[str, Any] = {"sub": agent_id, "spiffe_id": spiffe}
            if nested_act is not None:
                claim["act"] = nested_act
            nested_act = claim

        final_id = self.final_delegate_id
        final_spiffe = final_id if final_id.startswith("spiffe://") else f"spiffe://{trust_domain}/agent/{final_id}"
        out: Dict[str, Any] = {
            "sub": final_id,
            "spiffe_id": final_spiffe,
            "scope": " ".join(sorted(self.effective_scopes)),
            "exp": self.effective_exp,
        }
        if nested_act is not None:
            out["act"] = nested_act
        return out


class DelegationChainVerifier:
    """Verifies multi-hop `vaa-delegation+jws` chains against CA identity, scope, Merkle, and CRL state."""

    def __init__(
        self,
        ca: CertificationAuthority,
        *,
        verifier_public_key: Optional[ed25519.Ed25519PublicKey] = None,
        verifier_jwk: Optional[Dict[str, Any]] = None,
        attestation_engine: Optional[BehavioralAttestationEngine] = None,
        transparency_log: Optional[MerkleTransparencyLog] = None,
        log_public_key: Optional[ed25519.Ed25519PublicKey] = None,
        require_upstream_receipt: bool = True,
        require_merkle_inclusion: bool = False,
        clock_skew_seconds: int = 5,
    ) -> None:
        self.ca = ca
        self.attestation_engine = attestation_engine
        self.transparency_log = (
            transparency_log
            if transparency_log is not None
            else (attestation_engine.transparency_log if attestation_engine is not None else None)
        )

        if verifier_public_key is not None:
            self.verifier_public_key: Optional[ed25519.Ed25519PublicKey] = verifier_public_key
        elif verifier_jwk is not None:
            self.verifier_public_key = jwk_to_ed25519_public_key(verifier_jwk)
        elif attestation_engine is not None:
            self.verifier_public_key = attestation_engine.verifier_public_key
        else:
            self.verifier_public_key = None

        if log_public_key is not None:
            self.log_public_key: Optional[ed25519.Ed25519PublicKey] = log_public_key
        elif self.transparency_log is not None:
            self.log_public_key = self.transparency_log._public_key
        else:
            self.log_public_key = None

        self.require_upstream_receipt = require_upstream_receipt
        self.require_merkle_inclusion = require_merkle_inclusion
        self.clock_skew_seconds = clock_skew_seconds

    def _assert_agent_not_revoked(self, agent_id: str) -> None:
        if not agent_id or not isinstance(agent_id, str):
            raise DelegationError("Invalid empty agent_id in delegation chain.")
        spiffe_id = self.ca.normalize_spiffe_id(agent_id)
        if agent_id in self.ca.revoked_agents or spiffe_id in self.ca.revoked_agents:
            raise CascadingRevocationError(
                f"Cascading revocation triggered: agent '{agent_id}' ({spiffe_id}) is revoked at CA."
            )

    def _resolve_agent_key_and_claims(
        self,
        agent_id: str,
        svid_map: Dict[str, str],
        *,
        require_svid: bool = False,
    ) -> tuple[Optional[Dict[str, Any]], ed25519.Ed25519PublicKey, str]:
        """Verifies agent revocation, CA registration, and `vaa+jwt` SVID (if present or required)."""
        self._assert_agent_not_revoked(agent_id)

        svid = svid_map.get(agent_id)
        if svid is not None:
            if svid in self.ca.revoked_tokens:
                raise CascadingRevocationError(f"Cascading revocation triggered: SVID for '{agent_id}' is revoked.")
            try:
                claims, pubkey = self.ca.get_agent_public_key_from_token(svid)
            except CAException as exc:
                msg = str(exc).lower()
                if "revoked" in msg:
                    raise CascadingRevocationError(
                        f"Cascading revocation triggered for '{agent_id}': {exc}"
                    ) from exc
                if "expired" in msg or "not yet valid" in msg:
                    raise DelegationExpirationError(f"CA SVID invalid time window for '{agent_id}': {exc}") from exc
                raise DelegationError(f"CA SVID validation failed for '{agent_id}': {exc}") from exc
            if claims.get("sub") != agent_id:
                raise DelegationError(
                    f"SVID subject mismatch: expected '{agent_id}', got '{claims.get('sub')}'."
                )
            return claims, pubkey, claims["cnf"]["jkt"]

        if require_svid:
            raise DelegationError(f"Missing required CA vaa+jwt SVID for root delegator '{agent_id}'.")

        record = self.ca._records.get(agent_id)
        if record is None:
            raise DelegationError(f"Agent '{agent_id}' is not registered with CertificationAuthority.")
        pubkey = jwk_to_ed25519_public_key(record.public_key_jwk)
        return None, pubkey, record.jkt

    @staticmethod
    def _build_receipt_index(
        upstream_receipts: Optional[Sequence[Dict[str, Any]] | Dict[str, Dict[str, Any]]],
        hops: Sequence[DelegationToken | str],
        transparency_log: Optional[MerkleTransparencyLog],
    ) -> Dict[str, Dict[str, Any]]:
        index: Dict[str, Dict[str, Any]] = {}

        if isinstance(upstream_receipts, dict):
            for k, v in upstream_receipts.items():
                if isinstance(v, dict) and "receipt" in v and "receipt_jws" in v:
                    index[k] = v
                    index[compute_receipt_hash(v)] = v
        elif isinstance(upstream_receipts, (list, tuple)):
            for item in upstream_receipts:
                if isinstance(item, dict) and "receipt" in item and "receipt_jws" in item:
                    index[compute_receipt_hash(item)] = item

        for hop in hops:
            if isinstance(hop, DelegationToken) and hop.upstream_receipt is not None:
                if "receipt" in hop.upstream_receipt and "receipt_jws" in hop.upstream_receipt:
                    index[compute_receipt_hash(hop.upstream_receipt)] = hop.upstream_receipt

        if transparency_log is not None:
            for leaf_idx, entry in enumerate(transparency_log.entries):
                if isinstance(entry, dict) and "receipt" in entry and "receipt_jws" in entry:
                    digest = compute_receipt_hash(entry)
                    if digest not in index:
                        enriched = dict(entry)
                        enriched.setdefault("log_leaf_index", leaf_idx)
                        enriched.setdefault(
                            "inclusion_proof",
                            transparency_log.prove_inclusion(leaf_idx).to_dict(),
                        )
                        index[digest] = enriched

        return index

    def _verify_upstream_receipt(
        self,
        *,
        hop: DelegationToken,
        receipt_index: Dict[str, Dict[str, Any]],
        must_verify_merkle: bool,
    ) -> None:
        if self.verifier_public_key is None:
            raise UpstreamLineageError(
                "DelegationChainVerifier requires 'verifier_public_key' or 'attestation_engine' "
                "when require_upstream_receipt=True."
            )
        if not hop.upstream_receipt_hash or not isinstance(hop.upstream_receipt_hash, str):
            raise UpstreamLineageError(
                f"Hop depth={hop.depth} ('{hop.delegator_id}' -> '{hop.delegate_id}') lacks upstream_receipt_hash."
            )

        receipt_env = receipt_index.get(hop.upstream_receipt_hash)
        if receipt_env is None:
            raise UpstreamLineageError(
                f"Upstream receipt '{hop.upstream_receipt_hash}' for delegator '{hop.delegator_id}' not found."
            )

        computed_hash = compute_receipt_hash(receipt_env)
        if computed_hash != hop.upstream_receipt_hash:
            raise UpstreamLineageError("Upstream receipt hash mismatch (tampered receipt envelope).")

        receipt_jws = receipt_env.get("receipt_jws")
        if not isinstance(receipt_jws, str):
            raise UpstreamLineageError("Upstream receipt missing 'receipt_jws'.")

        try:
            _, verified_receipt_body = jws_verify_eddsa(
                receipt_jws,
                self.verifier_public_key,
                expected_typ="vaa-receipt+jws",
            )
        except SignatureVerificationError as exc:
            raise UpstreamLineageError(f"Upstream vaa-receipt+jws signature invalid: {exc}") from exc

        if canonicalize_json(verified_receipt_body) != canonicalize_json(receipt_env.get("receipt")):
            raise UpstreamLineageError("Detached upstream receipt body disagrees with signed vaa-receipt+jws.")

        decision = verified_receipt_body.get("decision")
        if decision != "ALLOW":
            raise UpstreamLineageError(
                f"Upstream action by '{hop.delegator_id}' was not attested as ALLOW (got decision={decision!r})."
            )

        if verified_receipt_body.get("agent_id") != hop.delegator_id:
            raise UpstreamLineageError(
                f"Upstream receipt identity mismatch: receipt agent_id='{verified_receipt_body.get('agent_id')}' "
                f"!= delegator_id='{hop.delegator_id}'."
            )

        receipt_ts = verified_receipt_body.get("timestamp")
        if not isinstance(receipt_ts, (int, float)) or receipt_ts > hop.iat + self.clock_skew_seconds:
            raise UpstreamLineageError("Upstream receipt timestamp post-dates delegation hop issuance.")

        should_check_merkle = must_verify_merkle or (
            self.log_public_key is not None and receipt_env.get("inclusion_proof") is not None
        )
        if should_check_merkle:
            if self.log_public_key is None:
                raise UpstreamLineageError(
                    "Merkle inclusion verification requested, but no 'transparency_log' or 'log_public_key' configured."
                )
            proof = receipt_env.get("inclusion_proof")
            if proof is None and self.transparency_log is not None:
                # Attempt to locate exact leaf in attached transparency log
                core_bytes = canonicalize_json(
                    {"receipt": verified_receipt_body, "receipt_jws": receipt_jws}
                )
                for idx, entry in enumerate(self.transparency_log.entries):
                    if canonicalize_json(entry) == core_bytes:
                        proof = self.transparency_log.prove_inclusion(idx).to_dict()
                        break
            if proof is None:
                raise UpstreamLineageError(
                    f"Missing RFC 9162 Merkle inclusion_proof for upstream receipt '{hop.upstream_receipt_hash}'."
                )

            try:
                MerkleTransparencyLog.verify_inclusion_proof(
                    {"receipt": verified_receipt_body, "receipt_jws": receipt_jws},
                    proof,
                    log_public_key=self.log_public_key,
                )
            except TransparencyLogError as exc:
                raise UpstreamLineageError(f"Upstream receipt Merkle inclusion proof invalid: {exc}") from exc

            if self.transparency_log is not None:
                proof_dict = proof if isinstance(proof, dict) else proof.to_dict()
                tree_size = proof_dict["tree_size"]
                if tree_size > self.transparency_log.size or (
                    proof_dict["root_hash"] != self.transparency_log.root_hash_hex(tree_size)
                ):
                    raise UpstreamLineageError(
                        "Upstream receipt inclusion proof root does not match authoritative MerkleTransparencyLog."
                    )

    def verify_chain(
        self,
        chain: Sequence[DelegationToken | str],
        *,
        root_svid: Optional[str] = None,
        agent_svids: Optional[Dict[str, str]] = None,
        agent_cards: Optional[Dict[str, AgentCard]] = None,
        upstream_receipts: Optional[Sequence[Dict[str, Any]] | Dict[str, Dict[str, Any]]] = None,
        require_upstream_receipt: Optional[bool] = None,
        require_merkle_inclusion: Optional[bool] = None,
        expected_final_delegate_id: Optional[str] = None,
    ) -> VerifiedDelegationChain:
        """Cryptographically validates an entire multi-hop delegation chain from Root to Executor."""
        if not chain:
            raise DelegationError("Delegation chain must contain at least one DelegationToken hop.")

        must_verify_receipt = (
            self.require_upstream_receipt if require_upstream_receipt is None else require_upstream_receipt
        )
        must_verify_merkle = (
            self.require_merkle_inclusion if require_merkle_inclusion is None else require_merkle_inclusion
        )

        # Assemble map of known agent SVIDs from explicit parameters and token envelopes
        svid_map: Dict[str, str] = dict(agent_svids or {})
        for item in chain:
            if isinstance(item, DelegationToken):
                if item.delegator_svid and item.delegator_id not in svid_map:
                    svid_map[item.delegator_id] = item.delegator_svid
                if item.delegate_svid and item.delegate_id not in svid_map:
                    svid_map[item.delegate_id] = item.delegate_svid

        # Cross-verify any supplied AgentCards against CA SVIDs
        if agent_cards:
            for card_agent_id, card in agent_cards.items():
                verified_card = AgentCard.verify(
                    card,
                    ca=self.ca,
                    svid_token=svid_map.get(card_agent_id) or card.svid_token,
                    clock_skew_seconds=self.clock_skew_seconds,
                )
                if verified_card.agent_id != card_agent_id:
                    raise AgentCardVerificationError(
                        f"AgentCard map key '{card_agent_id}' != card.agent_id '{verified_card.agent_id}'."
                    )

        receipt_index = self._build_receipt_index(upstream_receipts, chain, self.transparency_log)

        # Peek at first hop's delegator_id to anchor the root CA SVID
        first_item = chain[0]
        if isinstance(first_item, DelegationToken):
            root_delegator_id = first_item.delegator_id
        elif isinstance(first_item, str):
            # Decode unverified payload solely to identify root delegator_id before signature check
            parts = first_item.split(".")
            if len(parts) != 3:
                raise DelegationError("Malformed compact JWS at hop 0.")
            import json
            from agentseal.canonical import b64url_decode

            try:
                peek_payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
                root_delegator_id = peek_payload.get("delegator_id", "")
            except Exception as exc:
                raise DelegationError(f"Malformed JWS payload at hop 0: {exc}") from exc
        else:
            raise DelegationError(f"Unsupported hop type in chain: {type(first_item).__name__}.")

        if root_svid is not None:
            svid_map[root_delegator_id] = root_svid

        root_claims, root_pubkey, root_jkt = self._resolve_agent_key_and_claims(
            root_delegator_id,
            svid_map,
            require_svid=True,
        )
        assert root_claims is not None
        resolved_root_svid = svid_map[root_delegator_id]

        current_scopes: Set[str] = set(root_claims.get("vaa", {}).get("scopes") or [])
        current_constraints: Dict[str, Any] = {}
        current_exp: int = int(root_claims["exp"])
        current_max_depth: Optional[int] = None
        current_iat: int = int(root_claims["iat"])

        expected_delegator_id = root_delegator_id
        expected_delegator_pubkey = root_pubkey
        expected_delegator_jkt = root_jkt
        expected_parent_hash = hash_jws_token(resolved_root_svid)

        seen_agent_ids: Set[str] = {root_delegator_id}
        seen_jkts: Set[str] = {root_jkt}
        seen_jtis: Set[str] = set()
        actor_path: List[str] = [root_delegator_id]
        verified_hops: List[DelegationToken] = []
        upstream_hashes: List[Optional[str]] = []

        now = time.time()

        for idx, raw_hop in enumerate(chain):
            expected_depth = idx + 1

            # 1. Check delegator revocation before verifying signature
            self._assert_agent_not_revoked(expected_delegator_id)

            if isinstance(raw_hop, DelegationToken):
                hop_jws = raw_hop.to_jws()
                detached_claims = raw_hop.to_payload()
            elif isinstance(raw_hop, str):
                hop_jws = raw_hop
                detached_claims = None
            else:
                raise DelegationError(f"Invalid hop object at index {idx}: {type(raw_hop).__name__}.")

            if hop_jws in self.ca.revoked_tokens:
                raise CascadingRevocationError(f"DelegationToken JWS at depth {expected_depth} is revoked at CA.")

            # 2. Verify delegator's Ed25519 signature over JCS-serialized hop claims
            parsed_hop = DelegationToken.from_jws(hop_jws, expected_delegator_pubkey)
            if detached_claims is not None and canonicalize_json(detached_claims) != canonicalize_json(
                parsed_hop.to_payload()
            ):
                raise DelegationError(f"Detached DelegationToken claims tampered at depth {expected_depth}.")

            # 3. Check jti revocation & replay within chain
            if not parsed_hop.jti or not isinstance(parsed_hop.jti, str):
                raise DelegationError(f"Missing valid 'jti' at depth {expected_depth}.")
            if parsed_hop.jti in self.ca.revoked_jtis:
                raise CascadingRevocationError(
                    f"Cascading revocation triggered: delegation jti '{parsed_hop.jti}' at depth {expected_depth} is revoked."
                )
            if parsed_hop.jti in seen_jtis:
                raise DelegationError(f"Duplicate delegation jti '{parsed_hop.jti}' in chain.")
            seen_jtis.add(parsed_hop.jti)

            # 4. Verify handoff continuity (`delegator_id` and `parent_token_hash`)
            if parsed_hop.delegator_id != expected_delegator_id:
                raise DelegationError(
                    f"Broken delegation chain at depth {expected_depth}: expected delegator "
                    f"'{expected_delegator_id}', got '{parsed_hop.delegator_id}'."
                )
            if parsed_hop.parent_token_hash != expected_parent_hash:
                raise DelegationError(
                    f"Broken parent_token_hash at depth {expected_depth}: expected "
                    f"'{expected_parent_hash}', got '{parsed_hop.parent_token_hash}'."
                )

            # 5. Cycle, self-delegation, and Sybil key-collusion detection + delegate CA verification
            if parsed_hop.delegate_id == parsed_hop.delegator_id:
                raise DelegationCycleError(
                    f"Self-delegation forbidden: '{parsed_hop.delegator_id}' -> '{parsed_hop.delegate_id}'."
                )
            if parsed_hop.delegate_id in seen_agent_ids:
                raise DelegationCycleError(
                    f"Delegation cycle detected: '{parsed_hop.delegate_id}' already appeared in {actor_path}."
                )

            delegate_claims, delegate_pubkey, authoritative_delegate_jkt = self._resolve_agent_key_and_claims(
                parsed_hop.delegate_id,
                svid_map,
                require_svid=False,
            )
            if parsed_hop.delegate_jkt != authoritative_delegate_jkt:
                raise DelegationError(
                    f"Delegate key binding mismatch for '{parsed_hop.delegate_id}': token delegate_jkt="
                    f"'{parsed_hop.delegate_jkt}' != CA registered jkt='{authoritative_delegate_jkt}'."
                )
            if parsed_hop.delegate_jkt in seen_jkts:
                raise DelegationCycleError(
                    f"Key-thumbprint collusion detected: jkt '{parsed_hop.delegate_jkt}' is shared across identities."
                )

            seen_agent_ids.add(parsed_hop.delegate_id)
            seen_jkts.add(parsed_hop.delegate_jkt)
            actor_path.append(parsed_hop.delegate_id)

            # 6. Depth & monotonic `max_depth` enforcement
            if (
                not isinstance(parsed_hop.depth, int)
                or isinstance(parsed_hop.depth, bool)
                or not isinstance(parsed_hop.max_depth, int)
                or isinstance(parsed_hop.max_depth, bool)
            ):
                raise DelegationDepthError("Delegation 'depth' and 'max_depth' must be integers.")
            if parsed_hop.max_depth < 1:
                raise DelegationDepthError(f"Invalid max_depth={parsed_hop.max_depth}; must be >= 1.")
            if parsed_hop.depth != expected_depth:
                raise DelegationDepthError(
                    f"Non-sequential delegation depth at hop {idx}: expected {expected_depth}, got {parsed_hop.depth}."
                )
            if current_max_depth is not None and parsed_hop.max_depth > current_max_depth:
                raise DelegationDepthError(
                    f"max_depth escalation at depth {expected_depth}: child max_depth={parsed_hop.max_depth} "
                    f"> parent max_depth={current_max_depth}."
                )
            current_max_depth = parsed_hop.max_depth
            if parsed_hop.depth > current_max_depth:
                raise DelegationDepthError(
                    f"Delegation depth {parsed_hop.depth} exceeds max_depth {current_max_depth}."
                )

            # 7. Temporal validity & monotonic TTL attenuation (`exp <= parent_exp`)
            if (
                not isinstance(parsed_hop.iat, (int, float))
                or isinstance(parsed_hop.iat, bool)
                or not isinstance(parsed_hop.exp, (int, float))
                or isinstance(parsed_hop.exp, bool)
            ):
                raise DelegationExpirationError("Delegation 'iat' and 'exp' must be numeric timestamps.")
            if parsed_hop.exp <= parsed_hop.iat:
                raise DelegationExpirationError(
                    f"Invalid delegation lifetime at depth {expected_depth}: exp ({parsed_hop.exp}) <= iat ({parsed_hop.iat})."
                )
            if now > parsed_hop.exp + self.clock_skew_seconds:
                raise DelegationExpirationError(f"Delegation token at depth {expected_depth} has expired.")
            if parsed_hop.iat > now + self.clock_skew_seconds:
                raise DelegationExpirationError(f"Delegation token at depth {expected_depth} is issued in the future.")
            if parsed_hop.iat + self.clock_skew_seconds < current_iat:
                raise DelegationExpirationError(
                    f"Delegation token at depth {expected_depth} backdates parent issuance timestamp."
                )
            if parsed_hop.exp > current_exp:
                raise DelegationExpirationError(
                    f"TTL escalation at depth {expected_depth}: child exp ({parsed_hop.exp}) "
                    f"exceeds parent exp ({current_exp})."
                )
            if delegate_claims is not None and parsed_hop.exp > int(delegate_claims["exp"]):
                # Also cap effective_exp at delegate's SVID expiration if delegate SVID is shorter
                current_exp = min(int(parsed_hop.exp), int(delegate_claims["exp"]))
            else:
                current_exp = int(parsed_hop.exp)
            current_iat = int(parsed_hop.iat)

            # 8. Strict monotonic scope & constraint attenuation
            if (
                not isinstance(parsed_hop.granted_scopes, list)
                or not parsed_hop.granted_scopes
                or not all(isinstance(s, str) and s for s in parsed_hop.granted_scopes)
            ):
                raise ScopeEscalationError(
                    f"Delegation hop at depth {expected_depth} must grant a non-empty list of scope strings."
                )
            hop_scopes = set(parsed_hop.granted_scopes)
            escalated = hop_scopes - current_scopes
            if escalated:
                raise ScopeEscalationError(
                    f"Scope escalation at depth {expected_depth} ('{parsed_hop.delegator_id}' -> "
                    f"'{parsed_hop.delegate_id}'): requested {sorted(escalated)} outside parent scopes "
                    f"{sorted(current_scopes)}."
                )
            current_scopes = hop_scopes
            current_constraints = _merge_and_verify_constraints(current_constraints, parsed_hop.constraints)

            # 9. Upstream behavioral lineage (`vaa-receipt+jws` + optional Merkle inclusion proof)
            if must_verify_receipt or (
                parsed_hop.upstream_receipt_hash is not None and self.verifier_public_key is not None
            ):
                self._verify_upstream_receipt(
                    hop=parsed_hop,
                    receipt_index=receipt_index,
                    must_verify_merkle=must_verify_merkle,
                )

            verified_hops.append(parsed_hop)
            upstream_hashes.append(parsed_hop.upstream_receipt_hash)

            # Advance handoff expectations for next hop
            expected_delegator_id = parsed_hop.delegate_id
            expected_delegator_pubkey = delegate_pubkey
            expected_delegator_jkt = authoritative_delegate_jkt
            expected_parent_hash = parsed_hop.token_hash

        if expected_final_delegate_id is not None and expected_delegator_id != expected_final_delegate_id:
            raise DelegationError(
                f"Delegation chain ends at '{expected_delegator_id}', expected executor '{expected_final_delegate_id}'."
            )

        assert current_max_depth is not None
        return VerifiedDelegationChain(
            root_delegator_id=root_delegator_id,
            final_delegate_id=expected_delegator_id,
            final_delegate_jkt=expected_delegator_jkt,
            effective_scopes=current_scopes,
            effective_constraints=current_constraints,
            effective_exp=current_exp,
            depth=len(verified_hops),
            max_depth=current_max_depth,
            actor_path=actor_path,
            verified_hops=verified_hops,
            upstream_receipt_hashes=upstream_hashes,
        )


# ---------------------------------------------------------------------------
# 4. Pre-Execution Delegated Execution Gate
# ---------------------------------------------------------------------------


@dataclass
class DelegatedExecutionResult:
    """Verified tool output and full multi-agent cryptographic provenance receipt."""

    tool_name: str
    output: Any
    executor_id: str
    actor_path: List[str]
    effective_scopes: List[str]
    rfc8693_act_claim: Dict[str, Any]
    trust_score: float
    enforcement_overhead_us: float
    action_entry: Dict[str, Any]
    vaa_receipt: Dict[str, Any]
    verified_chain: VerifiedDelegationChain


class DelegatedExecutionGate:
    """Pre-execution PEP validating WIMSE/A2A Delegation Chains + Executor `ActionIntent`.

    Guarantees that NO underlying tool executes unless:
    1. Every hop in the delegation chain is cryptographically valid, non-revoked, acyclic,
       within `max_depth` and parent `exp`, monotonically scope/constraint-attenuated, and
       backed by `ALLOW` upstream behavioral receipts.
    2. The final Executor's signed `ActionIntent` matches the terminal delegate identity/key,
       invokes a tool inside `effective_scopes`, satisfies all inherited `constraints`, and
       passes `BehavioralAttestationEngine.enforce_pre_execution`.
    """

    def __init__(
        self,
        *,
        ca: Optional[CertificationAuthority] = None,
        engine: Optional[BehavioralAttestationEngine] = None,
        runtime: Optional[SealedAgentRuntime] = None,
        chain_verifier: Optional[DelegationChainVerifier] = None,
        require_upstream_receipt: bool = True,
        require_merkle_inclusion: bool = False,
    ) -> None:
        if runtime is not None:
            self.runtime: Optional[SealedAgentRuntime] = runtime
            self.ca = ca or runtime.ca
            self.engine = engine or runtime.engine
        else:
            if ca is None or engine is None:
                raise ValueError("Provide either 'runtime' or both 'ca' and 'engine' to DelegatedExecutionGate.")
            self.runtime = None
            self.ca = ca
            self.engine = engine

        self.chain_verifier = chain_verifier or DelegationChainVerifier(
            self.ca,
            attestation_engine=self.engine,
            transparency_log=self.engine.transparency_log,
            require_upstream_receipt=require_upstream_receipt,
            require_merkle_inclusion=require_merkle_inclusion,
        )

    def enroll_agent(
        self,
        agent: Agent,
        *,
        scopes: Sequence[str],
        capabilities: Sequence[str] = (),
        pin_registry: bool = True,
        lifetime_seconds: int = 3600,
    ) -> tuple[str, AgentCard]:
        """Enrolls an agent with PoP at the CA, pins runtime tool schema if applicable, and issues an `AgentCard`."""
        if self.runtime is not None and pin_registry:
            reg_hash = agent.pin_tool_registry(self.runtime.get_tool_registry_schema())
            self.engine.manifest.expected_tool_registry_hash = reg_hash

        ticket = self.ca.create_enrollment_ticket(agent.agent_id)
        svid = agent.authenticate(
            self.ca,
            enrollment_ticket=ticket,
            manifest_hash=self.engine.manifest.manifest_hash(),
            scopes=list(scopes),
            lifetime_seconds=lifetime_seconds,
        )
        card = AgentCard.create(
            agent,
            self.ca,
            capabilities=list(capabilities),
            allowed_tools=list(scopes),
            ttl_seconds=lifetime_seconds,
            svid_token=svid,
        )
        return svid, card

    def authorize_intent(
        self,
        executor: Agent,
        signed_intent: Dict[str, Any],
        chain: Sequence[DelegationToken | str],
        *,
        root_svid: Optional[str] = None,
        agent_svids: Optional[Dict[str, str]] = None,
        agent_cards: Optional[Dict[str, AgentCard]] = None,
        upstream_receipts: Optional[Sequence[Dict[str, Any]] | Dict[str, Dict[str, Any]]] = None,
    ) -> tuple[VerifiedDelegationChain, Dict[str, Any]]:
        """Validates the full delegation chain AND final Executor's signed `ActionIntent` pre-execution."""
        if not executor.token:
            raise DelegationError(f"Executor '{executor.agent_id}' is missing its CA vaa+jwt SVID.")

        merged_svids = dict(agent_svids or {})
        merged_svids.setdefault(executor.agent_id, executor.token)

        # 1. Verify full multi-hop delegation chain, upstream lineage, and cascading revocation
        verified_chain = self.chain_verifier.verify_chain(
            chain,
            root_svid=root_svid,
            agent_svids=merged_svids,
            agent_cards=agent_cards,
            upstream_receipts=upstream_receipts,
            expected_final_delegate_id=executor.agent_id,
        )

        # 2. Verify signed ActionIntent binds to final delegate identity & PoP thumbprint
        if signed_intent.get("agent_id") != verified_chain.final_delegate_id:
            raise DelegationError(
                f"ActionIntent agent_id='{signed_intent.get('agent_id')}' does not match "
                f"delegation target '{verified_chain.final_delegate_id}'."
            )
        if signed_intent.get("key_thumbprint") != verified_chain.final_delegate_jkt:
            raise DelegationError("ActionIntent key_thumbprint does not match delegated PoP key thumbprint.")

        # 3. Enforce attenuated tool scope & inherited parameter constraints BEFORE execution
        tool_name = str(signed_intent.get("tool_name", ""))
        if tool_name not in verified_chain.effective_scopes:
            raise ScopeEscalationError(
                f"Delegated tool call denied: Executor '{executor.agent_id}' requested '{tool_name}', "
                f"which is outside attenuated chain scopes {sorted(verified_chain.effective_scopes)}."
            )

        arguments = signed_intent.get("arguments", {})
        if not isinstance(arguments, dict):
            raise DelegationError("ActionIntent 'arguments' must be a JSON object.")
        tool_param_names: Optional[Set[str]] = None
        if self.runtime is not None and tool_name in self.runtime._tool_descriptions:
            props = self.runtime._tool_descriptions[tool_name].get("parameters", {}).get("properties", {})
            tool_param_names = set(props.keys())
        _enforce_constraints_on_arguments(
            tool_name,
            arguments,
            verified_chain.effective_constraints,
            tool_param_names=tool_param_names,
        )

        intent_ts = signed_intent.get("timestamp")
        if not isinstance(intent_ts, (int, float)) or intent_ts > verified_chain.effective_exp + self.chain_verifier.clock_skew_seconds:
            raise DelegationExpirationError("ActionIntent timestamp exceeds delegated chain expiration.")

        # 4. Enforce VAA pre-execution cryptographic PoP, manifest, and tiered AI risk gates
        vaa_receipt = self.engine.enforce_pre_execution(executor, signed_intent, self.ca)
        return verified_chain, vaa_receipt

    def execute_delegated_tool(
        self,
        executor: Agent,
        tool_name: str,
        arguments: Dict[str, Any],
        chain: Sequence[DelegationToken | str],
        *,
        tool_callable: Optional[Callable[..., Any]] = None,
        root_svid: Optional[str] = None,
        agent_svids: Optional[Dict[str, str]] = None,
        agent_cards: Optional[Dict[str, AgentCard]] = None,
        upstream_receipts: Optional[Sequence[Dict[str, Any]] | Dict[str, Dict[str, Any]]] = None,
    ) -> DelegatedExecutionResult:
        """Executes `tool_name` ONLY after full delegation chain + pre-execution intent validation."""
        t0 = time.perf_counter()
        signed_intent = executor.create_signed_intent(tool_name, arguments)
        verified_chain, vaa_receipt = self.authorize_intent(
            executor,
            signed_intent,
            chain,
            root_svid=root_svid,
            agent_svids=agent_svids,
            agent_cards=agent_cards,
            upstream_receipts=upstream_receipts,
        )
        t_gate = time.perf_counter()
        overhead_us = (t_gate - t0) * 1e6

        resolved_func = tool_callable
        if resolved_func is None and self.runtime is not None:
            resolved_func = self.runtime._tools.get(tool_name)
        if resolved_func is None:
            raise DelegationError(f"Tool '{tool_name}' is not registered or provided for delegated execution.")

        # Execute ONLY after every chain + behavioral gate returns ALLOW
        output = resolved_func(**arguments)
        action_entry = executor.commit_executed_intent(signed_intent, output, vaa_receipt=vaa_receipt)
        trust_score = self.engine.get_trust_score(executor.agent_id)

        return DelegatedExecutionResult(
            tool_name=tool_name,
            output=output,
            executor_id=executor.agent_id,
            actor_path=list(verified_chain.actor_path),
            effective_scopes=sorted(verified_chain.effective_scopes),
            rfc8693_act_claim=verified_chain.to_rfc8693_act_claim(self.ca.trust_domain),
            trust_score=trust_score,
            enforcement_overhead_us=overhead_us,
            action_entry=action_entry,
            vaa_receipt=vaa_receipt,
            verified_chain=verified_chain,
        )


__all__ = [
    "AgentCard",
    "AgentCardVerificationError",
    "CascadingRevocationError",
    "DelegatedExecutionGate",
    "DelegatedExecutionResult",
    "DelegationChainVerifier",
    "DelegationCycleError",
    "DelegationDepthError",
    "DelegationError",
    "DelegationExpirationError",
    "DelegationToken",
    "ScopeEscalationError",
    "UpstreamLineageError",
    "VerifiedDelegationChain",
    "compute_receipt_hash",
    "hash_jws_token",
]
