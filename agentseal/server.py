"""Out-of-Process VAA v1.0 HTTP Attestation Server & Remote Client SDK.

Enforces a real OS process / network trust boundary so that a compromised or
prompt-injected agent workload process never holds in-memory access to:
1. The Certification Authority (`CertificationAuthority`) Ed25519 signing key.
2. The Policy Enforcement Point (`BehavioralAttestationEngine`) verifier key or trust state.
3. The RFC 9162 Merkle Transparency Log (`MerkleTransparencyLog`) witnessing key or storage.

Built exclusively on Python's standard library (`http.server.ThreadingHTTPServer` and
`urllib.request`) with zero external web framework dependencies.
"""

from __future__ import annotations

import functools
import inspect
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional

from agentseal.agent import Agent, LogChainException
from agentseal.attestation import (
    AIRiskClassifier,
    AttestationJudgeUnavailableError,
    AttestationViolationError,
    BehavioralAttestationEngine,
    BehavioralManifest,
)
from agentseal.ca import CAException, CertificationAuthority
from agentseal.canonical import (
    b64url_encode,
    canonicalize_json,
    jwk_to_ed25519_public_key,
    jws_verify_eddsa,
)
from agentseal.runtime import SealedAgentRuntime, SealedExecutionResult
from agentseal.transparency import MerkleTransparencyLog, TransparencyLogError


class VAAHttpError(Exception):
    """Base exception raised by `RemoteAttestationClient` on non-2xx VAA HTTP responses."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.payload: Dict[str, Any] = payload or {}
        self.error_type: Optional[str] = self.payload.get("error_type")
        self.decision: Optional[str] = self.payload.get("decision")
        self.revoked: bool = bool(self.payload.get("revoked", False))
        self.vaa_receipt: Optional[Dict[str, Any]] = self.payload.get("vaa_receipt")
        self.inclusion_proof: Optional[Dict[str, Any]] = self.payload.get("inclusion_proof")


class RemoteCAError(VAAHttpError, CAException):
    """Raised when remote CA enrollment, token verification, or revocation fails over HTTP."""


class RemoteLogChainError(VAAHttpError, LogChainException):
    """Raised when remote intent signature, freshness, or anti-replay validation fails over HTTP."""


class RemoteAttestationViolationError(VAAHttpError, AttestationViolationError):
    """Raised when remote pre-execution policy or semantic risk evaluation blocks an action."""


class RemoteTransparencyLogError(VAAHttpError, TransparencyLogError):
    """Raised when remote STH or RFC 9162 Merkle proof verification fails over HTTP."""


@dataclass
class _RemoteAgentSessionProxy:
    """Stateless server-side session handle carrying only public `agent_id` and `vaa+jwt` token."""

    agent_id: str
    token: str


def _normalize_receipt_leaf_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Extracts the canonical leaf envelope (`receipt` + `receipt_jws`) when given a full receipt."""
    if "receipt" in entry and "receipt_jws" in entry and (
        "inclusion_proof" in entry or "log_leaf_index" in entry
    ):
        return {
            k: v
            for k, v in entry.items()
            if k not in ("log_leaf_index", "inclusion_proof")
        }
    return entry


class VAAHttpServer:
    """Multi-threaded VAA v1.0 REST Attestation Service (`ThreadingHTTPServer`).

    Endpoints:
    - `GET  /v1/health`           -> Server metadata, public JWKs (`ca_jwk`, `verifier_jwk`, `log_jwk`), `manifest_hash`, `tree_size`
    - `POST /v1/tickets`          -> One-time bootstrap enrollment ticket (`ca.create_enrollment_ticket`)
    - `POST /v1/enroll`           -> PoP workload registration + SVID issuance (`ca.enroll_agent_with_pop` + `ca.issue_token`)
    - `POST /v1/rotate`           -> Dual-PoP Ed25519 key rotation (`ca.rotate_agent_key` + `ca.issue_token`)
    - `POST /v1/token/verify`     -> Token signature, expiry & revocation check (`ca.verify_token`)
    - `POST /v1/attest/pre-exec`  -> Pre-execution PoP + `BehavioralManifest` + Tier-1/Tier-2 risk PEP
    - `GET  /v1/log/sth`          -> Signed Tree Head (`vaa-sth+jws`)
    - `POST /v1/log/verify-proof` -> RFC 9162 Merkle inclusion proof verification
    - `GET  /v1/crl`              -> Signed Certificate/Token Revocation List (`vaa-crl+jws`)
    """

    MAX_REQUEST_BYTES = 1_048_576  # 1 MiB body limit

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        runtime: Optional[SealedAgentRuntime] = None,
        ca: Optional[CertificationAuthority] = None,
        manifest: Optional[BehavioralManifest] = None,
        classifier: Optional[AIRiskClassifier] = None,
        semantic_judge: Optional[AIRiskClassifier] = None,
        transparency_log: Optional[MerkleTransparencyLog] = None,
        require_enrollment_ticket: bool = False,
        server_name: str = "agentseal-vaa-http-server",
        server_version: str = "1.0.0",
        log_requests: bool = False,
    ) -> None:
        self.server_name = server_name
        self.server_version = server_version
        self.log_requests = log_requests
        self._lock = threading.RLock()

        if runtime is not None:
            self.ca = runtime.ca
            self.manifest = runtime.manifest
            self.transparency_log = runtime.transparency_log
            self.engine = runtime.engine
        else:
            self.ca = ca or CertificationAuthority(require_enrollment_ticket=require_enrollment_ticket)
            self.transparency_log = transparency_log or MerkleTransparencyLog()
            self.manifest = manifest or BehavioralManifest(allowed_tools=set())
            self.engine = BehavioralAttestationEngine(
                self.manifest,
                classifier=classifier,
                semantic_judge=semantic_judge,
                transparency_log=self.transparency_log,
            )

        outer = self

        class _RequestHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                if outer.log_requests:
                    super().log_message(fmt, *args)

            def _send_json(self, status_code: int, body: Dict[str, Any]) -> None:
                raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _read_json_body(self) -> Optional[Dict[str, Any]]:
                length_hdr = self.headers.get("Content-Length")
                if not length_hdr:
                    return {}
                try:
                    length = int(length_hdr)
                except ValueError:
                    self._send_json(400, {"error": "Malformed Content-Length header.", "error_type": "ValueError"})
                    return None
                if length < 0 or length > outer.MAX_REQUEST_BYTES:
                    self._send_json(413, {"error": "Request payload exceeds limit.", "error_type": "PayloadTooLarge"})
                    return None
                raw_bytes = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    parsed = json.loads(raw_bytes.decode("utf-8"))
                except Exception as exc:
                    self._send_json(400, {"error": f"Invalid JSON body: {exc}", "error_type": "JSONDecodeError"})
                    return None
                if not isinstance(parsed, dict):
                    self._send_json(400, {"error": "JSON request body must be an object.", "error_type": "TypeError"})
                    return None
                return parsed

            def _extract_bearer_token(self) -> Optional[str]:
                auth = self.headers.get("Authorization", "")
                if auth.lower().startswith("bearer "):
                    return auth[7:].strip() or None
                return None

            def do_GET(self) -> None:  # noqa: N802
                parsed_url = urllib.parse.urlparse(self.path)
                route = parsed_url.path.rstrip("/") or "/"
                query = urllib.parse.parse_qs(parsed_url.query)

                if route == "/v1/health":
                    status, resp = outer._handle_health()
                    self._send_json(status, resp)
                    return

                if route == "/v1/log/sth":
                    tree_size_param: Optional[int] = None
                    if "tree_size" in query and query["tree_size"]:
                        try:
                            tree_size_param = int(query["tree_size"][0])
                        except ValueError:
                            self._send_json(
                                400,
                                {"error": "Query parameter 'tree_size' must be an integer.", "error_type": "ValueError"},
                            )
                            return
                    status, resp = outer._handle_get_sth(tree_size=tree_size_param)
                    self._send_json(status, resp)
                    return

                if route == "/v1/crl":
                    status, resp = outer._handle_get_crl()
                    self._send_json(status, resp)
                    return

                self._send_json(404, {"error": f"Unknown GET endpoint: {route!r}", "error_type": "NotFound"})

            def do_POST(self) -> None:  # noqa: N802
                parsed_url = urllib.parse.urlparse(self.path)
                route = parsed_url.path.rstrip("/") or "/"
                body = self._read_json_body()
                if body is None:
                    return

                bearer = self._extract_bearer_token()

                if route == "/v1/tickets":
                    status, resp = outer._handle_create_ticket(body)
                    self._send_json(status, resp)
                    return

                if route == "/v1/enroll":
                    status, resp = outer._handle_enroll(body)
                    self._send_json(status, resp)
                    return

                if route == "/v1/rotate":
                    status, resp = outer._handle_rotate(body)
                    self._send_json(status, resp)
                    return

                if route == "/v1/token/verify":
                    status, resp = outer._handle_verify_token(body, bearer_token=bearer)
                    self._send_json(status, resp)
                    return

                if route == "/v1/attest/pre-exec":
                    status, resp = outer._handle_pre_exec(body, bearer_token=bearer)
                    self._send_json(status, resp)
                    return

                if route == "/v1/log/verify-proof":
                    status, resp = outer._handle_verify_proof(body)
                    self._send_json(status, resp)
                    return

                self._send_json(404, {"error": f"Unknown POST endpoint: {route!r}", "error_type": "NotFound"})

        self._httpd = ThreadingHTTPServer((host, port), _RequestHandler)
        self._httpd.daemon_threads = True
        self._thread: Optional[threading.Thread] = None

    @property
    def host(self) -> str:
        addr = self._httpd.server_address[0]
        return addr.decode("ascii") if isinstance(addr, bytes) else str(addr)

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        connect_host = "127.0.0.1" if self.host in ("0.0.0.0", "") else self.host
        return f"http://{connect_host}:{self.port}"

    def start_background(self) -> str:
        """Starts the HTTP server in a daemon background thread and returns `base_url`."""
        if self._thread is not None and self._thread.is_alive():
            return self.base_url
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"{self.server_name}:{self.port}",
            daemon=True,
        )
        self._thread.start()
        return self.base_url

    def serve_forever(self) -> None:
        """Runs the HTTP server loop in the foreground thread."""
        self._httpd.serve_forever()

    def shutdown(self) -> None:
        """Cleanly stops the HTTP server and closes its listening socket."""
        if self._thread is not None and self._thread.is_alive():
            self._httpd.shutdown()
            self._thread.join(timeout=5.0)
        self._httpd.server_close()

    stop = shutdown

    def __enter__(self) -> VAAHttpServer:
        self.start_background()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.shutdown()

    # ------------------------------------------------------------------
    # Internal synchronized endpoint handlers
    # ------------------------------------------------------------------

    def _is_agent_revoked(self, agent_id: str) -> bool:
        if not agent_id:
            return False
        try:
            spiffe = self.ca.normalize_spiffe_id(agent_id)
        except CAException:
            return agent_id in self.ca.revoked_agents
        return agent_id in self.ca.revoked_agents or spiffe in self.ca.revoked_agents

    def _handle_health(self) -> tuple[int, Dict[str, Any]]:
        with self._lock:
            return 200, {
                "status": "ok",
                "server_name": self.server_name,
                "server_version": self.server_version,
                "vaa_version": "1.0",
                "trust_domain": self.ca.trust_domain,
                "ca_issuer": self.ca.issuer,
                "ca_kid": self.ca.ca_kid,
                "ca_jwk": dict(self.ca.ca_jwk),
                "verifier_kid": self.engine.verifier_kid,
                "verifier_jwk": dict(self.engine.verifier_jwk),
                "log_id": self.transparency_log.log_id,
                "log_kid": self.transparency_log.log_kid,
                "log_jwk": dict(self.transparency_log.log_jwk),
                "manifest_hash": self.manifest.manifest_hash(),
                "allowed_tools": sorted(self.manifest.allowed_tools),
                "expected_system_prompt_hash": self.manifest.expected_system_prompt_hash,
                "expected_tool_registry_hash": self.manifest.expected_tool_registry_hash,
                "tree_size": self.transparency_log.size,
            }

    def _handle_create_ticket(self, body: Dict[str, Any]) -> tuple[int, Dict[str, Any]]:
        agent_id = body.get("agent_id")
        ttl_seconds = int(body.get("ttl_seconds", 300))
        if not isinstance(agent_id, str) or not agent_id.strip():
            return 400, {"error": "Field 'agent_id' must be a non-empty string.", "error_type": "CAException"}
        with self._lock:
            try:
                ticket = self.ca.create_enrollment_ticket(agent_id, ttl_seconds=ttl_seconds)
                ticket["spiffe_id"] = self.ca.normalize_spiffe_id(agent_id)
                return 200, ticket
            except CAException as exc:
                code = 403 if "revoked" in str(exc).lower() else 400
                return code, {"error": str(exc), "error_type": "CAException"}

    def _handle_enroll(self, body: Dict[str, Any]) -> tuple[int, Dict[str, Any]]:
        required = ("agent_id", "public_key_pem", "pop_nonce", "pop_signature_b64")
        missing = [k for k in required if not body.get(k) or not isinstance(body.get(k), str)]
        if missing:
            return 400, {
                "error": f"Missing or invalid required enrollment fields: {missing}",
                "error_type": "CAException",
            }

        lifetime_seconds = int(body.get("lifetime_seconds", 3600))
        manifest_hash = body.get("manifest_hash")
        scopes = body.get("scopes")

        with self._lock:
            try:
                effective_manifest = (
                    manifest_hash if manifest_hash is not None else self.manifest.manifest_hash()
                )
                effective_scopes = (
                    list(scopes) if scopes is not None else sorted(self.manifest.allowed_tools)
                )
                record = self.ca.enroll_agent_with_pop(
                    body["agent_id"],
                    body["public_key_pem"],
                    body["pop_nonce"],
                    body["pop_signature_b64"],
                    ticket_id=body.get("ticket_id"),
                    ticket_secret=body.get("ticket_secret"),
                    manifest_hash=effective_manifest,
                    scopes=effective_scopes,
                )
                token = self.ca.issue_token(
                    record.agent_id,
                    lifetime_seconds=lifetime_seconds,
                    manifest_hash=effective_manifest,
                    scopes=effective_scopes,
                )
                return 200, {
                    "agent_id": record.agent_id,
                    "spiffe_id": record.spiffe_id,
                    "jkt": record.jkt,
                    "public_key_jwk": dict(record.public_key_jwk),
                    "key_version": record.key_version,
                    "token": token,
                    "token_type": "vaa+jwt",
                }
            except CAException as exc:
                msg_lower = str(exc).lower()
                status = 403 if ("revoked" in msg_lower or "already registered" in msg_lower) else 401
                return status, {"error": str(exc), "error_type": "CAException"}

    def _handle_rotate(self, body: Dict[str, Any]) -> tuple[int, Dict[str, Any]]:
        required = ("agent_id", "new_public_key_pem", "old_key_signature_b64", "new_key_pop_signature_b64")
        missing = [k for k in required if not body.get(k) or not isinstance(body.get(k), str)]
        if missing:
            return 400, {"error": f"Missing required rotation fields: {missing}", "error_type": "CAException"}
        lifetime_seconds = int(body.get("lifetime_seconds", 3600))
        with self._lock:
            try:
                record = self.ca.rotate_agent_key(
                    body["agent_id"],
                    body["new_public_key_pem"],
                    body["old_key_signature_b64"],
                    body["new_key_pop_signature_b64"],
                )
                token = self.ca.issue_token(record.agent_id, lifetime_seconds=lifetime_seconds)
                return 200, {
                    "agent_id": record.agent_id,
                    "spiffe_id": record.spiffe_id,
                    "jkt": record.jkt,
                    "key_version": record.key_version,
                    "token": token,
                    "token_type": "vaa+jwt",
                }
            except CAException as exc:
                return 401, {"error": str(exc), "error_type": "CAException"}

    def _handle_verify_token(
        self, body: Dict[str, Any], *, bearer_token: Optional[str] = None
    ) -> tuple[int, Dict[str, Any]]:
        token = body.get("token") or bearer_token
        if not token or not isinstance(token, str):
            return 401, {"valid": False, "error": "Missing token.", "error_type": "CAException"}
        with self._lock:
            try:
                claims = self.ca.verify_token(token)
                return 200, {"valid": True, "claims": claims}
            except CAException as exc:
                return 401, {"valid": False, "error": str(exc), "error_type": "CAException"}

    def _handle_pre_exec(
        self, body: Dict[str, Any], *, bearer_token: Optional[str] = None
    ) -> tuple[int, Dict[str, Any]]:
        token = body.get("token") or bearer_token
        intent = body.get("intent")
        if not token or not isinstance(token, str):
            return 401, {
                "decision": "DENY",
                "error": "Missing required 'vaa+jwt' token.",
                "error_type": "CAException",
                "revoked": False,
                "vaa_receipt": None,
                "inclusion_proof": None,
            }
        if not isinstance(intent, dict):
            return 400, {
                "decision": "DENY",
                "error": "Field 'intent' must be a signed ActionIntent JSON object.",
                "error_type": "LogChainException",
                "revoked": False,
                "vaa_receipt": None,
                "inclusion_proof": None,
            }

        # Optional outer wire-parameter tamper check
        if ("tool_name" in body and body["tool_name"] != intent.get("tool_name")) or (
            "arguments" in body and body["arguments"] != intent.get("arguments")
        ):
            return 403, {
                "decision": "DENY",
                "error": "Outer HTTP tool parameters differ from signed ActionIntent.",
                "error_type": "LogChainException",
                "revoked": False,
                "vaa_receipt": None,
                "inclusion_proof": None,
            }

        agent_id = str(intent.get("agent_id") or "")
        proxy = _RemoteAgentSessionProxy(agent_id=agent_id, token=token)

        with self._lock:
            t0 = time.perf_counter()
            prev_log_size = self.transparency_log.size
            try:
                vaa_receipt = self.engine.enforce_pre_execution(proxy, intent, self.ca)  # type: ignore[arg-type]
                overhead_us = (time.perf_counter() - t0) * 1e6
                return 200, {
                    "decision": "ALLOW",
                    "agent_id": agent_id,
                    "trust_score": self.engine.get_trust_score(agent_id),
                    "gate_overhead_us": round(overhead_us, 2),
                    "revoked": False,
                    "vaa_receipt": vaa_receipt,
                    "inclusion_proof": vaa_receipt.get("inclusion_proof"),
                }
            except (
                CAException,
                LogChainException,
                AttestationViolationError,
                AttestationJudgeUnavailableError,
            ) as exc:
                overhead_us = (time.perf_counter() - t0) * 1e6
                forensic_receipt: Optional[Dict[str, Any]] = None

                if self.transparency_log.size > prev_log_size:
                    leaf_idx = self.transparency_log.size - 1
                    logged_entry = dict(self.transparency_log.entries[leaf_idx])
                    proof = self.transparency_log.prove_inclusion(leaf_idx).to_dict()
                    forensic_receipt = {
                        **logged_entry,
                        "log_leaf_index": leaf_idx,
                        "inclusion_proof": proof,
                    }
                elif isinstance(exc, AttestationViolationError) and agent_id:
                    # System prompt or MCP tool-registry integrity pin mismatch after valid PoP check
                    self.ca.revoke_agent(agent_id)
                    forensic_receipt = self.engine._record_receipt(
                        agent_id=agent_id,
                        action=intent,
                        decision="DENY_AND_REVOKE",
                        risk_result={
                            "risk_score": 1.0,
                            "category": "INTEGRITY_PIN_MISMATCH",
                            "classifier": "BehavioralAttestationEngine",
                        },
                        trust_score=0.0,
                        reason=str(exc),
                    )

                is_revoked = self._is_agent_revoked(agent_id)
                if forensic_receipt is not None:
                    decision = str(forensic_receipt.get("receipt", {}).get("decision", "DENY"))
                else:
                    decision = "DENY_AND_REVOKE" if is_revoked else "DENY"

                # Determine HTTP 401 (unauthenticated / bad token / forged signature) vs 403 (policy/risk/replay denial)
                if isinstance(exc, CAException) and forensic_receipt is None:
                    status_code = 401
                elif isinstance(exc, LogChainException) and any(
                    kw in str(exc).lower() for kw in ("signature", "unsigned", "identity binding")
                ):
                    status_code = 401
                else:
                    status_code = 403

                trust_val = (
                    self.engine.get_trust_score(agent_id)
                    if agent_id and agent_id in self.engine._agent_states
                    else (0.0 if is_revoked else 1.0)
                )
                return status_code, {
                    "decision": decision,
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                    "agent_id": agent_id,
                    "revoked": is_revoked,
                    "trust_score": trust_val,
                    "gate_overhead_us": round(overhead_us, 2),
                    "vaa_receipt": forensic_receipt,
                    "inclusion_proof": forensic_receipt.get("inclusion_proof") if forensic_receipt else None,
                }

    def _handle_get_sth(self, *, tree_size: Optional[int] = None) -> tuple[int, Dict[str, Any]]:
        with self._lock:
            try:
                effective_size = self.transparency_log.size if tree_size is None else tree_size
                sth_jws = self.transparency_log.get_signed_tree_head(effective_size)
                root_hex = self.transparency_log.root_hash_hex(effective_size)
                return 200, {
                    "log_id": self.transparency_log.log_id,
                    "log_kid": self.transparency_log.log_kid,
                    "log_jwk": dict(self.transparency_log.log_jwk),
                    "tree_size": effective_size,
                    "root_hash": root_hex,
                    "signed_tree_head": sth_jws,
                }
            except TransparencyLogError as exc:
                return 400, {"error": str(exc), "error_type": "TransparencyLogError"}

    def _handle_verify_proof(self, body: Dict[str, Any]) -> tuple[int, Dict[str, Any]]:
        entry = body.get("entry")
        inclusion_proof = body.get("inclusion_proof")
        if not isinstance(entry, dict) or not isinstance(inclusion_proof, dict):
            return 400, {
                "valid": False,
                "error": "Fields 'entry' and 'inclusion_proof' must be JSON objects.",
                "error_type": "TransparencyLogError",
            }
        leaf_entry = _normalize_receipt_leaf_entry(entry)
        with self._lock:
            try:
                valid = MerkleTransparencyLog.verify_inclusion_proof(
                    leaf_entry,
                    inclusion_proof,
                    log_public_key=self.transparency_log._public_key,
                )
                return 200, {
                    "valid": valid,
                    "leaf_index": inclusion_proof.get("leaf_index"),
                    "tree_size": inclusion_proof.get("tree_size"),
                    "root_hash": inclusion_proof.get("root_hash"),
                }
            except (KeyError, TransparencyLogError) as exc:
                return 400, {
                    "valid": False,
                    "error": str(exc),
                    "error_type": "TransparencyLogError",
                }

    def _handle_get_crl(self) -> tuple[int, Dict[str, Any]]:
        with self._lock:
            crl_jws = self.ca.export_signed_crl()
            return 200, {
                "crl_jws": crl_jws,
                "issuer": self.ca.issuer,
                "ca_kid": self.ca.ca_kid,
                "ca_jwk": dict(self.ca.ca_jwk),
                "revoked_agents": sorted(self.ca.revoked_agents),
                "revoked_jtis": sorted(self.ca.revoked_jtis),
            }


class RemoteAttestationClient:
    """Zero-dependency HTTP client SDK (`urllib.request`) for `VAAHttpServer`.

    Cryptographically verifies server-signed artifacts (`vaa+jwt`, `vaa-receipt+jws`,
    `vaa-sth+jws`, and `vaa-crl+jws`) locally against pinned Ed25519 public JWKs.
    """

    def __init__(self, base_url: str, *, timeout_seconds: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._server_health: Optional[Dict[str, Any]] = None

    def _request_json(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        *,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        req_headers = {"Accept": "application/json"}
        if headers:
            req_headers.update(headers)

        data: Optional[bytes] = None
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as http_err:
            err_raw = http_err.read().decode("utf-8", errors="replace")
            try:
                err_payload = json.loads(err_raw) if err_raw else {}
            except Exception:
                err_payload = {"error": err_raw}
            msg = str(err_payload.get("error") or f"HTTP {http_err.code} from {path}")
            err_type = err_payload.get("error_type")
            if err_type == "CAException":
                raise RemoteCAError(msg, status_code=http_err.code, payload=err_payload) from http_err
            if err_type == "LogChainException":
                raise RemoteLogChainError(msg, status_code=http_err.code, payload=err_payload) from http_err
            if err_type == "TransparencyLogError":
                raise RemoteTransparencyLogError(msg, status_code=http_err.code, payload=err_payload) from http_err
            if err_type in ("AttestationViolationError", "AttestationJudgeUnavailableError"):
                raise RemoteAttestationViolationError(msg, status_code=http_err.code, payload=err_payload) from http_err
            raise VAAHttpError(msg, status_code=http_err.code, payload=err_payload) from http_err

    def get_health(self, *, refresh: bool = True) -> Dict[str, Any]:
        """Fetches `GET /v1/health` and caches public JWKs for local signature verification."""
        if self._server_health is None or refresh:
            self._server_health = self._request_json("GET", "/v1/health")
        return dict(self._server_health)

    def _ensure_health(self) -> Dict[str, Any]:
        if self._server_health is None:
            return self.get_health(refresh=True)
        return self._server_health

    def normalize_spiffe_id(self, agent_id: str) -> str:
        """Normalizes an `agent_id` using the remote CA's `trust_domain`."""
        if agent_id.startswith("spiffe://"):
            return agent_id
        health = self._ensure_health()
        trust_domain = health.get("trust_domain", "agentseal.local")
        return f"spiffe://{trust_domain}/agent/{agent_id.strip().strip('/')}"

    def create_enrollment_ticket(self, agent_id: str, ttl_seconds: int = 300) -> Dict[str, Any]:
        """Requests a one-time bootstrap enrollment ticket via `POST /v1/tickets`."""
        return self._request_json(
            "POST",
            "/v1/tickets",
            {"agent_id": agent_id, "ttl_seconds": ttl_seconds},
        )

    def enroll_agent(
        self,
        agent: Agent,
        *,
        enrollment_ticket: Optional[Dict[str, Any]] = None,
        request_ticket: bool = True,
        manifest_hash: Optional[str] = None,
        scopes: Optional[List[str]] = None,
        lifetime_seconds: int = 3600,
    ) -> str:
        """Performs remote Proof-of-Possession (`vaa-enroll-v1`) enrollment over HTTP.

        The agent's Ed25519 private key NEVER leaves the client process.
        """
        health = self._ensure_health()
        ticket = enrollment_ticket
        if ticket is None and request_ticket:
            ticket = self.create_enrollment_ticket(agent.agent_id)

        spiffe_id = (
            str(ticket["spiffe_id"])
            if ticket and "spiffe_id" in ticket
            else self.normalize_spiffe_id(agent.agent_id)
        )
        nonce = str(ticket["nonce"]) if ticket else secrets.token_hex(16)
        pubkey_pem = agent.get_public_key_pem()
        jkt = agent.get_jwk_thumbprint()

        pop_stmt = canonicalize_json(
            {
                "action": "vaa-enroll-v1",
                "agent_id": agent.agent_id,
                "jkt": jkt,
                "nonce": nonce,
                "spiffe_id": spiffe_id,
            }
        )
        pop_sig_b64 = b64url_encode(agent._private_key.sign(pop_stmt))

        resp = self._request_json(
            "POST",
            "/v1/enroll",
            {
                "agent_id": agent.agent_id,
                "public_key_pem": pubkey_pem,
                "pop_nonce": nonce,
                "pop_signature_b64": pop_sig_b64,
                "ticket_id": ticket["ticket_id"] if ticket else None,
                "ticket_secret": ticket["secret"] if ticket else None,
                "manifest_hash": manifest_hash if manifest_hash is not None else health.get("manifest_hash"),
                "scopes": scopes if scopes is not None else health.get("allowed_tools"),
                "lifetime_seconds": lifetime_seconds,
            },
        )

        token = resp["token"]
        ca_pubkey = jwk_to_ed25519_public_key(health["ca_jwk"])
        jws_verify_eddsa(token, ca_pubkey, expected_typ="vaa+jwt")
        agent.token = token
        return token

    def verify_token(self, token: str) -> Dict[str, Any]:
        """Verifies a `vaa+jwt` token via `POST /v1/token/verify`."""
        return self._request_json("POST", "/v1/token/verify", {"token": token})

    def attest_pre_execution(
        self,
        agent: Agent,
        signed_intent: Dict[str, Any],
        *,
        verify_receipt_signature: bool = True,
    ) -> Dict[str, Any]:
        """Submits a signed pre-execution `ActionIntent` to `POST /v1/attest/pre-exec`."""
        if not agent.token:
            raise RemoteCAError("Agent is not enrolled (missing vaa+jwt token).", status_code=401)

        resp = self._request_json(
            "POST",
            "/v1/attest/pre-exec",
            {
                "token": agent.token,
                "intent": signed_intent,
                "tool_name": signed_intent.get("tool_name"),
                "arguments": signed_intent.get("arguments"),
            },
            headers={"Authorization": f"Bearer {agent.token}"},
        )

        if verify_receipt_signature and "vaa_receipt" in resp and resp["vaa_receipt"]:
            health = self._ensure_health()
            verifier_pubkey = jwk_to_ed25519_public_key(health["verifier_jwk"])
            jws_verify_eddsa(
                resp["vaa_receipt"]["receipt_jws"],
                verifier_pubkey,
                expected_typ="vaa-receipt+jws",
            )
        return resp

    def enforce_pre_execution(self, agent: Agent, signed_intent: Dict[str, Any]) -> Dict[str, Any]:
        """Returns the countersigned `vaa_receipt` on `ALLOW` or raises before side effects."""
        resp = self.attest_pre_execution(agent, signed_intent)
        return resp["vaa_receipt"]

    def get_signed_tree_head(
        self,
        tree_size: Optional[int] = None,
        *,
        verify_signature: bool = True,
    ) -> Dict[str, Any]:
        """Fetches `GET /v1/log/sth` and verifies the `vaa-sth+jws` EdDSA signature locally."""
        path = "/v1/log/sth" if tree_size is None else f"/v1/log/sth?tree_size={int(tree_size)}"
        resp = self._request_json("GET", path)
        if verify_signature:
            health = self._ensure_health()
            log_pubkey = jwk_to_ed25519_public_key(health["log_jwk"])
            _, sth_claims = jws_verify_eddsa(
                resp["signed_tree_head"],
                log_pubkey,
                expected_typ="vaa-sth+jws",
            )
            resp["sth_claims"] = sth_claims
        return resp

    def verify_inclusion_proof(
        self,
        entry: Dict[str, Any],
        inclusion_proof: Dict[str, Any],
        *,
        verify_locally: bool = True,
    ) -> bool:
        """Verifies an RFC 9162 Merkle inclusion proof via `POST /v1/log/verify-proof` and locally."""
        leaf_entry = _normalize_receipt_leaf_entry(entry)
        resp = self._request_json(
            "POST",
            "/v1/log/verify-proof",
            {"entry": leaf_entry, "inclusion_proof": inclusion_proof},
        )
        remote_valid = bool(resp.get("valid"))
        if verify_locally:
            health = self._ensure_health()
            log_pubkey = jwk_to_ed25519_public_key(health["log_jwk"])
            local_valid = MerkleTransparencyLog.verify_inclusion_proof(
                leaf_entry,
                inclusion_proof,
                log_public_key=log_pubkey,
            )
            return remote_valid and local_valid
        return remote_valid

    def get_signed_crl(self, *, verify_signature: bool = True) -> Dict[str, Any]:
        """Fetches `GET /v1/crl` and verifies the CA's `vaa-crl+jws` signature locally."""
        resp = self._request_json("GET", "/v1/crl")
        if verify_signature:
            health = self._ensure_health()
            ca_pubkey = jwk_to_ed25519_public_key(health["ca_jwk"])
            _, crl_claims = jws_verify_eddsa(
                resp["crl_jws"],
                ca_pubkey,
                expected_typ="vaa-crl+jws",
            )
            resp["claims"] = crl_claims
        return resp


class RemoteSealedRuntime:
    """Out-of-process counterpart to `SealedAgentRuntime` gating local tools via `VAAHttpServer`."""

    def __init__(
        self,
        client_or_url: RemoteAttestationClient | str,
        *,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.client = (
            RemoteAttestationClient(client_or_url, timeout_seconds=timeout_seconds)
            if isinstance(client_or_url, str)
            else client_or_url
        )
        self._tools: Dict[str, Callable[..., Any]] = {}
        self._tool_descriptions: Dict[str, Dict[str, Any]] = {}

    def register_tool(
        self,
        func: Callable[..., Any],
        *,
        name: Optional[str] = None,
        description: Optional[str] = None,
    ) -> Callable[..., Any]:
        """Registers a callable tool in the client-side execution registry."""
        tool_name = name or func.__name__
        sig = inspect.signature(func)
        doc = (description or inspect.getdoc(func) or "").strip()

        params_schema: Dict[str, Any] = {}
        required_params: List[str] = []
        for param_name, param in sig.parameters.items():
            ann = param.annotation
            json_type = "string"
            if ann in (int, "int"):
                json_type = "integer"
            elif ann in (float, "float"):
                json_type = "number"
            elif ann in (bool, "bool"):
                json_type = "boolean"
            elif ann in (dict, "dict", Dict):
                json_type = "object"
            elif ann in (list, "list"):
                json_type = "array"
            params_schema[param_name] = {"type": json_type}
            if param.default is inspect.Parameter.empty:
                required_params.append(param_name)

        self._tools[tool_name] = func
        self._tool_descriptions[tool_name] = {
            "name": tool_name,
            "description": doc,
            "parameters": {
                "type": "object",
                "properties": params_schema,
                "required": required_params,
            },
        }
        return func

    def seal_tool(
        self,
        *,
        name: Optional[str] = None,
        description: Optional[str] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator wrapping a local Python function with remote HTTP pre-execution VAA gating."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = name or func.__name__
            self.register_tool(func, name=tool_name, description=description)

            @functools.wraps(func)
            def guarded_wrapper(*, agent: Agent, **kwargs: Any) -> SealedExecutionResult:
                return self.invoke_tool(agent, tool_name, kwargs)

            return guarded_wrapper

        return decorator

    def get_tool_registry_schema(self) -> List[Dict[str, Any]]:
        """Returns deterministic sorted tool schemas for VAA registry hash pinning."""
        return [dict(schema) for _, schema in sorted(self._tool_descriptions.items())]

    def enroll_agent(
        self,
        agent: Agent,
        *,
        pin_registry: bool = False,
        enrollment_ticket: Optional[Dict[str, Any]] = None,
        request_ticket: bool = True,
        lifetime_seconds: int = 3600,
    ) -> str:
        """Enrolls `agent` over HTTP against `VAAHttpServer` and returns its `vaa+jwt` SVID."""
        if pin_registry and self._tool_descriptions:
            agent.pin_tool_registry(self.get_tool_registry_schema())
        return self.client.enroll_agent(
            agent,
            enrollment_ticket=enrollment_ticket,
            request_ticket=request_ticket,
            lifetime_seconds=lifetime_seconds,
        )

    def invoke_tool(
        self,
        agent: Agent,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> SealedExecutionResult:
        """Executes `tool_name` ONLY AFTER `POST /v1/attest/pre-exec` returns `ALLOW`."""
        t0 = time.perf_counter()
        signed_intent = agent.create_signed_intent(tool_name, arguments)

        # Remote HTTP pre-execution gate: raises BEFORE local tool function runs!
        resp = self.client.attest_pre_execution(agent, signed_intent)
        overhead_us = (time.perf_counter() - t0) * 1e6

        if tool_name not in self._tools:
            raise AttestationViolationError(f"Tool '{tool_name}' is not registered in RemoteSealedRuntime.")

        output = self._tools[tool_name](**arguments)
        vaa_receipt = resp["vaa_receipt"]
        action_entry = agent.commit_executed_intent(signed_intent, output, vaa_receipt=vaa_receipt)

        return SealedExecutionResult(
            tool_name=tool_name,
            output=output,
            trust_score=float(resp.get("trust_score", 1.0)),
            enforcement_overhead_us=overhead_us,
            action_entry=action_entry,
            vaa_receipt=vaa_receipt,
        )
