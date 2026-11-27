"""RFC 8785 JSON Canonicalization Scheme (JCS), RFC 8037 OKP JWK, and EdDSA JWS primitives.

Implements deterministic cross-language serialization and cryptographic signing
for the Verifiable Agent Attestation (VAA v1.0) specification.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


class CanonicalizationError(ValueError):
    """Raised when a value cannot be serialized under RFC 8785 (JCS)."""


class SignatureVerificationError(Exception):
    """Raised when JWS or raw Ed25519 signature verification fails."""


def b64url_encode(data: bytes) -> str:
    """Encodes bytes using unpadded URL-safe Base64 (RFC 4648 Section 5)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    """Decodes unpadded URL-safe Base64 string to bytes."""
    if not isinstance(data, str):
        raise SignatureVerificationError("Base64url input must be a string.")
    padded = data + "=" * ((4 - len(data) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise SignatureVerificationError(f"Malformed base64url payload: {exc}") from exc


def _jcs_escape_string(val: str) -> str:
    """Formats a Unicode string according to RFC 8785 Section 3.2.2.2."""
    out = ['"']
    for ch in val:
        code = ord(ch)
        if code == 0x08:
            out.append(r"\b")
        elif code == 0x09:
            out.append(r"\t")
        elif code == 0x0A:
            out.append(r"\n")
        elif code == 0x0C:
            out.append(r"\f")
        elif code == 0x0D:
            out.append(r"\r")
        elif code == 0x22:
            out.append(r"\"")
        elif code == 0x5C:
            out.append(r"\\")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_number(val: int | float) -> str:
    """Formats an IEEE-754 number according to RFC 8785 Section 3.2.2.3 (ECMAScript)."""
    if isinstance(val, int) and not isinstance(val, bool):
        return str(val)

    if math.isnan(val) or math.isinf(val):
        raise CanonicalizationError("IEEE-754 NaN and Infinity are forbidden in RFC 8785 JCS.")

    if val == 0.0:
        # Handles both +0.0 and -0.0
        return "0"

    sign = "-" if val < 0 else ""
    abs_val = abs(val)

    # Shortest round-trip decimal representation in Python 3 (David Gay's dtoa)
    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        mantissa_str, exp_str = raw.lower().split("e")
        exp = int(exp_str)
        digits = mantissa_str.replace(".", "")
    else:
        if "." in raw:
            int_part, frac_part = raw.split(".")
            if int_part == "0":
                stripped = frac_part.lstrip("0")
                exp = -(len(frac_part) - len(stripped) + 1)
                digits = stripped
            else:
                exp = len(int_part) - 1
                digits = (int_part + frac_part).rstrip("0")
        else:
            digits = raw.rstrip("0") or "0"
            exp = len(raw) - 1

    digits = digits.rstrip("0") or "0"
    num_digits = len(digits)
    # Value is digits * 10^(exp - num_digits + 1), with 10^exp scale
    if -6 <= exp < 21:
        decimal_pos = exp + 1
        if decimal_pos >= num_digits:
            return sign + digits + ("0" * (decimal_pos - num_digits))
        if decimal_pos > 0:
            return sign + digits[:decimal_pos] + "." + digits[decimal_pos:]
        return sign + "0." + ("0" * (-decimal_pos)) + digits

    exp_sign = "+" if exp >= 0 else "-"
    if num_digits == 1:
        return f"{sign}{digits}e{exp_sign}{abs(exp)}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(exp)}"


def _jcs_serialize(obj: Any) -> str:
    """Recursively serializes a Python value into RFC 8785 canonical JSON text."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, (int, float)):
        return _jcs_format_number(obj)
    if isinstance(obj, str):
        return _jcs_escape_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_jcs_serialize(item) for item in obj) + "]"
    if isinstance(obj, dict):
        for k in obj.keys():
            if not isinstance(k, str):
                raise CanonicalizationError(f"JSON object keys must be strings, got {type(k).__name__}.")
        # RFC 8785 Section 3.2.3: Sort properties lexicographically by UTF-16 code units.
        # Big-endian UTF-16 byte order matches unsigned 16-bit code-unit order identically.
        sorted_items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(f"{_jcs_escape_string(k)}:{_jcs_serialize(v)}" for k, v in sorted_items) + "}"
    raise CanonicalizationError(f"Unsupported type for RFC 8785 canonicalization: {type(obj).__name__}")


def canonicalize_json(obj: Any) -> bytes:
    """Returns UTF-8 encoded RFC 8785 Canonical JSON bytes."""
    return _jcs_serialize(obj).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Computes lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def jcs_sha256_hex(obj: Any) -> str:
    """Computes SHA-256 hex digest over RFC 8785 canonicalized JSON."""
    return sha256_hex(canonicalize_json(obj))


def ed25519_public_key_to_jwk(public_key: ed25519.Ed25519PublicKey) -> Dict[str, str]:
    """Exports an Ed25519 public key as an RFC 8037 OKP JSON Web Key (JWK)."""
    raw_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "crv": "Ed25519",
        "kty": "OKP",
        "x": b64url_encode(raw_bytes),
    }


def jwk_to_ed25519_public_key(jwk: Dict[str, Any]) -> ed25519.Ed25519PublicKey:
    """Loads an Ed25519 public key from an RFC 8037 OKP JWK dictionary."""
    if not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise SignatureVerificationError("Invalid JWK: expected kty='OKP' and crv='Ed25519'.")
    x_b64 = jwk.get("x")
    if not isinstance(x_b64, str):
        raise SignatureVerificationError("Invalid JWK: missing 'x' coordinate.")
    raw = b64url_decode(x_b64)
    if len(raw) != 32:
        raise SignatureVerificationError(f"Invalid Ed25519 public key length: {len(raw)} bytes.")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def compute_jwk_thumbprint(jwk: Dict[str, Any]) -> str:
    """Computes the RFC 7638 SHA-256 JWK Thumbprint ('jkt') in base64url format."""
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or "x" not in jwk:
        raise CanonicalizationError("Unsupported JWK for RFC 7638 OKP thumbprint.")
    thumbprint_input = canonicalize_json({"crv": "Ed25519", "kty": "OKP", "x": jwk["x"]})
    return b64url_encode(hashlib.sha256(thumbprint_input).digest())


def jws_sign_eddsa(
    payload: Dict[str, Any] | bytes,
    private_key: ed25519.Ed25519PrivateKey,
    *,
    typ: str = "vaa-envelope+jws",
    kid: str | None = None,
) -> str:
    """Creates a compact RFC 7515 / RFC 8037 EdDSA JWS over a payload."""
    header: Dict[str, Any] = {"alg": "EdDSA", "typ": typ}
    if kid:
        header["kid"] = kid
    header_b64 = b64url_encode(canonicalize_json(header))
    payload_bytes = payload if isinstance(payload, bytes) else canonicalize_json(payload)
    payload_b64 = b64url_encode(payload_bytes)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = b64url_encode(private_key.sign(signing_input))
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def jws_verify_eddsa(
    compact_jws: str,
    public_key: ed25519.Ed25519PublicKey,
    *,
    expected_typ: str | None = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Verifies a compact EdDSA JWS and returns (header, decoded_json_payload)."""
    if not isinstance(compact_jws, str):
        raise SignatureVerificationError("JWS token must be a string.")
    parts = compact_jws.split(".")
    if len(parts) != 3:
        raise SignatureVerificationError("Malformed compact JWS: expected 3 dot-separated segments.")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
    except Exception as exc:
        raise SignatureVerificationError(f"Malformed JWS header: {exc}") from exc

    if header.get("alg") != "EdDSA":
        raise SignatureVerificationError(f"Unsupported or disallowed JWS alg: {header.get('alg')!r}")
    if expected_typ is not None and header.get("typ") != expected_typ:
        raise SignatureVerificationError(
            f"Unexpected JWS typ: expected {expected_typ!r}, got {header.get('typ')!r}"
        )

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_bytes = b64url_decode(sig_b64)
    try:
        public_key.verify(sig_bytes, signing_input)
    except InvalidSignature as exc:
        raise SignatureVerificationError("Ed25519 JWS signature verification failed.") from exc

    try:
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise SignatureVerificationError(f"Malformed JWS JSON payload: {exc}") from exc

    return header, payload


def compute_salted_commitment(value: Any, salt: str | None = None) -> Tuple[str, str]:
    """Computes a privacy-preserving salted SHA-256 commitment over canonical JSON.

    Returns:
        (commitment_uri, salt_hex) where commitment_uri is 'sha256:<hexdigest>'.
    """
    chosen_salt = salt if salt is not None else secrets.token_hex(16)
    canonical_bytes = canonicalize_json(value)
    digest = hashlib.sha256(chosen_salt.encode("utf-8") + b":" + canonical_bytes).hexdigest()
    return f"sha256:{digest}", chosen_salt


def verify_salted_commitment(value: Any, salt: str, expected_commitment: str) -> bool:
    """Verifies a salted SHA-256 commitment in constant time."""
    computed, _ = compute_salted_commitment(value, salt=salt)
    return secrets.compare_digest(computed, expected_commitment)
