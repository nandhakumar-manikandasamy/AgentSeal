"""RFC 9162 Append-Only Merkle Transparency Log for Verifiable Agent Attestation (VAA).

Provides tamper-evident external witnessing, Signed Tree Heads (STH),
O(log N) Merkle Inclusion Proofs, and Tree Consistency Proofs so that even a
fully compromised agent process cannot rewrite previously committed actions.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric import ed25519

from agentseal.canonical import (
    SignatureVerificationError,
    canonicalize_json,
    compute_jwk_thumbprint,
    ed25519_public_key_to_jwk,
    jws_sign_eddsa,
    jws_verify_eddsa,
)


class TransparencyLogError(Exception):
    """Raised when Merkle tree proof generation or verification fails."""


def _hash_leaf(leaf_bytes: bytes) -> bytes:
    """RFC 9162 Section 2.1.1 domain-separated leaf hash: SHA-256(0x00 || leaf)."""
    return hashlib.sha256(b"\x00" + leaf_bytes).digest()


def _hash_children(left: bytes, right: bytes) -> bytes:
    """RFC 9162 Section 2.1.1 domain-separated internal node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    """Returns the largest power of 2 strictly less than n (for n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


@dataclass(frozen=True)
class InclusionProof:
    """RFC 9162 Merkle Inclusion Proof for a single log entry."""

    leaf_index: int
    tree_size: int
    root_hash: str
    audit_path: List[str]
    signed_tree_head: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "audit_path": list(self.audit_path),
            "signed_tree_head": self.signed_tree_head,
        }


class MerkleTransparencyLog:
    """Append-only RFC 9162 Binary Merkle Transparency Log with independent witnessing key.

    Maintains an external cryptographic ledger independent of the agent's signing key.
    Every appended VAA receipt produces an O(log N)-verifiable Merkle inclusion proof
    anchored to an EdDSA-signed Tree Head (`vaa-sth+jws`).
    """

    def __init__(
        self,
        log_id: str = "spiffe://agentseal.local/transparency-log/primary",
        storage_path: Optional[str | os.PathLike[str]] = None,
    ) -> None:
        self.log_id = log_id
        self._private_key = ed25519.Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self.log_jwk = ed25519_public_key_to_jwk(self._public_key)
        self.log_kid = compute_jwk_thumbprint(self.log_jwk)

        self._leaves_raw: List[bytes] = []
        self._leaf_hashes: List[bytes] = []
        self._entries: List[Dict[str, Any]] = []
        self._subtree_cache: Dict[tuple[int, int], bytes] = {}

        self.storage_path: Optional[Path] = Path(storage_path) if storage_path else None
        if self.storage_path and self.storage_path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        assert self.storage_path is not None
        with self.storage_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                entry = json.loads(stripped)
                canonical = canonicalize_json(entry)
                idx = len(self._leaves_raw)
                lh = _hash_leaf(canonical)
                self._entries.append(entry)
                self._leaves_raw.append(canonical)
                self._leaf_hashes.append(lh)
                self._subtree_cache[(idx, idx + 1)] = lh

    @property
    def size(self) -> int:
        return len(self._leaves_raw)

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)

    def _mth(self, lo: int, hi: int) -> bytes:
        """Computes Merkle Tree Hash MTH(D[lo:hi]) with memoization on power-of-two aligned full subtrees."""
        count = hi - lo
        if count == 0:
            return hashlib.sha256(b"").digest()
        if count == 1:
            return self._leaf_hashes[lo]

        # A range [lo, hi) is immutable once appended iff count is a power of two and divides lo,
        # or if we only cache strictly full power-of-two blocks that can never change on future appends!
        is_pow2 = (count & (count - 1)) == 0
        if is_pow2 and (lo % count == 0):
            cached = self._subtree_cache.get((lo, hi))
            if cached is not None:
                return cached

        k = _largest_power_of_two_less_than(count)
        digest = _hash_children(self._mth(lo, lo + k), self._mth(lo + k, hi))
        if is_pow2 and (lo % count == 0):
            self._subtree_cache[(lo, hi)] = digest
        return digest

    def root_hash_bytes(self, tree_size: Optional[int] = None) -> bytes:
        """Computes the RFC 9162 Merkle root hash for the given `tree_size` (defaults to current size)."""
        n = self.size if tree_size is None else tree_size
        if n < 0 or n > self.size:
            raise TransparencyLogError(f"Invalid tree_size {n} for log of size {self.size}.")
        return self._mth(0, n)

    def root_hash_hex(self, tree_size: Optional[int] = None) -> str:
        return self.root_hash_bytes(tree_size).hex()

    def get_signed_tree_head(self, tree_size: Optional[int] = None) -> str:
        """Issues an EdDSA-signed Tree Head (`vaa-sth+jws`)."""
        n = self.size if tree_size is None else tree_size
        sth_payload = {
            "log_id": self.log_id,
            "timestamp": time.time(),
            "tree_size": n,
            "root_hash": self.root_hash_hex(n),
        }
        return jws_sign_eddsa(sth_payload, self._private_key, typ="vaa-sth+jws", kid=self.log_kid)

    def verify_signed_tree_head(self, sth_jws: str) -> Dict[str, Any]:
        """Verifies a Signed Tree Head against this log's public key."""
        try:
            _, payload = jws_verify_eddsa(sth_jws, self._public_key, expected_typ="vaa-sth+jws")
        except SignatureVerificationError as exc:
            raise TransparencyLogError(f"Invalid Signed Tree Head: {exc}") from exc
        if payload.get("log_id") != self.log_id:
            raise TransparencyLogError("Signed Tree Head log_id mismatch.")
        return payload

    def append(self, entry: Dict[str, Any]) -> tuple[int, InclusionProof]:
        """Appends a canonicalized JSON record to the log and returns `(leaf_index, inclusion_proof)`."""
        canonical = canonicalize_json(entry)
        leaf_index = len(self._leaves_raw)
        lh = _hash_leaf(canonical)

        self._entries.append(dict(entry))
        self._leaves_raw.append(canonical)
        self._leaf_hashes.append(lh)
        self._subtree_cache[(leaf_index, leaf_index + 1)] = lh

        if self.storage_path is not None:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            with self.storage_path.open("a", encoding="utf-8") as fh:
                fh.write(canonical.decode("utf-8") + "\n")

        proof = self.prove_inclusion(leaf_index, tree_size=self.size)
        return leaf_index, proof

    def _audit_path(self, m: int, lo: int, hi: int) -> List[bytes]:
        """RFC 9162 Section 2.1.3.1 recursive AUDIT_PATH(m, D[lo:hi])."""
        count = hi - lo
        if count <= 1:
            return []
        k = _largest_power_of_two_less_than(count)
        if m < k:
            return self._audit_path(m, lo, lo + k) + [self._mth(lo + k, hi)]
        return self._audit_path(m - k, lo + k, hi) + [self._mth(lo, lo + k)]

    def prove_inclusion(self, leaf_index: int, tree_size: Optional[int] = None) -> InclusionProof:
        """Generates an O(log N) RFC 9162 Merkle Inclusion Proof for `leaf_index`."""
        n = self.size if tree_size is None else tree_size
        if n <= 0 or leaf_index < 0 or leaf_index >= n or n > self.size:
            raise TransparencyLogError(f"Cannot prove inclusion for index {leaf_index} in tree of size {n}.")
        path_bytes = self._audit_path(leaf_index, 0, n)
        root_hex = self.root_hash_hex(n)
        sth = self.get_signed_tree_head(n)
        return InclusionProof(
            leaf_index=leaf_index,
            tree_size=n,
            root_hash=root_hex,
            audit_path=[node.hex() for node in path_bytes],
            signed_tree_head=sth,
        )

    @staticmethod
    def verify_inclusion_proof(
        entry: Dict[str, Any] | bytes,
        proof: InclusionProof | Dict[str, Any],
        *,
        log_public_key: Optional[ed25519.Ed25519PublicKey] = None,
    ) -> bool:
        """Verifies an RFC 9162 Merkle Inclusion Proof in O(log N) time (Section 2.1.3.2)."""
        proof_dict = proof.to_dict() if isinstance(proof, InclusionProof) else proof
        leaf_index = proof_dict["leaf_index"]
        tree_size = proof_dict["tree_size"]
        expected_root_hex = proof_dict["root_hash"]
        audit_path_hex = proof_dict["audit_path"]
        sth_jws = proof_dict.get("signed_tree_head")

        if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
            raise TransparencyLogError("Invalid leaf_index or tree_size in inclusion proof.")

        if log_public_key is not None:
            if not sth_jws:
                raise TransparencyLogError("Missing signed_tree_head for public-key verification.")
            try:
                _, sth_claims = jws_verify_eddsa(sth_jws, log_public_key, expected_typ="vaa-sth+jws")
            except SignatureVerificationError as exc:
                raise TransparencyLogError(f"Signed Tree Head signature invalid: {exc}") from exc
            if sth_claims.get("root_hash") != expected_root_hex or sth_claims.get("tree_size") != tree_size:
                raise TransparencyLogError("Signed Tree Head claims do not match inclusion proof root/size.")

        leaf_bytes = entry if isinstance(entry, bytes) else canonicalize_json(entry)
        r = _hash_leaf(leaf_bytes)
        fn = leaf_index
        sn = tree_size - 1

        for node_hex in audit_path_hex:
            if sn == 0:
                raise TransparencyLogError("Audit path longer than tree height.")
            try:
                p = bytes.fromhex(node_hex)
            except ValueError as exc:
                raise TransparencyLogError("Invalid hex digest in audit_path.") from exc
            if len(p) != 32:
                raise TransparencyLogError("Invalid SHA-256 node length in audit_path.")

            if (fn & 1) == 1 or fn == sn:
                r = _hash_children(p, r)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                r = _hash_children(r, p)
            fn >>= 1
            sn >>= 1

        if sn != 0:
            raise TransparencyLogError("Audit path truncated before reaching Merkle root.")
        if r.hex() != expected_root_hex:
            raise TransparencyLogError(
                f"Merkle root mismatch: computed {r.hex()}, expected {expected_root_hex}."
            )
        return True

    def _subproof(self, m: int, lo: int, hi: int, start_from_old_root: bool) -> List[bytes]:
        """RFC 9162 Section 2.1.4.1 SUBPROOF(m, D[lo:hi], b) for append-only consistency proofs."""
        n = hi - lo
        if m == n:
            return [] if start_from_old_root else [self._mth(lo, hi)]
        k = _largest_power_of_two_less_than(n)
        if m <= k:
            return self._subproof(m, lo, lo + k, start_from_old_root) + [self._mth(lo + k, hi)]
        return self._subproof(m - k, lo + k, hi, False) + [self._mth(lo, lo + k)]

    def prove_consistency(self, first_size: int, second_size: Optional[int] = None) -> List[str]:
        """Generates an RFC 9162 Consistency Proof proving `first_size` is an unmodified prefix of `second_size`."""
        n = self.size if second_size is None else second_size
        if first_size < 0 or first_size > n or n > self.size:
            raise TransparencyLogError(f"Invalid consistency sizes: {first_size} -> {n}.")
        if first_size == 0 or first_size == n:
            return []
        return [node.hex() for node in self._subproof(first_size, 0, n, True)]

    @staticmethod
    def verify_consistency_proof(
        first_size: int,
        second_size: int,
        first_root_hex: str,
        second_root_hex: str,
        consistency_path_hex: List[str],
    ) -> bool:
        """Verifies an RFC 9162 Consistency Proof (Section 2.1.4.2) in O(log N) time."""
        if first_size < 0 or first_size > second_size:
            raise TransparencyLogError("Invalid tree sizes in consistency proof.")
        if first_size == 0:
            return len(consistency_path_hex) == 0
        if first_size == second_size:
            if first_root_hex != second_root_hex or consistency_path_hex:
                raise TransparencyLogError("Identical-size consistency proof mismatch.")
            return True
        if not consistency_path_hex:
            raise TransparencyLogError("Empty consistency proof for distinct non-zero tree sizes.")

        path = [bytes.fromhex(h) for h in consistency_path_hex]
        first_root = bytes.fromhex(first_root_hex)
        second_root = bytes.fromhex(second_root_hex)

        # If first_size is an exact power of 2, prepend first_root per RFC 9162 Section 2.1.4.2 step 2
        if (first_size & (first_size - 1)) == 0:
            path = [first_root] + path

        fn = first_size - 1
        sn = second_size - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1

        fr = path[0]
        sr = path[0]
        for c in path[1:]:
            if sn == 0:
                raise TransparencyLogError("Consistency path too long.")
            if (fn & 1) == 1 or fn == sn:
                fr = _hash_children(c, fr)
                sr = _hash_children(c, sr)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = _hash_children(sr, c)
            fn >>= 1
            sn >>= 1

        if sn != 0 or fr != first_root or sr != second_root:
            raise TransparencyLogError("Merkle consistency proof verification failed: log history was rewritten!")
        return True
