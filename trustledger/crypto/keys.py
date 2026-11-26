"""Cryptographic keys and zeroization helpers for TrustLedger."""
import hashlib
from typing import NamedTuple, Optional

import pqcrypto.kem.ml_kem_768 as ml_kem
import pqcrypto.sign.ml_dsa_65 as ml_dsa
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from trustledger.crypto.suites import CipherSuite


def zeroize_bytearray(b: bytearray) -> None:
    """Best-effort zeroization of sensitive mutable memory buffers."""
    for i in range(len(b)):
        b[i] = 0


def compute_fingerprint(public_key_bytes: bytes) -> str:
    """Compute 16-hex fingerprint from SHA-256 of public key."""
    return hashlib.sha256(public_key_bytes).hexdigest()[:16]


class HybridIdentityKeypair(NamedTuple):
    dsa_pk: bytes
    dsa_sk: bytes
    ed_pk: bytes
    ed_sk: ed25519.Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "HybridIdentityKeypair":
        dsa_pk, dsa_sk = ml_dsa.generate_keypair()
        ed_sk = ed25519.Ed25519PrivateKey.generate()
        ed_pk = ed_sk.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
        return cls(dsa_pk=dsa_pk, dsa_sk=dsa_sk, ed_pk=ed_pk, ed_sk=ed_sk)

    def fingerprint_for_suite(self, suite: CipherSuite) -> str:
        if suite == CipherSuite.SUITE_PQ:
            return compute_fingerprint(self.dsa_pk)
        return compute_fingerprint(self.dsa_pk + self.ed_pk)

    @property
    def fingerprint(self) -> str:
        return self.fingerprint_for_suite(CipherSuite.SUITE_HYBRID)


class EphemeralKEMKeypair(NamedTuple):
    kem_pk: bytes
    kem_sk: bytes
    x25519_pk: Optional[bytes] = None
    x25519_sk: Optional[x25519.X25519PrivateKey] = None

    @classmethod
    def generate(cls, suite: CipherSuite) -> "EphemeralKEMKeypair":
        kem_pk, kem_sk = ml_kem.generate_keypair()
        if suite == CipherSuite.SUITE_HYBRID:
            x_sk = x25519.X25519PrivateKey.generate()
            x_pk = x_sk.public_key().public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
            return cls(kem_pk=kem_pk, kem_sk=kem_sk, x25519_pk=x_pk, x25519_sk=x_sk)
        return cls(kem_pk=kem_pk, kem_sk=kem_sk)
