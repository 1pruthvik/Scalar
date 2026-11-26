"""Two-way authenticated post-quantum and hybrid key exchange handshake with mandatory peer key pinning."""
import hashlib
import secrets
import struct
from typing import NamedTuple, Optional, Tuple

import pqcrypto.kem.ml_kem_768 as ml_kem
import pqcrypto.sign.ml_dsa_65 as ml_dsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from trustledger.crypto.keys import (
    EphemeralKEMKeypair,
    HybridIdentityKeypair,
    TrustedPeerStore,
)
from trustledger.crypto.suites import CipherSuite

PROTOCOL_VERSION = 1


class HandshakeError(ValueError):
    """Raised on handshake authentication, trust-anchor, or downgrade failure."""


class SessionKeys(NamedTuple):
    session_id: str
    suite: CipherSuite
    send_key: bytes
    recv_key: bytes
    peer_id: str
    peer_fingerprint: str


class HandshakeInitiator:
    """Initiator state machine for authenticated ephemeral key exchange."""

    def __init__(
        self,
        identity: str,
        role: str,
        identity_key: HybridIdentityKeypair,
        suite: CipherSuite = CipherSuite.SUITE_HYBRID,
        trusted_peers: Optional[TrustedPeerStore] = None,
    ):
        self.identity = identity
        self.role = role
        self.identity_key = identity_key
        self.suite = suite
        self.trusted_peers = trusted_peers
        self.client_nonce = secrets.token_bytes(32)
        self.ephemeral_key = EphemeralKEMKeypair.generate(suite)
        self.transcript = hashlib.sha256()

        self._record_client_hello()

    def _record_client_hello(self) -> bytes:
        parts = [
            struct.pack(">BB", PROTOCOL_VERSION, self.suite),
            self.identity.encode("utf-8"),
            self.role.encode("utf-8"),
            self.client_nonce,
            self.ephemeral_key.kem_pk,
        ]
        if self.suite == CipherSuite.SUITE_HYBRID and self.ephemeral_key.x25519_pk:
            parts.append(self.ephemeral_key.x25519_pk)
        data = b"".join(parts)
        self.transcript.update(data)
        return data

    def process_server_hello_and_authenticate(
        self,
        server_id: str,
        server_role: str,
        server_identity_dsa_pk: bytes,
        server_identity_ed_pk: Optional[bytes],
        server_nonce: bytes,
        kem_ciphertext: bytes,
        server_x25519_pk: Optional[bytes],
        server_signature: bytes,
    ) -> Tuple[bytes, SessionKeys]:
        """Verify pinned server key, verify signature, and produce client auth signature."""
        if self.trusted_peers is None:
            raise HandshakeError("TrustedPeerStore not configured; failing closed")

        try:
            server_fp = self.trusted_peers.verify_peer_key(
                server_id, self.suite, server_identity_dsa_pk, server_identity_ed_pk
            )
        except ValueError as err:
            raise HandshakeError(str(err)) from err

        parts = [
            server_id.encode("utf-8"),
            server_role.encode("utf-8"),
            server_nonce,
            kem_ciphertext,
        ]
        if self.suite == CipherSuite.SUITE_HYBRID and server_x25519_pk:
            parts.append(server_x25519_pk)
        self.transcript.update(b"".join(parts))

        kem_secret = ml_kem.decrypt(self.ephemeral_key.kem_sk, kem_ciphertext)

        shared_secrets = [kem_secret]
        if self.suite == CipherSuite.SUITE_HYBRID:
            if not server_x25519_pk or not self.ephemeral_key.x25519_sk:
                raise HandshakeError("Missing X25519 keys for hybrid suite")
            peer_x_pub = x25519.X25519PublicKey.from_public_bytes(server_x25519_pk)
            x_secret = self.ephemeral_key.x25519_sk.exchange(peer_x_pub)
            shared_secrets.append(x_secret)

        ikm = b"".join(shared_secrets)
        transcript_hash = self.transcript.digest()

        if not ml_dsa.verify(server_identity_dsa_pk, transcript_hash, server_signature[:3309]):
            raise HandshakeError("Server ML-DSA-65 signature verification failed")
        if self.suite == CipherSuite.SUITE_HYBRID:
            if not server_identity_ed_pk:
                raise HandshakeError("Missing server Ed25519 public key")
            ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(server_identity_ed_pk)
            try:
                ed_pub.verify(server_signature[3309:], transcript_hash)
            except Exception as err:
                raise HandshakeError("Server Ed25519 signature verification failed") from err

        client_dsa_sig = ml_dsa.sign(self.identity_key.dsa_sk, transcript_hash)
        client_sig = client_dsa_sig
        if self.suite == CipherSuite.SUITE_HYBRID:
            client_ed_sig = self.identity_key.ed_sk.sign(transcript_hash)
            client_sig = client_dsa_sig + client_ed_sig

        client_fp = self.identity_key.fingerprint_for_suite(self.suite)

        info = (
            transcript_hash
            + client_fp.encode("ascii")
            + server_fp.encode("ascii")
            + self.role.encode("utf-8")
            + server_role.encode("utf-8")
            + struct.pack(">BB", PROTOCOL_VERSION, self.suite)
        )

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=transcript_hash,
            info=info,
        )
        key_material = hkdf.derive(ikm)
        send_key = key_material[:32]
        recv_key = key_material[32:]
        session_id = hashlib.sha256(transcript_hash + self.client_nonce + server_nonce).hexdigest()[:32]

        del self.ephemeral_key

        keys = SessionKeys(
            session_id=session_id,
            suite=self.suite,
            send_key=send_key,
            recv_key=recv_key,
            peer_id=server_id,
            peer_fingerprint=server_fp,
        )
        return client_sig, keys


class HandshakeResponder:
    """Responder state machine for authenticated ephemeral key exchange."""

    def __init__(
        self,
        identity: str,
        role: str,
        identity_key: HybridIdentityKeypair,
        trusted_peers: Optional[TrustedPeerStore] = None,
    ):
        self.identity = identity
        self.role = role
        self.identity_key = identity_key
        self.trusted_peers = trusted_peers
        self.server_nonce = secrets.token_bytes(32)
        self.transcript = hashlib.sha256()

    def process_client_hello_and_reply(
        self,
        client_id: str,
        client_role: str,
        suite: CipherSuite,
        client_nonce: bytes,
        client_kem_pk: bytes,
        client_x25519_pk: Optional[bytes],
    ) -> Tuple[bytes, bytes, Optional[bytes], bytes, bytes]:
        """Process ClientHello, encapsulate KEM, sign transcript, and return server hello fields."""
        if suite not in (CipherSuite.SUITE_PQ, CipherSuite.SUITE_HYBRID):
            raise HandshakeError(f"Unsupported or downgraded cipher suite: {suite}")

        self.suite = suite
        self.client_id = client_id
        self.client_role = client_role
        self.client_nonce = client_nonce

        parts = [
            struct.pack(">BB", PROTOCOL_VERSION, suite),
            client_id.encode("utf-8"),
            client_role.encode("utf-8"),
            client_nonce,
            client_kem_pk,
        ]
        if suite == CipherSuite.SUITE_HYBRID and client_x25519_pk:
            parts.append(client_x25519_pk)
        self.transcript.update(b"".join(parts))

        kem_ciphertext, kem_secret = ml_kem.encrypt(client_kem_pk)

        shared_secrets = [kem_secret]
        server_x_pk_bytes = None
        if suite == CipherSuite.SUITE_HYBRID:
            if not client_x25519_pk:
                raise HandshakeError("Client missing X25519 public key in hybrid mode")
            server_x_sk = x25519.X25519PrivateKey.generate()
            server_x_pk_bytes = server_x_sk.public_key().public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
            client_x_pub = x25519.X25519PublicKey.from_public_bytes(client_x25519_pk)
            x_secret = server_x_sk.exchange(client_x_pub)
            shared_secrets.append(x_secret)

        self.ikm = b"".join(shared_secrets)

        resp_parts = [
            self.identity.encode("utf-8"),
            self.role.encode("utf-8"),
            self.server_nonce,
            kem_ciphertext,
        ]
        if suite == CipherSuite.SUITE_HYBRID and server_x_pk_bytes:
            resp_parts.append(server_x_pk_bytes)
        self.transcript.update(b"".join(resp_parts))

        transcript_hash = self.transcript.digest()

        dsa_sig = ml_dsa.sign(self.identity_key.dsa_sk, transcript_hash)
        server_sig = dsa_sig
        if suite == CipherSuite.SUITE_HYBRID:
            ed_sig = self.identity_key.ed_sk.sign(transcript_hash)
            server_sig = dsa_sig + ed_sig

        return (
            self.server_nonce,
            kem_ciphertext,
            server_x_pk_bytes,
            server_sig,
            transcript_hash,
        )

    def complete_handshake(
        self,
        client_identity_dsa_pk: bytes,
        client_identity_ed_pk: Optional[bytes],
        client_signature: bytes,
    ) -> SessionKeys:
        """Verify pinned client key, verify client auth signature, and derive final session keys."""
        if self.trusted_peers is None:
            raise HandshakeError("TrustedPeerStore not configured; failing closed")

        try:
            client_fp = self.trusted_peers.verify_peer_key(
                self.client_id, self.suite, client_identity_dsa_pk, client_identity_ed_pk
            )
        except ValueError as err:
            raise HandshakeError(str(err)) from err

        transcript_hash = self.transcript.digest()

        if not ml_dsa.verify(client_identity_dsa_pk, transcript_hash, client_signature[:3309]):
            raise HandshakeError("Client ML-DSA-65 signature verification failed")
        if self.suite == CipherSuite.SUITE_HYBRID:
            if not client_identity_ed_pk:
                raise HandshakeError("Missing client Ed25519 public key")
            ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(client_identity_ed_pk)
            try:
                ed_pub.verify(client_signature[3309:], transcript_hash)
            except Exception as err:
                raise HandshakeError("Client Ed25519 signature verification failed") from err

        server_fp = self.identity_key.fingerprint_for_suite(self.suite)

        info = (
            transcript_hash
            + client_fp.encode("ascii")
            + server_fp.encode("ascii")
            + self.client_role.encode("utf-8")
            + self.role.encode("utf-8")
            + struct.pack(">BB", PROTOCOL_VERSION, self.suite)
        )

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=transcript_hash,
            info=info,
        )
        key_material = hkdf.derive(self.ikm)
        recv_key = key_material[:32]
        send_key = key_material[32:]
        session_id = hashlib.sha256(transcript_hash + self.client_nonce + self.server_nonce).hexdigest()[:32]

        del self.ikm

        return SessionKeys(
            session_id=session_id,
            suite=self.suite,
            send_key=send_key,
            recv_key=recv_key,
            peer_id=self.client_id,
            peer_fingerprint=client_fp,
        )
