"""Session resumption tickets with single-use guards and proof-of-possession."""
import datetime
import hashlib
import hmac
import json
import secrets
import struct
from typing import Dict, NamedTuple, Optional, Set, Tuple

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from trustledger.crypto.suites import CipherSuite

TICKET_LIFETIME_SECONDS = 3600  # 1 hour


class TicketError(ValueError):
    """Raised when session ticket validation fails."""
    pass


class TicketManager:
    """Issues and validates AEAD-sealed session resumption tickets."""

    def __init__(self, server_ticket_key: Optional[bytes] = None):
        self.ticket_key = server_ticket_key or secrets.token_bytes(32)
        self._aead = ChaCha20Poly1305(self.ticket_key)
        self._used_ticket_ids: Set[str] = set()
        self._revoked_identities: Set[str] = set()

    def revoke_identity(self, identity: str) -> None:
        """Revoke all tickets for a given identity."""
        self._revoked_identities.add(identity)

    def issue_ticket(
        self,
        peer_id: str,
        peer_fingerprint: str,
        suite: CipherSuite,
        epoch: int,
    ) -> Tuple[bytes, bytes]:
        """Issue an AEAD-sealed ticket and return (ticket_bytes, ticket_secret)."""
        ticket_id = secrets.token_hex(16)
        ticket_secret = secrets.token_bytes(32)
        now = datetime.datetime.now(datetime.timezone.utc)
        expiry = now + datetime.timedelta(seconds=TICKET_LIFETIME_SECONDS)

        payload = json.dumps({
            "ticket_id": ticket_id,
            "peer_id": peer_id,
            "peer_fingerprint": peer_fingerprint,
            "suite": int(suite),
            "epoch": epoch,
            "expires_at": expiry.isoformat(),
            "ticket_secret_hex": ticket_secret.hex(),
        }).encode("utf-8")

        nonce = secrets.token_bytes(12)
        ciphertext = self._aead.encrypt(nonce, payload, b"trustledger:resumption:v1")
        ticket_blob = nonce + ciphertext
        return ticket_blob, ticket_secret

    def validate_and_resume(
        self,
        ticket_blob: bytes,
        claimed_peer_id: str,
        client_nonce: bytes,
        proof_of_possession: str,
    ) -> Tuple[bytes, CipherSuite, int]:
        """Validate ticket, check revocation & expiry, verify proof, return (resumed_key, suite, epoch)."""
        if len(ticket_blob) < 12:
            raise TicketError("Ticket blob too short")
        nonce = ticket_blob[:12]
        ciphertext = ticket_blob[12:]

        try:
            raw_payload = self._aead.decrypt(nonce, ciphertext, b"trustledger:resumption:v1")
            info = json.loads(raw_payload.decode("utf-8"))
        except Exception as err:
            raise TicketError("Tampered or invalid session ticket") from err

        ticket_id = info["ticket_id"]
        peer_id = info["peer_id"]
        suite = CipherSuite(info["suite"])
        epoch = info["epoch"]
        ticket_secret = bytes.fromhex(info["ticket_secret_hex"])
        expires_at = datetime.datetime.fromisoformat(info["expires_at"])

        # Check single-use
        if ticket_id in self._used_ticket_ids:
            raise TicketError("Ticket already used (replay rejected)")

        # Check identity revocation
        if peer_id in self._revoked_identities or claimed_peer_id in self._revoked_identities:
            raise TicketError(f"Identity {peer_id} has been revoked")

        # Check identity match
        if peer_id != claimed_peer_id:
            raise TicketError(f"Ticket peer {peer_id} does not match claimed {claimed_peer_id}")

        # Check expiration
        now = datetime.datetime.now(datetime.timezone.utc)
        if now > expires_at:
            raise TicketError("Ticket has expired")

        # Verify proof of possession: HMAC(ticket_secret, client_nonce)
        expected_proof = hmac.new(ticket_secret, client_nonce, hashlib.sha256).hexdigest().lower()
        if not hmac.compare_digest(proof_of_possession.lower(), expected_proof):
            raise TicketError("Proof of possession verification failed")

        # Mark ticket as used
        self._used_ticket_ids.add(ticket_id)

        # Derive fresh resumed session key
        resumed_key = hmac.new(ticket_secret, client_nonce + b":resumed", hashlib.sha256).digest()
        return resumed_key, suite, epoch
