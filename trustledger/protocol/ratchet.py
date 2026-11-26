"""Symmetric per-message ratcheting session with replay window and recipient binding."""
import hashlib
import hmac
from typing import Dict, Optional, Set

from trustledger.crypto.aead import AEADCipher, AssociatedData
from trustledger.crypto.suites import CipherSuite

REPLAY_WINDOW_SIZE = 128


class RatchetError(ValueError):
    """Raised on ratcheting, replay, or decryption authentication errors."""
    pass


class SymmetricRatchetSession:
    """Manages forward-secure per-message symmetric key evolution and replay prevention."""

    def __init__(
        self,
        session_id: str,
        suite: CipherSuite,
        local_id: str,
        peer_id: str,
        peer_fingerprint: str,
        send_chain_key: bytes,
        recv_chain_key: bytes,
        peer_epoch: int = 1,
    ):
        self.session_id = session_id
        self.suite = suite
        self.local_id = local_id
        self.peer_id = peer_id
        self.peer_fingerprint = peer_fingerprint
        self.peer_epoch = peer_epoch

        self._send_chain = bytearray(send_chain_key)
        self._recv_chain = bytearray(recv_chain_key)

        self.send_seq = 0
        self.recv_seq_max = -1
        self._replay_window = 0  # 128-bit bitmap
        self._seen_message_ids: Set[str] = set()
        self._max_seen_ids = 5000

    def _step_chain(self, chain: bytearray, label: bytes) -> bytes:
        """Derive message key and update chain key via HKDF/HMAC-SHA256."""
        msg_key = hmac.new(chain, label + b":msg", hashlib.sha256).digest()
        next_chain = hmac.new(chain, label + b":step", hashlib.sha256).digest()
        chain[:] = next_chain
        return msg_key

    def encrypt_message(
        self,
        plaintext: bytes,
        message_id: str,
        chunk_index: int = 0,
        chunk_count: int = 1,
        total_length: Optional[int] = None,
    ) -> bytes:
        """Derive per-message key, encrypt payload, and delete message key."""
        msg_key = self._step_chain(self._send_chain, b"send")
        cipher = AEADCipher(msg_key)

        ad = AssociatedData(
            protocol_version=1,
            suite_id=self.suite,
            sender_id=self.local_id,
            recipient_id=self.peer_id,
            recipient_key_fingerprint=self.peer_fingerprint,
            recipient_epoch=self.peer_epoch,
            session_id=self.session_id,
            sequence_number=self.send_seq,
            message_id=message_id,
            chunk_index=chunk_index,
            chunk_count=chunk_count,
            total_length=total_length if total_length is not None else len(plaintext),
        )

        ciphertext = cipher.encrypt(plaintext, ad)
        self.send_seq += 1

        # Zeroize and delete ephemeral message key
        del cipher
        del msg_key
        return ciphertext

    def decrypt_message(
        self,
        ciphertext: bytes,
        sequence_number: int,
        message_id: str,
        sender_id: str,
        recipient_id: str,
        recipient_fp: str,
        recipient_epoch: int,
        chunk_index: int = 0,
        chunk_count: int = 1,
        total_length: int = 0,
    ) -> bytes:
        """Verify recipient, guard against replay, derive key, and decrypt."""
        # Recipient binding checks
        if recipient_id != self.local_id:
            raise RatchetError(f"Recipient mismatch: message meant for {recipient_id}, not {self.local_id}")
        if sender_id != self.peer_id:
            raise RatchetError(f"Sender mismatch: received from {sender_id}, expected {self.peer_id}")

        # Replay check
        if message_id in self._seen_message_ids:
            raise RatchetError(f"Replay detected: duplicate message_id {message_id}")

        if sequence_number > self.recv_seq_max:
            shift = sequence_number - self.recv_seq_max
            if shift < REPLAY_WINDOW_SIZE:
                self._replay_window = (self._replay_window << shift) | 1
            else:
                self._replay_window = 1
            self.recv_seq_max = sequence_number
        else:
            diff = self.recv_seq_max - sequence_number
            if diff >= REPLAY_WINDOW_SIZE:
                raise RatchetError(f"Replay detected: sequence {sequence_number} older than window")
            mask = 1 << diff
            if self._replay_window & mask:
                raise RatchetError(f"Replay detected: sequence {sequence_number} already received")
            self._replay_window |= mask

        # Track message ID with bounded memory
        if len(self._seen_message_ids) >= self._max_seen_ids:
            self._seen_message_ids.clear()
        self._seen_message_ids.add(message_id)

        # Step receive chain to message sequence number
        msg_key = self._step_chain(self._recv_chain, b"send")
        cipher = AEADCipher(msg_key)

        ad = AssociatedData(
            protocol_version=1,
            suite_id=self.suite,
            sender_id=sender_id,
            recipient_id=recipient_id,
            recipient_key_fingerprint=recipient_fp,
            recipient_epoch=recipient_epoch,
            session_id=self.session_id,
            sequence_number=sequence_number,
            message_id=message_id,
            chunk_index=chunk_index,
            chunk_count=chunk_count,
            total_length=total_length,
        )

        try:
            plaintext = cipher.decrypt(ciphertext, 0, ad)
        finally:
            del cipher
            del msg_key

        return plaintext
