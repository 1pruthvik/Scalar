"""High-level authenticated channel with chunking, Reed-Solomon FEC, and delivery failure reporting."""
import hashlib
import struct
from enum import Enum
from typing import Dict, List, NamedTuple, Optional, Tuple

from trustledger.crypto.fec import ChunkFEC

HEADER_FORMAT = ">16sIIIIQ32s"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 72 bytes


class DeliveryFailureReason(str, Enum):
    INCOMPLETE = "INCOMPLETE"
    TIMEOUT = "TIMEOUT"
    AUTH_FAIL = "AUTH_FAIL"
    REPLAY = "REPLAY"
    WRONG_RECIPIENT = "WRONG_RECIPIENT"
    STALE_KEY = "STALE_KEY"
    REVOKED = "REVOKED"


class ResilientChannel:
    """Manages chunking, Reed-Solomon FEC, reordering, and bounded retry transmission."""

    def __init__(self, k_data: int = 4, m_parity: int = 2, max_retries: int = 3):
        self.k = k_data
        self.m = m_parity
        self.fec = ChunkFEC(k_data, m_parity)
        self.max_retries = max_retries

    def prepare_message_packets(self, message_id: str, payload: bytes) -> List[bytes]:
        """Split into chunks and encode into FEC-protected packet frames with per-chunk integrity tags."""
        chunks = self.fec.chunk_payload(payload)
        packets: List[bytes] = []

        orig_count = len(chunks)
        remainder = orig_count % self.k
        if remainder != 0:
            chunks.extend([b""] * (self.k - remainder))

        whole_msg_hash = hashlib.sha256(payload).digest()

        for group_idx in range(0, len(chunks), self.k):
            group_data = chunks[group_idx : group_idx + self.k]
            parities = self.fec.encode_group(group_data)

            all_chunks = group_data + parities
            for chunk_idx, chunk_bytes in enumerate(all_chunks):
                # Per-chunk integrity tag (sha256 of chunk)
                chunk_tag = hashlib.sha256(chunk_bytes).digest()

                header = struct.pack(
                    HEADER_FORMAT,
                    message_id.encode("utf-8")[:16].ljust(16, b"\x00"),
                    group_idx // self.k,
                    chunk_idx,
                    self.k,
                    self.m,
                    len(payload),
                    chunk_tag,
                )
                packets.append(header + chunk_bytes)

        return packets

    def receive_and_assemble(
        self,
        received_packets: List[bytes],
        expected_message_id: str,
        total_length: int,
    ) -> Tuple[bool, Optional[bytes], Optional[DeliveryFailureReason]]:
        """Reorder, verify per-chunk integrity, decode FEC, and reconstruct full message."""
        groups: Dict[int, Dict[int, bytes]] = {}

        for p in received_packets:
            if len(p) < HEADER_SIZE:
                continue
            msg_id_raw, grp_idx, chk_idx, k, m, total_len, chunk_tag = struct.unpack_from(HEADER_FORMAT, p, 0)
            msg_id = msg_id_raw.rstrip(b"\x00").decode("utf-8", errors="ignore")
            if msg_id != expected_message_id:
                return False, None, DeliveryFailureReason.WRONG_RECIPIENT

            chunk_payload = p[HEADER_SIZE:]

            # Verify per-chunk integrity; bit-flipped/corrupted packets are discarded as erasures
            expected_tag = hashlib.sha256(chunk_payload).digest()
            if chunk_tag != expected_tag:
                continue  # Discard corrupted packet so FEC treats it as an erasure

            if grp_idx not in groups:
                groups[grp_idx] = {}
            # Deduplicate multiple arrivals of the same chunk
            groups[grp_idx][chk_idx] = chunk_payload

        total_chunks_approx = (total_length + 16383) // 16384 if total_length > 0 else 1
        expected_groups = (total_chunks_approx + self.k - 1) // self.k

        assembled_chunks: List[bytes] = []

        for g in range(expected_groups):
            if g not in groups or len(groups[g]) < self.k:
                return False, None, DeliveryFailureReason.INCOMPLETE

            lengths = [16384] * self.k
            try:
                rec_group = self.fec.decode_group(groups[g], lengths)
                assembled_chunks.extend(rec_group)
            except Exception:
                return False, None, DeliveryFailureReason.AUTH_FAIL

        full_payload = b"".join(assembled_chunks)[:total_length]
        return True, full_payload, None
