"""Cryptographically signed, tamper-evident audit logger with periodic Merkle checkpoints."""
import datetime
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pqcrypto.sign.ml_dsa_65 as ml_dsa

from trustledger.core.store import canonical_json_bytes
from trustledger.keys.backup import compute_merkle_root

GENESIS_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class SignedAuditLogger:
    """Manages signed append-only logs with Merkle checkpoints."""

    def __init__(
        self,
        log_path: Path,
        signer_key_id: str,
        signer_sk: bytes,
        checkpoint_interval: int = 10,
    ):
        self.log_path = Path(log_path)
        self.signer_key_id = signer_key_id
        self.signer_sk = signer_sk
        self.checkpoint_interval = checkpoint_interval
        self.last_seq = 0
        self.last_hash = GENESIS_HASH
        self._current_leaf_hashes: List[str] = []

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.log_path.exists():
            self.log_path.touch(mode=0o600, exist_ok=True)

    def append_entry(
        self,
        actor: str,
        action: str,
        target: str,
        decision: str,
        epoch: int = 1,
        payload_data: bytes = b"",
    ) -> Dict[str, Any]:
        """Append signed audit entry and generate checkpoint if interval reached."""
        self.last_seq += 1
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        payload_hash = hashlib.sha256(payload_data).hexdigest()

        entry_core: Dict[str, Any] = {
            "action": action,
            "actor": actor,
            "decision": decision,
            "epoch": epoch,
            "payload_hash": payload_hash,
            "prev_hash": self.last_hash,
            "seq": self.last_seq,
            "signer_key_id": self.signer_key_id,
            "target": target,
            "timestamp": now_utc,
        }

        core_bytes = canonical_json_bytes(entry_core)
        entry_hash = hashlib.sha256(core_bytes).hexdigest()
        sig = ml_dsa.sign(self.signer_sk, core_bytes)

        full_entry = dict(entry_core)
        full_entry["entry_hash"] = entry_hash
        full_entry["signature"] = sig.hex()

        self._write_line(full_entry)
        self.last_hash = entry_hash
        self._current_leaf_hashes.append(entry_hash)

        # Checkpoint if interval reached
        if len(self._current_leaf_hashes) >= self.checkpoint_interval:
            self._write_checkpoint()

        return full_entry

    def _write_checkpoint(self) -> Dict[str, Any]:
        """Emit a signed checkpoint containing the Merkle root of recent entries."""
        merkle_root = compute_merkle_root(self._current_leaf_hashes)
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()

        cp_core: Dict[str, Any] = {
            "checkpoint_seq": self.last_seq,
            "entry_count": len(self._current_leaf_hashes),
            "merkle_root": merkle_root,
            "op": "checkpoint",
            "prev_hash": self.last_hash,
            "signer_key_id": self.signer_key_id,
            "timestamp": now_utc,
        }
        cp_bytes = canonical_json_bytes(cp_core)
        sig = ml_dsa.sign(self.signer_sk, cp_bytes)

        full_cp = dict(cp_core)
        full_cp["signature"] = sig.hex()

        self._write_line(full_cp)
        self._current_leaf_hashes = []
        return full_cp

    def _write_line(self, data: Dict[str, Any]) -> None:
        line_bytes = canonical_json_bytes(data) + b"\n"
        with open(self.log_path, "ab") as f:
            f.write(line_bytes)
            f.flush()
            os.fsync(f.fileno())
