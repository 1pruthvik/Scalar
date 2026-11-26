"""Encrypted backup and restore with Merkle root verification and rollback rejection."""
import datetime
import hashlib
import json
import secrets
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

import pqcrypto.sign.ml_dsa_65 as ml_dsa
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


class BackupError(ValueError):
    """Raised when backup verification or restore fails."""
    pass


def compute_merkle_root(leaf_hashes: List[str]) -> str:
    """Compute Merkle tree root hex string from list of leaf hex hashes."""
    if not leaf_hashes:
        return hashlib.sha256(b"EMPTY_MERKLE_TREE").hexdigest()

    current_level = [bytes.fromhex(h) for h in leaf_hashes]
    while len(current_level) > 1:
        if len(current_level) % 2 != 0:
            current_level.append(current_level[-1])
        next_level = []
        for i in range(0, len(current_level), 2):
            combined = hashlib.sha256(current_level[i] + current_level[i + 1]).digest()
            next_level.append(combined)
        current_level = next_level

    return current_level[0].hex()


class BackupManifest(NamedTuple):
    backup_counter: int
    suite_id: int
    created_at_utc: str
    key_ids: List[str]
    entry_hashes: List[str]
    merkle_root: str
    signature_hex: str


class BackupManager:
    """Creates encrypted backups and performs strict pre-restore Merkle and signature validation."""

    def __init__(self, admin_dsa_sk: bytes, admin_dsa_pk: bytes, backup_aead_key: Optional[bytes] = None):
        self.admin_dsa_sk = admin_dsa_sk
        self.admin_dsa_pk = admin_dsa_pk
        self.backup_key = backup_aead_key or secrets.token_bytes(32)
        self._aead = ChaCha20Poly1305(self.backup_key)
        self.last_restored_counter = 0

    def create_backup(self, backup_counter: int, key_records: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Create an encrypted backup bundle with signed Merkle manifest."""
        encrypted_entries: List[Dict[str, Any]] = []
        entry_hashes: List[str] = []
        key_ids: List[str] = []

        for rec in key_records:
            k_id = rec["key_id"]
            key_ids.append(k_id)
            payload = json.dumps(rec, sort_keys=True).encode("utf-8")
            nonce = secrets.token_bytes(12)
            ct = self._aead.encrypt(nonce, payload, f"backup-counter:{backup_counter}".encode("utf-8"))
            blob = nonce + ct
            e_hash = hashlib.sha256(blob).hexdigest()
            entry_hashes.append(e_hash)
            encrypted_entries.append({"key_id": k_id, "blob_hex": blob.hex(), "hash": e_hash})

        merkle_root = compute_merkle_root(entry_hashes)
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()

        manifest_data = {
            "backup_counter": backup_counter,
            "created_at_utc": now_utc,
            "entry_hashes": entry_hashes,
            "key_ids": key_ids,
            "merkle_root": merkle_root,
            "suite_id": 1,
        }
        manifest_bytes = json.dumps(manifest_data, sort_keys=True).encode("utf-8")
        sig = ml_dsa.sign(self.admin_dsa_sk, manifest_bytes)

        return {
            "manifest": manifest_data,
            "signature_hex": sig.hex(),
            "entries": encrypted_entries,
        }

    def verify_and_restore(self, backup_bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Verify signature, Merkle root, counter, and decrypt all entries."""
        manifest = backup_bundle.get("manifest", {})
        sig_hex = backup_bundle.get("signature_hex", "")
        entries = backup_bundle.get("entries", [])

        # 1. Verify DSA signature
        manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
        try:
            sig = bytes.fromhex(sig_hex)
            if not ml_dsa.verify(self.admin_dsa_pk, manifest_bytes, sig):
                raise BackupError("REPLACED_OR_INVALID_SIGNATURE: Manifest signature verification failed")
        except Exception as err:
            raise BackupError("REPLACED_OR_INVALID_SIGNATURE: Manifest signature invalid") from err

        # 2. Check monotonic backup counter to reject rollback
        counter = manifest.get("backup_counter", 0)
        if counter <= self.last_restored_counter:
            raise BackupError(
                f"ROLLBACK_REJECTED: Backup counter {counter} <= last restored {self.last_restored_counter}"
            )

        # 3. Verify Merkle root matches actual entries
        actual_hashes = [e["hash"] for e in entries]
        if actual_hashes != manifest.get("entry_hashes", []):
            raise BackupError("ENTRY_HASH_MISMATCH: Entry order or contents do not match manifest")

        actual_merkle = compute_merkle_root(actual_hashes)
        if actual_merkle != manifest.get("merkle_root"):
            raise BackupError(
                f"MERKLE_ROOT_MISMATCH: Computed {actual_merkle} != manifest {manifest.get('merkle_root')}"
            )

        # 4. Decrypt entries
        restored: List[Dict[str, Any]] = []
        for e in entries:
            raw_blob = bytes.fromhex(e["blob_hex"])
            if len(raw_blob) < 12:
                raise BackupError("CORRUPT_ENTRY: Entry blob too short")
            nonce, ct = raw_blob[:12], raw_blob[12:]
            try:
                pt = self._aead.decrypt(nonce, ct, f"backup-counter:{counter}".encode("utf-8"))
                restored.append(json.loads(pt.decode("utf-8")))
            except Exception as err:
                raise BackupError(f"ENTRY_DECRYPTION_FAILED: Failed to decrypt key {e.get('key_id')}") from err

        self.last_restored_counter = counter
        return restored
