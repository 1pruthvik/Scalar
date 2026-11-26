"""Core state storage and canonical encoding.

Guarantees:
- Strict state isolation
- Atomic write with durability (fsync + replace)
- HKDF key derivation from key_material with random salt
- HMAC-SHA256 integrity verification on load (fail closed)
- Zero plaintext storage of raw key_material
"""
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = 1
GENESIS_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def canonical_json_bytes(data: Any) -> bytes:
    """Format dictionary or list into canonical UTF-8 JSON bytes."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def hkdf_extract_and_expand_sha256(salt: bytes, ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF using stdlib hmac and hashlib.sha256."""
    if not salt:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    # RFC 5869 Expand
    n = (length + 31) // 32
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm.extend(t)
    return bytes(okm[:length])


def get_state_dir() -> Path:
    """Determine writable state directory from environment or private fallback."""
    env_dir = os.environ.get("TRACK4_STATE_DIR")
    if env_dir:
        path = Path(env_dir)
    else:
        path = Path(tempfile.gettempdir()) / "track4-trustledger-core"
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(str(path), 0o700)
        except OSError:
            pass
    return path


class IntegrityError(RuntimeError):
    """Raised when state tampering or integrity mismatch is detected."""
    pass


class StateStore:
    """Durable state storage with HMAC integrity verification."""

    def __init__(self, state_dir: Optional[Path] = None):
        self.state_dir = state_dir or get_state_dir()
        self.state_file = self.state_dir / "state.json"
        self.lock_file = self.state_dir / "state.lock"
        self.audit_file = self.state_dir / "audit.log"

    def compute_mac(self, k_state: bytes, state_data: Dict[str, Any]) -> str:
        """Compute HMAC-SHA256 hex string over canonical state excluding state_mac."""
        copy_data = {k: v for k, v in state_data.items() if k != "state_mac"}
        return hmac.new(k_state, canonical_json_bytes(copy_data), hashlib.sha256).hexdigest()

    def derive_keys(self, salt: bytes, key_material: str) -> Tuple[bytes, bytes]:
        """Derive (k_state, k_audit) from raw key_material via HKDF."""
        ikm = key_material.encode("utf-8")
        k_state = hkdf_extract_and_expand_sha256(salt, ikm, b"trustledger:state:v1", 32)
        k_audit = hkdf_extract_and_expand_sha256(salt, ikm, b"trustledger:audit:v1", 32)
        return k_state, k_audit

    def initialize(
        self,
        owners: Dict[str, str],
        contents: Dict[str, str],
        disabled: List[str],
        key_material: str,
    ) -> None:
        """Initialize fresh state and reset audit log."""
        salt = secrets.token_bytes(32)
        k_state, k_audit = self.derive_keys(salt, key_material)

        # Store derived keys in separate 0600 file so key_material is discarded
        keys_blob = {
            "salt_hex": salt.hex(),
            "k_state_hex": k_state.hex(),
            "k_audit_hex": k_audit.hex(),
        }
        keys_file = self.state_dir / "keys.blob"
        self._atomic_write(keys_file, canonical_json_bytes(keys_blob))

        state_data: Dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "version": 1,
            "salt_hex": salt.hex(),
            "owners": dict(owners),
            "contents": dict(contents),
            "disabled": sorted(list(set(disabled))),
            "revoked_tombstones": sorted(list(set(disabled))),
            "last_seq": 0,
            "last_hash": GENESIS_HASH,
        }
        state_data["state_mac"] = self.compute_mac(k_state, state_data)
        self._atomic_write(self.state_file, canonical_json_bytes(state_data))

        # Reset audit log
        if self.audit_file.exists():
            self.audit_file.unlink()
        self.audit_file.touch(mode=0o600, exist_ok=True)

    def load_keys(self) -> Tuple[bytes, bytes]:
        """Load derived keys from keys.blob."""
        keys_file = self.state_dir / "keys.blob"
        if not keys_file.exists():
            raise FileNotFoundError("Keys blob not found; state uninitialized.")
        data = json.loads(keys_file.read_bytes().decode("utf-8"))
        return bytes.fromhex(data["k_state_hex"]), bytes.fromhex(data["k_audit_hex"])

    def load_state(self) -> Dict[str, Any]:
        """Load state and verify integrity."""
        if not self.state_file.exists():
            raise FileNotFoundError("State file not found.")
        k_state, _ = self.load_keys()
        raw_bytes = self.state_file.read_bytes()
        state_data = json.loads(raw_bytes.decode("utf-8"))

        recorded_mac = state_data.get("state_mac", "")
        expected_mac = self.compute_mac(k_state, state_data)
        if not hmac.compare_digest(recorded_mac, expected_mac):
            raise IntegrityError("State integrity violation: HMAC mismatch.")
        return state_data

    def save_state(self, state_data: Dict[str, Any]) -> None:
        """Save updated state with fresh MAC and version bump."""
        k_state, _ = self.load_keys()
        state_data["version"] = state_data.get("version", 1) + 1
        state_data["state_mac"] = self.compute_mac(k_state, state_data)
        self._atomic_write(self.state_file, canonical_json_bytes(state_data))

    def _atomic_write(self, target_path: Path, data: bytes) -> None:
        """Write to temp file, fsync, and replace atomically."""
        tmp_path = target_path.with_name(f"{target_path.name}.tmp.{secrets.token_hex(8)}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        if sys.platform != "win32":
            fd = os.open(str(tmp_path), flags, 0o600)
        else:
            fd = os.open(str(tmp_path), flags)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

        os.replace(tmp_path, target_path)

        # Fsync directory on POSIX
        if sys.platform != "win32":
            try:
                dir_fd = os.open(str(target_path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
