"""Offline audit log verifier reporting exact failure codes."""
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pqcrypto.sign.ml_dsa_65 as ml_dsa

from trustledger.core.store import canonical_json_bytes
from trustledger.keys.backup import compute_merkle_root

GENESIS_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class VerifyLogResult(Tuple[bool, str, Optional[Dict[str, Any]]]):
    pass


def verify_log(log_path: Path, signer_pk: bytes) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Verify log integrity offline using only the signer's public key.
    
    Returns:
        (passed, reason_code, offending_record)
        Reason codes: OK, BAD_SIG, HASH_BREAK, SEQ_GAP, CHECKPOINT_MISMATCH, TRUNCATED, UNKNOWN_SIGNER
    """
    path = Path(log_path)
    if not path.exists():
        return False, "TRUNCATED: Log file does not exist", None

    lines = path.read_bytes().splitlines()
    if not lines:
        return True, "OK: Empty log is trivially valid", None

    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    accumulated_hashes: List[str] = []

    for line_idx, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line.decode("utf-8"))
        except Exception:
            return False, f"TRUNCATED: Unparseable log line at line {line_idx}", None

        if not isinstance(entry, dict):
            return False, f"TRUNCATED: Line {line_idx} is not a valid JSON object", None

        # Checkpoint line verification
        if entry.get("op") == "checkpoint":
            cp_copy = {k: v for k, v in entry.items() if k != "signature"}
            cp_bytes = canonical_json_bytes(cp_copy)
            sig_hex = entry.get("signature", "")
            try:
                sig = bytes.fromhex(sig_hex)
                if not ml_dsa.verify(signer_pk, cp_bytes, sig):
                    return False, f"BAD_SIG: Checkpoint signature invalid at line {line_idx}", entry
            except Exception:
                return False, f"BAD_SIG: Checkpoint signature malformed at line {line_idx}", entry

            expected_merkle = compute_merkle_root(accumulated_hashes)
            if entry.get("merkle_root") != expected_merkle:
                return False, f"CHECKPOINT_MISMATCH: Computed {expected_merkle} != {entry.get('merkle_root')} at line {line_idx}", entry

            accumulated_hashes = []
            continue

        # Standard entry verification
        seq = entry.get("seq")
        if seq != expected_seq:
            return False, f"SEQ_GAP: Expected seq {expected_seq}, found {seq} at line {line_idx}", entry

        prev_hash = entry.get("prev_hash")
        if prev_hash != expected_prev_hash:
            return False, f"HASH_BREAK: Prev hash mismatch at seq {seq} (line {line_idx})", entry

        entry_copy = {k: v for k, v in entry.items() if k not in ("signature", "entry_hash")}
        core_bytes = canonical_json_bytes(entry_copy)
        expected_hash = entry.get("entry_hash")

        import hashlib
        calc_hash = hashlib.sha256(core_bytes).hexdigest()
        if expected_hash != calc_hash:
            return False, f"HASH_BREAK: Entry hash corrupted at seq {seq} (line {line_idx})", entry

        sig_hex = entry.get("signature", "")
        try:
            sig = bytes.fromhex(sig_hex)
            if not ml_dsa.verify(signer_pk, core_bytes, sig):
                return False, f"BAD_SIG: Signature verification failed at seq {seq} (line {line_idx})", entry
        except Exception:
            return False, f"BAD_SIG: Malformed signature hex at seq {seq} (line {line_idx})", entry

        accumulated_hashes.append(expected_hash)
        expected_prev_hash = expected_hash
        expected_seq += 1

    return True, "OK", None
