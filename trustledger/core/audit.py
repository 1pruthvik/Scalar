"""Append-only audit log with cryptographic hash-chaining and HMAC verification."""
import datetime
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from trustledger.core.store import canonical_json_bytes


class AuditLog:
    """Manages append-only canonical audit logging."""

    def __init__(self, audit_path: Path):
        self.audit_path = audit_path

    def append_event(
        self,
        seq: int,
        prev_hash: str,
        op: str,
        actor: str,
        asset: str,
        request_id: str,
        decision: str,
        reason_code: str,
        k_audit: bytes,
    ) -> Tuple[str, Dict[str, Any]]:
        """Append an event to the audit log and return (new_hash, record)."""
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        record_core: Dict[str, Any] = {
            "actor": actor,
            "asset": asset,
            "decision": decision,
            "op": op,
            "prev_hash": prev_hash,
            "reason_code": reason_code,
            "request_id": request_id,
            "seq": seq,
            "timestamp": now_utc,
        }
        core_bytes = canonical_json_bytes(record_core)
        hasher = hashlib.sha256()
        hasher.update(prev_hash.encode("ascii"))
        hasher.update(core_bytes)
        record_hash = hasher.hexdigest()

        record_mac = hmac.new(k_audit, record_hash.encode("ascii"), hashlib.sha256).hexdigest()

        full_record = dict(record_core)
        full_record["record_hash"] = record_hash
        full_record["mac"] = record_mac

        line_bytes = canonical_json_bytes(full_record) + b"\n"

        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if sys.platform != "win32":
            fd = os.open(str(self.audit_path), flags, 0o600)
        else:
            fd = os.open(str(self.audit_path), flags)
        try:
            os.write(fd, line_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)

        return record_hash, full_record

    def find_request(self, request_id: str) -> Optional[Dict[str, Any]]:
        """Scan audit log from end to beginning to find matching request_id."""
        if not self.audit_path.exists():
            return None
        with open(self.audit_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                if rec.get("request_id") == request_id:
                    return rec
            except Exception:
                continue
        return None
