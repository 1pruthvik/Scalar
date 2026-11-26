"""Tamper-evident audit log tests: signature verification, hash-chaining, terminal checkpoints, injection resistance."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pqcrypto.sign.ml_dsa_65 as ml_dsa

from trustledger.audit.logger import SignedAuditLogger
from trustledger.audit.verifier import verify_log


def test_audit_log_clean_verification():
    pk, sk = ml_dsa.generate_keypair()
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = Path(tmp_dir) / "audit.log"
        logger = SignedAuditLogger(log_file, "key-01", sk, checkpoint_interval=5)

        for i in range(12):
            logger.append_entry(
                actor=f"user-{i % 3}",
                action="read",
                target=f"doc-{i}",
                decision="allow" if i % 2 == 0 else "deny",
            )
        logger.finalize()

        passed, reason, _ = verify_log(log_file, pk)
        assert passed is True
        assert reason == "OK"


def test_tail_truncation_and_empty_log_rejected():
    """H-04: Tail truncation and empty log must fail verification with TRUNCATED."""
    pk, sk = ml_dsa.generate_keypair()
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = Path(tmp_dir) / "audit.log"
        logger = SignedAuditLogger(log_file, "key-01", sk, checkpoint_interval=10)
        for i in range(5):
            logger.append_entry("actor", "read", f"doc-{i}", "allow")
        logger.finalize()

        lines = log_file.read_bytes().splitlines()
        # 1. Truncate last 3 lines (terminal checkpoint + 2 entries)
        log_file.write_bytes(b"\n".join(lines[:-3]) + b"\n")
        passed, reason, _ = verify_log(log_file, pk)
        assert passed is False
        assert "TRUNCATED" in reason

        # 2. Truncate to zero bytes
        log_file.write_bytes(b"")
        passed, reason, _ = verify_log(log_file, pk)
        assert passed is False
        assert "TRUNCATED" in reason


def test_tamper_detection_invariants():
    pk, sk = ml_dsa.generate_keypair()
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = Path(tmp_dir) / "audit.log"
        logger = SignedAuditLogger(log_file, "key-01", sk, checkpoint_interval=10)

        for i in range(15):
            logger.append_entry("actor", "read", f"doc-{i}", "allow")
        logger.finalize()

        lines = log_file.read_bytes().splitlines()

        # 1. Tamper single field in record 2
        rec = json.loads(lines[1].decode("utf-8"))
        rec["decision"] = "deny"
        tampered_bytes = json.dumps(rec, sort_keys=True).encode("utf-8")
        bad_lines = list(lines)
        bad_lines[1] = tampered_bytes
        log_file.write_bytes(b"\n".join(bad_lines) + b"\n")

        passed, reason, _ = verify_log(log_file, pk)
        assert passed is False
        assert "HASH_BREAK" in reason or "BAD_SIG" in reason

        # 2. Delete record (causes SEQ_GAP)
        del lines[3]
        log_file.write_bytes(b"\n".join(lines) + b"\n")
        passed, reason, _ = verify_log(log_file, pk)
        assert passed is False
        assert "SEQ_GAP" in reason or "HASH_BREAK" in reason


def test_injection_resistance_free_text():
    """Prove CRLF, quotes, delimiters, NUL, and unicode in user text stay inert inside single record."""
    pk, sk = ml_dsa.generate_keypair()
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = Path(tmp_dir) / "audit.log"
        logger = SignedAuditLogger(log_file, "key-01", sk, checkpoint_interval=10)

        malicious_input = 'evil\r\n{"seq": 999, "action": "fake"}\n\x00\u202eRTL_OVERRIDE'
        logger.append_entry(
            actor="admin",
            action="update",
            target=malicious_input,
            decision="allow",
        )
        logger.finalize()

        lines = log_file.read_bytes().splitlines()
        assert len(lines) == 2  # 1 entry + 1 terminal checkpoint
        entry = json.loads(lines[0].decode("utf-8"))
        assert entry["target"] == malicious_input

        passed, reason, _ = verify_log(log_file, pk)
        assert passed is True


def test_cli_verify_log():
    pk, sk = ml_dsa.generate_keypair()
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = Path(tmp_dir) / "audit.log"
        logger = SignedAuditLogger(log_file, "key-01", sk, checkpoint_interval=5)
        logger.append_entry("alice", "read", "asset1", "allow")
        logger.finalize()

        cmd = [
            sys.executable,
            "-m",
            "trustledger.cli",
            "verify-log",
            str(log_file),
            "--pubkey-hex",
            pk.hex(),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        assert res.returncode == 0
        assert "PASS: Log integrity verified" in res.stdout
