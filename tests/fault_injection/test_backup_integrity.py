"""Encrypted backup integrity, Merkle root verification, and anti-rollback tests."""
import pytest
import pqcrypto.sign.ml_dsa_65 as ml_dsa

from trustledger.keys.backup import BackupError, BackupManager


def test_encrypted_backup_roundtrip():
    pk, sk = ml_dsa.generate_keypair()
    mgr = BackupManager(admin_dsa_sk=sk, admin_dsa_pk=pk)

    entries = [
        {"key_id": "key-01", "epoch": 1, "state": "ACTIVE"},
        {"key_id": "key-02", "epoch": 2, "state": "PENDING"},
    ]

    bundle = mgr.create_backup(backup_counter=101, key_records=entries)
    restored = mgr.verify_and_restore(bundle)
    assert len(restored) == 2
    assert restored[0]["key_id"] == "key-01"


def test_backup_tampering_and_rollback_rejection():
    pk, sk = ml_dsa.generate_keypair()
    mgr = BackupManager(admin_dsa_sk=sk, admin_dsa_pk=pk)

    entries = [{"key_id": "key-01", "epoch": 1, "state": "ACTIVE"}]
    bundle = mgr.create_backup(backup_counter=200, key_records=entries)

    # 1. Successful restore
    mgr.verify_and_restore(bundle)

    # 2. Rollback attempt (same or lower counter)
    with pytest.raises(BackupError, match="ROLLBACK_REJECTED"):
        mgr.verify_and_restore(bundle)

    # 3. Signature tampering on fresh bundle
    bundle2 = mgr.create_backup(backup_counter=201, key_records=entries)
    bundle2["signature_hex"] = "00" * 3309
    with pytest.raises(BackupError, match="REPLACED_OR_INVALID_SIGNATURE"):
        mgr.verify_and_restore(bundle2)

    # 4. Entry corruption / bit flip with unchanged declared hash (must fail ENTRY_HASH_MISMATCH before AEAD)
    bundle3 = mgr.create_backup(backup_counter=202, key_records=entries)
    bad_blob = bytearray.fromhex(bundle3["entries"][0]["blob_hex"])
    bad_blob[15] ^= 0xFF
    bundle3["entries"][0]["blob_hex"] = bad_blob.hex()
    with pytest.raises(BackupError, match="ENTRY_HASH_MISMATCH|MERKLE_ROOT_MISMATCH"):
        mgr.verify_and_restore(bundle3)
