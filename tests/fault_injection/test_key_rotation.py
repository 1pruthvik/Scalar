"""Key rotation, two-phase commit, and dual-key acceptance tests."""
import tempfile
from pathlib import Path

from trustledger.keys.lifecycle import KeyLifecycleManager, KeyState
from trustledger.keys.rotation import RotationCoordinator


def test_two_phase_commit_key_rotation():
    with tempfile.TemporaryDirectory() as tmp_dir:
        lifecycle = KeyLifecycleManager(initial_epoch=1)
        coordinator = RotationCoordinator(Path(tmp_dir), lifecycle)

        # 1. Setup initial active key
        lifecycle.register_key("key-v1", "ML-DSA-65", "pub1")
        lifecycle.transition_state("key-v1", KeyState.ACTIVE)
        assert lifecycle.get_active_key().key_id == "key-v1"

        # 2. Phase 1: Prepare rotation to key-v2
        prep = coordinator.prepare_rotation("key-v2", "ML-DSA-65", "pub2")
        assert prep["new_key_id"] == "key-v2"
        assert prep["target_epoch"] == 2
        assert lifecycle.get_key("key-v2").state == KeyState.PENDING

        # 3. Phase 2: Commit rotation at t=1000 with 300s grace
        coord_t0 = 1000.0
        commit = coordinator.commit_rotation("key-v2", now=coord_t0)
        assert commit["new_key_id"] == "key-v2"
        assert commit["active_epoch"] == 2

        # Verify new key is ACTIVE and old key transitioned to GRACE
        assert lifecycle.get_active_key().key_id == "key-v2"
        assert lifecycle.get_key("key-v1").state == KeyState.GRACE
        assert lifecycle.current_epoch == 2

        # Dual-key acceptance within grace window
        ok_new, _ = lifecycle.verify_key_for_request("key-v2", now=coord_t0 + 100.0)
        ok_old_grace, _ = lifecycle.verify_key_for_request("key-v1", now=coord_t0 + 100.0)
        assert ok_new is True
        assert ok_old_grace is True

        # Cutoff enforcement after grace period expires
        ok_old_after, reason_after = lifecycle.verify_key_for_request("key-v1", now=coord_t0 + 301.0)
        assert ok_old_after is False
        assert reason_after == "KEY_EXPIRED_AFTER_GRACE"


def test_key_id_cannot_be_reused():
    lifecycle = KeyLifecycleManager()
    lifecycle.register_key("unique-key", "ML-DSA-65", "pub")
    lifecycle.transition_state("unique-key", KeyState.REVOKED)

    import pytest
    with pytest.raises(ValueError, match="cannot be reused"):
        lifecycle.register_key("unique-key", "ML-DSA-65", "pub")
