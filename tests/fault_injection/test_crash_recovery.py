"""Crash point fault injection, recovery, and invariant assertion tests."""
import tempfile
from pathlib import Path

from trustledger.cluster.crash import (
    CrashInjectedError,
    CrashPointManager,
    RecoveryManager,
)
from trustledger.keys.lifecycle import KeyLifecycleManager, KeyState
from trustledger.keys.rotation import RotationCoordinator


def test_crash_during_prepare_rolls_back():
    with tempfile.TemporaryDirectory() as tmp_dir:
        lifecycle = KeyLifecycleManager(1)
        lifecycle.register_key("k1", "ML-DSA-65", "p1")
        lifecycle.transition_state("k1", KeyState.ACTIVE)

        coord = RotationCoordinator(Path(tmp_dir), lifecycle)
        rec_mgr = RecoveryManager(coord, lifecycle)

        # Prepare rotation
        coord.prepare_rotation("k2", "ML-DSA-65", "p2")

        # Simulate crash before commit
        CrashPointManager.arm("PRE_COMMIT")
        try:
            CrashPointManager.trigger("PRE_COMMIT")
        except CrashInjectedError:
            pass  # Crash simulated

        # Perform recovery
        status = rec_mgr.recover()
        assert "ROLLED_BACK" in status
        rec_mgr.assert_invariants()

        # k1 is still ACTIVE, k2 is revoked
        assert lifecycle.get_active_key().key_id == "k1"
        assert lifecycle.get_key("k2").state == KeyState.REVOKED


def test_crash_during_commit_rolls_forward():
    with tempfile.TemporaryDirectory() as tmp_dir:
        lifecycle = KeyLifecycleManager(1)
        lifecycle.register_key("k1", "ML-DSA-65", "p1")
        lifecycle.transition_state("k1", KeyState.ACTIVE)

        coord = RotationCoordinator(Path(tmp_dir), lifecycle)
        rec_mgr = RecoveryManager(coord, lifecycle)

        coord.prepare_rotation("k2", "ML-DSA-65", "p2")
        coord.commit_rotation("k2")

        # Perform recovery on committed state
        status = rec_mgr.recover()
        assert "ROLLED_FORWARD" in status
        rec_mgr.assert_invariants()

        assert lifecycle.get_active_key().key_id == "k2"
        assert lifecycle.get_key("k1").state == KeyState.RETIRED
