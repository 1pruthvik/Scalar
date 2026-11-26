"""Crash point fault injection framework and recovery manager."""
from typing import Optional, Set

from trustledger.keys.lifecycle import KeyLifecycleManager, KeyState
from trustledger.keys.rotation import RotationCoordinator, WALPhase


class CrashInjectedError(RuntimeError):
    """Exception raised by a simulated crash point."""
    pass


class CrashPointManager:
    """Configures named crash injection points for testing fault tolerance."""

    _active_crash_point: Optional[str] = None

    @classmethod
    def arm(cls, point_name: str) -> None:
        cls._active_crash_point = point_name

    @classmethod
    def disarm(cls) -> None:
        cls._active_crash_point = None

    @classmethod
    def trigger(cls, point_name: str) -> None:
        if cls._active_crash_point == point_name:
            cls._active_crash_point = None  # One-shot trigger
            raise CrashInjectedError(f"Simulated crash at point: {point_name}")


class RecoveryManager:
    """Deterministic recovery from crashed WAL states and assertion of post-crash invariants."""

    def __init__(self, coordinator: RotationCoordinator, lifecycle: KeyLifecycleManager):
        self.coordinator = coordinator
        self.lifecycle = lifecycle

    def recover(self) -> str:
        """Replay WAL, resolve half-done operations, and restore state deterministically."""
        wal_data = self.coordinator.read_wal()
        if not wal_data:
            return "NOOP: Clean state, nothing to recover"

        phase = wal_data.get("phase")
        new_key_id = wal_data.get("new_key_id")

        if phase == WALPhase.PREPARED:
            # Half-done rotation crashed before commit: Roll back cleanly
            self.coordinator.abort_rotation(new_key_id)
            return f"ROLLED_BACK: Aborted half-prepared key {new_key_id}"

        if phase == WALPhase.COMMITTED:
            # Crashed during/after commit: Ensure roll forward
            old_key_id = wal_data.get("old_key_id")
            if old_key_id and self.lifecycle.get_key(old_key_id):
                self.lifecycle.transition_state(old_key_id, KeyState.RETIRED)
            return f"ROLLED_FORWARD: Confirmed committed active key {new_key_id}"

        return "CLEAN: WAL in terminal phase"

    def assert_invariants(self) -> None:
        """Verify core safety invariants hold true post-recovery."""
        # Invariant 1: At most one ACTIVE key
        active_keys = [
            k for k, rec in self.lifecycle._keys.items() if rec.state == KeyState.ACTIVE
        ]
        if len(active_keys) > 1:
            raise AssertionError(f"Multiple ACTIVE keys found post-recovery: {active_keys}")

        # Invariant 2: No revoked key is resurrected to ACTIVE or PENDING
        for k, rec in self.lifecycle._keys.items():
            if rec.revoked_at_epoch is not None and rec.state != KeyState.REVOKED:
                raise AssertionError(f"Revoked key {k} resurrected into state {rec.state}")
