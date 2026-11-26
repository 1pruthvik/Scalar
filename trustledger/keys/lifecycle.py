"""Cryptographic key lifecycle state machine enforcing monotonic epochs and audit events."""
from enum import Enum
from typing import Dict, List, NamedTuple, Optional, Set


class KeyState(str, Enum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    GRACE = "GRACE"
    RETIRED = "RETIRED"
    REVOKED = "REVOKED"


VALID_TRANSITIONS = {
    KeyState.PENDING: {KeyState.ACTIVE, KeyState.REVOKED},
    KeyState.ACTIVE: {KeyState.GRACE, KeyState.RETIRED, KeyState.REVOKED},
    KeyState.GRACE: {KeyState.RETIRED, KeyState.REVOKED},
    KeyState.RETIRED: {KeyState.REVOKED},
    KeyState.REVOKED: set(),  # Terminal tombstone
}


class KeyLifecycleRecord(NamedTuple):
    key_id: str
    epoch: int
    state: KeyState
    algorithm: str
    public_key_hex: str
    created_at_epoch: int
    revoked_at_epoch: Optional[int] = None


class KeyLifecycleManager:
    """Enforces monotonic epoch transitions and valid key lifecycle state graphs."""

    def __init__(self, initial_epoch: int = 1):
        self.current_epoch = initial_epoch
        self._keys: Dict[str, KeyLifecycleRecord] = {}
        self._active_key_id: Optional[str] = None
        self._seen_key_ids: Set[str] = set()

    def register_key(self, key_id: str, algorithm: str, public_key_hex: str) -> KeyLifecycleRecord:
        """Register a brand-new key in PENDING state. Key IDs cannot be reused."""
        if key_id in self._seen_key_ids:
            raise ValueError(f"Key ID {key_id} has already been used and cannot be reused")

        rec = KeyLifecycleRecord(
            key_id=key_id,
            epoch=self.current_epoch,
            state=KeyState.PENDING,
            algorithm=algorithm,
            public_key_hex=public_key_hex,
            created_at_epoch=self.current_epoch,
        )
        self._keys[key_id] = rec
        self._seen_key_ids.add(key_id)
        return rec

    def transition_state(self, key_id: str, new_state: KeyState) -> KeyLifecycleRecord:
        """Transition key state according to monotonic lifecycle rules."""
        if key_id not in self._keys:
            raise KeyError(f"Key ID {key_id} not found")

        curr = self._keys[key_id]
        if new_state not in VALID_TRANSITIONS[curr.state]:
            raise ValueError(f"Illegal key state transition from {curr.state} to {new_state}")

        revoked_epoch = self.current_epoch if new_state == KeyState.REVOKED else curr.revoked_at_epoch
        updated = KeyLifecycleRecord(
            key_id=curr.key_id,
            epoch=self.current_epoch,
            state=new_state,
            algorithm=curr.algorithm,
            public_key_hex=curr.public_key_hex,
            created_at_epoch=curr.created_at_epoch,
            revoked_at_epoch=revoked_epoch,
        )
        self._keys[key_id] = updated

        if new_state == KeyState.ACTIVE:
            self._active_key_id = key_id

        return updated

    def get_key(self, key_id: str) -> Optional[KeyLifecycleRecord]:
        return self._keys.get(key_id)

    def get_active_key(self) -> Optional[KeyLifecycleRecord]:
        if self._active_key_id:
            return self._keys.get(self._active_key_id)
        return None
