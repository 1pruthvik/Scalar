"""Cluster node model with local state and use-time revocation enforcement."""
import time

from trustledger.keys.lifecycle import KeyLifecycleManager


class ClusterNode:
    """Individual cluster node with localized key lifecycle and instant revocation checks."""

    def __init__(self, node_id: str, lifecycle: KeyLifecycleManager | None = None):
        self.node_id = node_id
        self.lifecycle = lifecycle or KeyLifecycleManager()
        self.revoked_actors: set[str] = set()
        self.revocation_version = 0
        self.last_updated_time = time.monotonic()

    def apply_revocation(self, actor: str, version: int) -> bool:
        """Apply a new revocation if version is monotonically increasing."""
        if version > self.revocation_version:
            self.revoked_actors.add(actor)
            self.revocation_version = version
            self.last_updated_time = time.monotonic()
            return True
        return False

    def can_access(self, actor: str, asset_owner: str) -> tuple[bool, str]:
        """Use-time permission and revocation check."""
        if actor in self.revoked_actors:
            return False, "ACTOR_REVOKED"
        if actor != asset_owner:
            return False, "NOT_OWNER"
        return True, "AUTHORIZED"
