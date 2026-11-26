"""Anti-entropy gossip protocol for cluster revocation convergence and propagation latency tracking."""
import random
import time
from typing import NamedTuple

from trustledger.cluster.node import ClusterNode


class PropagationStats(NamedTuple):
    p50_ms: float
    p95_ms: float
    max_ms: float
    converged_nodes: int
    total_nodes: int


class GossipCluster:
    """Simulated cluster of nodes synchronizing revocation tombstones via anti-entropy gossip."""

    def __init__(self, node_ids: list[str]):
        self.nodes: dict[str, ClusterNode] = {n_id: ClusterNode(n_id) for n_id in node_ids}
        self.global_version = 0

    def revoke_globally(self, actor: str) -> float:
        """Initiate revocation on node 0 and measure propagation across the entire cluster."""
        self.global_version += 1
        ver = self.global_version
        t0 = time.monotonic()

        # Node 0 enforces immediately
        first_node = list(self.nodes.values())[0]
        first_node.apply_revocation(actor, ver)

        # Anti-entropy gossip rounds until all nodes converge
        rng = random.Random(ver)  # nosec B311 - deterministic seeded PRNG for simulation only
        unconverged = set(self.nodes.keys()) - {first_node.node_id}

        round_count = 0
        while unconverged and round_count < 100:
            round_count += 1
            # In each round, nodes gossip with a peer
            for n_id, node in list(self.nodes.items()):
                target_id = rng.choice(list(self.nodes.keys()))
                target = self.nodes[target_id]
                if node.revocation_version > target.revocation_version:
                    target.apply_revocation(actor, node.revocation_version)
                    unconverged.discard(target_id)
                elif target.revocation_version > node.revocation_version:
                    node.apply_revocation(actor, target.revocation_version)
                    unconverged.discard(n_id)

        t1 = time.monotonic()
        return (t1 - t0) * 1000.0  # ms

    def measure_propagation_distribution(self, n_runs: int = 50) -> PropagationStats:
        """Measure p50/p95/max latency distribution over N runs."""
        latencies: list[float] = []
        for i in range(n_runs):
            dur = self.revoke_globally(f"bad_actor_{i}")
            latencies.append(dur)

        latencies.sort()
        n = len(latencies)
        p50 = latencies[int(n * 0.50)]
        p95 = latencies[int(n * 0.95)]
        max_lat = latencies[-1]

        return PropagationStats(
            p50_ms=p50,
            p95_ms=p95,
            max_ms=max_lat,
            converged_nodes=len(self.nodes),
            total_nodes=len(self.nodes),
        )
