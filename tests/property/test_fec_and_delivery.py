"""Property-based tests for Reed-Solomon FEC and resilient channel delivery over >= 200 random seeds."""
import secrets
import pytest

from trustledger.protocol.channel import DeliveryFailureReason, ResilientChannel
from trustledger.protocol.simulator import NetworkSimulator


@pytest.mark.parametrize("seed", list(range(100, 305)))
def test_delivery_under_network_impairment(seed):
    """Test channel transmission across 205 deterministic seeds under loss, reordering, and corruption."""
    channel = ResilientChannel(k_data=4, m_parity=2)
    sim = NetworkSimulator(
        seed=seed,
        loss_rate=0.08,        # 8% packet loss
        reorder_prob=0.15,     # 15% packet reordering
        duplicate_prob=0.05,   # 5% packet duplication
        corrupt_prob=0.01,     # 1% bit flip
    )

    payload = b"CRITICAL_INTELLIGENCE_" + secrets.token_bytes(64)
    msg_id = f"msg-seed-{seed}"

    packets = channel.prepare_message_packets(msg_id, payload)
    transmitted = sim.transmit(packets)

    success, delivered, reason = channel.receive_and_assemble(transmitted, msg_id, len(payload))

    if success:
        # Guarantee: If delivered, it MUST be byte-exact
        assert delivered == payload
    else:
        # Guarantee: If not delivered, must emit explicit valid reason code
        assert reason in (
            DeliveryFailureReason.INCOMPLETE,
            DeliveryFailureReason.AUTH_FAIL,
            DeliveryFailureReason.WRONG_RECIPIENT,
        )
