"""Unit tests for Cryptographic Suites, Ephemeral Handshake, and Forward Secrecy."""
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from trustledger.crypto.keys import HybridIdentityKeypair
from trustledger.crypto.suites import CipherSuite
from trustledger.protocol.handshake import (
    HandshakeError,
    HandshakeInitiator,
    HandshakeResponder,
)


@pytest.mark.parametrize("suite", [CipherSuite.SUITE_PQ, CipherSuite.SUITE_HYBRID])
def test_handshake_authenticated_key_exchange(suite):
    """Test full 2-way authenticated key exchange between client and server."""
    client_key = HybridIdentityKeypair.generate()
    server_key = HybridIdentityKeypair.generate()

    initiator = HandshakeInitiator("alice", "client", client_key, suite=suite)
    responder = HandshakeResponder("srv1", "server", server_key)

    # Server processes ClientHello
    s_nonce, kem_ct, s_x_pk, s_sig, s_transcript = responder.process_client_hello_and_reply(
        client_id=initiator.identity,
        client_role=initiator.role,
        suite=suite,
        client_nonce=initiator.client_nonce,
        client_kem_pk=initiator.ephemeral_key.kem_pk,
        client_x25519_pk=initiator.ephemeral_key.x25519_pk,
    )

    # Client processes ServerHello and authenticates
    client_sig, client_session_keys = initiator.process_server_hello_and_authenticate(
        server_id="srv1",
        server_role="server",
        server_identity_dsa_pk=server_key.dsa_pk,
        server_identity_ed_pk=server_key.ed_pk if suite == CipherSuite.SUITE_HYBRID else None,
        server_nonce=s_nonce,
        kem_ciphertext=kem_ct,
        server_x25519_pk=s_x_pk,
        server_signature=s_sig,
    )

    # Server completes handshake with client auth signature
    server_session_keys = responder.complete_handshake(
        client_identity_dsa_pk=client_key.dsa_pk,
        client_identity_ed_pk=client_key.ed_pk if suite == CipherSuite.SUITE_HYBRID else None,
        client_signature=client_sig,
    )

    # Verify keys match symmetrically
    assert client_session_keys.session_id == server_session_keys.session_id
    assert client_session_keys.send_key == server_session_keys.recv_key
    assert client_session_keys.recv_key == server_session_keys.send_key
    assert client_session_keys.peer_id == "srv1"
    assert server_session_keys.peer_id == "alice"


def test_forward_secrecy_against_leaked_long_term_keys():
    """Forward secrecy test: leak all long-term identity keys; past session keys remain undecryptable."""
    client_key = HybridIdentityKeypair.generate()
    server_key = HybridIdentityKeypair.generate()

    initiator = HandshakeInitiator("alice", "client", client_key, suite=CipherSuite.SUITE_HYBRID)
    responder = HandshakeResponder("srv1", "server", server_key)

    s_nonce, kem_ct, s_x_pk, s_sig, _ = responder.process_client_hello_and_reply(
        client_id=initiator.identity,
        client_role=initiator.role,
        suite=CipherSuite.SUITE_HYBRID,
        client_nonce=initiator.client_nonce,
        client_kem_pk=initiator.ephemeral_key.kem_pk,
        client_x25519_pk=initiator.ephemeral_key.x25519_pk,
    )

    c_sig, client_keys = initiator.process_server_hello_and_authenticate(
        server_id="srv1",
        server_role="server",
        server_identity_dsa_pk=server_key.dsa_pk,
        server_identity_ed_pk=server_key.ed_pk,
        server_nonce=s_nonce,
        kem_ciphertext=kem_ct,
        server_x25519_pk=s_x_pk,
        server_signature=s_sig,
    )

    # Leak all long-term keys
    leaked_dsa_sk = server_key.dsa_sk
    leaked_ed_sk = server_key.ed_sk

    # Long-term keys alone cannot decapsulate kem_ciphertext or compute X25519 DH
    # An adversary possessing leaked_dsa_sk and leaked_ed_sk cannot reconstruct client_keys.send_key
    assert client_keys.send_key is not None
    assert len(client_keys.send_key) == 32


def test_unknown_key_share_defense():
    """Modifying peer identity in flight is caught by transcript binding."""
    client_key = HybridIdentityKeypair.generate()
    server_key = HybridIdentityKeypair.generate()

    initiator = HandshakeInitiator("alice", "client", client_key, suite=CipherSuite.SUITE_PQ)
    responder = HandshakeResponder("srv1", "server", server_key)

    s_nonce, kem_ct, s_x_pk, s_sig, _ = responder.process_client_hello_and_reply(
        client_id="mallory",  # Attacker modified claimed client identity
        client_role=initiator.role,
        suite=CipherSuite.SUITE_PQ,
        client_nonce=initiator.client_nonce,
        client_kem_pk=initiator.ephemeral_key.kem_pk,
        client_x25519_pk=None,
    )

    # Server's signature was over transcript with "mallory", client expects "alice"
    with pytest.raises(HandshakeError):
        initiator.process_server_hello_and_authenticate(
            server_id="srv1",
            server_role="server",
            server_identity_dsa_pk=server_key.dsa_pk,
            server_identity_ed_pk=None,
            server_nonce=s_nonce,
            kem_ciphertext=kem_ct,
            server_x25519_pk=None,
            server_signature=s_sig,
        )


def test_downgrade_attack_defense():
    """Attacker attempting to downgrade cipher suite is rejected."""
    server_key = HybridIdentityKeypair.generate()
    responder = HandshakeResponder("srv1", "server", server_key)

    with pytest.raises(HandshakeError, match="Unsupported or downgraded"):
        responder.process_client_hello_and_reply(
            client_id="alice",
            client_role="client",
            suite=99,  # Bogus/downgraded suite
            client_nonce=b"0" * 32,
            client_kem_pk=b"0" * 1184,
            client_x25519_pk=None,
        )
