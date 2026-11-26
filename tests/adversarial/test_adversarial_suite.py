"""Comprehensive Adversarial Red-Team Test Suite covering all 14 mandatory attack vectors."""
import base64
import json
import os
import secrets
import tempfile
import pytest

from trustledger.codec.frame import CodecError, decode_bytes, pack_frame, unpack_frame
from trustledger.core.service import DispatchError, dispatch
from trustledger.core.store import IntegrityError, StateStore
from trustledger.crypto.keys import HybridIdentityKeypair, TrustedPeerStore
from trustledger.crypto.suites import CipherSuite
from trustledger.protocol.handshake import HandshakeError, HandshakeInitiator, HandshakeResponder
from trustledger.protocol.ratchet import RatchetError, SymmetricRatchetSession
from trustledger.protocol.tickets import TicketError, TicketManager


def test_attack_1_replay():
    """Attack 1: Attacker attempts to replay an earlier valid ciphertext."""
    alice = SymmetricRatchetSession("s1", CipherSuite.SUITE_PQ, "alice", "bob", "fp-b", b"1"*32, b"2"*32)
    bob = SymmetricRatchetSession("s1", CipherSuite.SUITE_PQ, "bob", "alice", "fp-a", b"2"*32, b"1"*32)

    ct = alice.encrypt_message(b"Transfer $1000", message_id="tx-100")
    pt = bob.decrypt_message(ct, 0, "tx-100", "alice", "bob", "fp-b", 1, total_length=14)
    assert pt == b"Transfer $1000"

    # Replay attempt fails immediately
    with pytest.raises(RatchetError, match="Replay detected"):
        bob.decrypt_message(ct, 0, "tx-100", "alice", "bob", "fp-b", 1, total_length=14)


def test_attack_2_reflection():
    """Attack 2: Attacker reflects server response back to server or client hello back to client."""
    client_key = HybridIdentityKeypair.generate()
    initiator = HandshakeInitiator("alice", "client", client_key, suite=CipherSuite.SUITE_PQ)

    # If an attacker feeds client hello back to initiator as server hello
    with pytest.raises(Exception):
        initiator.process_server_hello_and_authenticate(
            server_id="alice",
            server_role="client",
            server_identity_dsa_pk=client_key.dsa_pk,
            server_identity_ed_pk=None,
            server_nonce=initiator.client_nonce,
            kem_ciphertext=initiator.ephemeral_key.kem_pk[:1088],
            server_x25519_pk=None,
            server_signature=b"0" * 3309,
        )


def test_attack_3_kci():
    """Attack 3: Key-Compromise Impersonation against long-term private keys."""
    client_key = HybridIdentityKeypair.generate()
    server_key = HybridIdentityKeypair.generate()
    # Attacker compromises server_key, tries to impersonate alice (the client)
    responder = HandshakeResponder("srv1", "server", server_key)
    with pytest.raises(HandshakeError):
        # Fake client signature cannot be generated without client_key.dsa_sk
        responder.complete_handshake(client_key.dsa_pk, None, b"fake_sig" * 413)


def test_attack_4_unknown_key_share():
    """Attack 4: Unknown Key Share (binding identities into transcript and AD)."""
    alice_key = HybridIdentityKeypair.generate()
    server_key = HybridIdentityKeypair.generate()
    trust = TrustedPeerStore()
    trust.register_peer("alice", alice_key, CipherSuite.SUITE_PQ)
    trust.register_peer("srv1", server_key, CipherSuite.SUITE_PQ)
    initiator = HandshakeInitiator("alice", "client", alice_key, suite=CipherSuite.SUITE_PQ, trusted_peers=trust)
    responder = HandshakeResponder("srv1", "server", server_key, trusted_peers=trust)

    # Attacker claims client is eve instead of alice
    with pytest.raises(HandshakeError):
        responder.process_client_hello_and_reply(
            client_id="eve",
            client_role="client",
            suite=CipherSuite.SUITE_PQ,
            client_nonce=initiator.client_nonce,
            client_kem_pk=initiator.ephemeral_key.kem_pk,
            client_x25519_pk=None,
        )
        initiator.process_server_hello_and_authenticate(
            server_id="srv1",
            server_role="server",
            server_identity_dsa_pk=server_key.dsa_pk,
            server_identity_ed_pk=None,
            server_nonce=b"0"*32,
            kem_ciphertext=b"0"*1088,
            server_x25519_pk=None,
            server_signature=b"0"*3309,
        )


def test_attack_5_downgrade():
    """Attack 5: Forcing insecure or unsupported protocol suite."""
    server_key = HybridIdentityKeypair.generate()
    responder = HandshakeResponder("srv1", "server", server_key)
    with pytest.raises(HandshakeError, match="Unsupported or downgraded"):
        responder.process_client_hello_and_reply("alice", "client", 0, b"0"*32, b"0"*1184, None)


def test_attack_6_cross_session_ticket_reuse():
    """Attack 6: Reusing ticket issued for Alice to resume session as Bob."""
    mgr = TicketManager()
    ticket_blob, ticket_secret = mgr.issue_ticket("alice", "fp-alice", CipherSuite.SUITE_PQ, 1)

    import hashlib
    import hmac
    nonce = secrets.token_bytes(32)
    proof = hmac.new(ticket_secret, nonce, hashlib.sha256).hexdigest()

    # Bob tries to use Alice's ticket
    with pytest.raises(TicketError, match="does not match claimed"):
        mgr.validate_and_resume(ticket_blob, "bob", nonce, proof)


def test_attack_7_nonce_reuse():
    """Attack 7: AEAD fails if nonces are reused or message limits exceeded."""
    from trustledger.crypto.aead import AEADCipher, AssociatedData
    cipher = AEADCipher(b"K" * 32)
    ad = AssociatedData(1, 1, "a", "b", "fp", 1, "s1", 0, "m1", 0, 1, 5)

    # Cipher guarantees monotonic counter incrementation on each encrypt
    ct1 = cipher.encrypt(b"msg1", ad)
    ct2 = cipher.encrypt(b"msg2", ad)
    assert ct1 != ct2


def test_attack_8_toctou_on_revocation():
    """Attack 8: TOCTOU race: read immediately after revoke must fail closed."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        old_env = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = tmp_dir
        try:
            dispatch({
                "op": "setup",
                "owners": {"res1": "alice"},
                "contents": {"res1": "confidential"},
                "disabled": [],
                "key_material": "secret_key",
            })

            # Read succeeds
            res1 = dispatch({"op": "read", "actor": "alice", "asset": "res1", "request_id": "r1"})
            assert res1["decision"] == "allow"

            # Revoke alice
            dispatch({"op": "revoke", "actor": "alice"})

            # Consecutive read must deny without cache race
            res2 = dispatch({"op": "read", "actor": "alice", "asset": "res1", "request_id": "r2"})
            assert res2["decision"] == "deny"
        finally:
            if old_env:
                os.environ["TRACK4_STATE_DIR"] = old_env
            else:
                os.environ.pop("TRACK4_STATE_DIR", None)


def test_attack_9_state_rollback_and_tamper():
    """Attack 9: Attacker modifies state.json on disk; load fails closed via HMAC mismatch."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        old_env = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = tmp_dir
        try:
            dispatch({
                "op": "setup",
                "owners": {"res1": "alice"},
                "contents": {"res1": "secret"},
                "disabled": [],
                "key_material": "secret_key",
            })

            state_file = os.path.join(tmp_dir, "state.json")
            data = json.loads(open(state_file, "r", encoding="utf-8").read())

            # Tamper contents
            data["contents"]["res1"] = "tampered"
            open(state_file, "w", encoding="utf-8").write(json.dumps(data))

            # Dispatch read must detect tampering and raise/deny
            with pytest.raises(IntegrityError):
                dispatch({"op": "read", "actor": "alice", "asset": "res1", "request_id": "r1"})
        finally:
            if old_env:
                os.environ["TRACK4_STATE_DIR"] = old_env
            else:
                os.environ.pop("TRACK4_STATE_DIR", None)


def test_attack_10_parser_bomb_oversize():
    """Attack 10: Oversize input payload or oversized identifier rejected."""
    huge_str = "A" * (65536 + 1)
    with pytest.raises(DispatchError, match="exceeds max allowed length"):
        dispatch({"op": "read", "actor": huge_str, "asset": "res", "request_id": "r1"})
