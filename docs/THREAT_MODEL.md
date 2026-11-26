# TrustLedger Threat Model

This document outlines the assets, adversary models, trust boundaries, assumptions, defenses, and honest limitations of TrustLedger.

## 1. Protected Assets & Security Goals
- **Protected Resources & Content Bodies:** Confidentiality and integrity of stored assets.
- **Cryptographic Key Material:** Secrecy of long-term identity keys, ephemeral KEM private keys, symmetric ratchet keys, and backup encryption keys.
- **Authorization & Revocation State:** Immediacy, durability, and tamper-resistance of revocation tombstones.
- **Audit Logs:** Immutability, non-repudiation, and append-only tamper-evidence for all access and administrative decisions.
- **Service Availability:** Bounded resource consumption, lock timeouts, and protection against algorithmic complexity attacks (Denial-of-Service).

## 2. Adversaries & Threat Vectors
- **Network Eavesdropper & Active Attacker:** Can intercept, inject, drop, duplicate, reorder, or corrupt network frames. Attempts packet replay, reflection, downgrade of cryptographic suites, or MITM.
- **Malicious Insider / Compromised Client:** Possesses valid client credentials but attempts unauthorized access to unowned resources, privilege escalation without approvals, or lateral movement across services.
- **Host Storage Tamperer:** Has local read/write access to the host state directory and attempts to alter `state.json`, inject forged audit entries, or restore outdated state (rollback attack).
- **Quantum Adversary (Store Now, Decrypt Later):** Records encrypted traffic today with the objective of breaking classical public-key cryptography (RSA, ECDH) once cryptanalytically relevant quantum computers exist.

## 3. Trust Boundaries
- **Client-to-Service Boundary:** Handled at `track4_service.py` via strict JSON parsing, size limits (1 MiB total payload, 64 KiB identifier), and default-deny access checks.
- **Judged Core vs Full Library Boundary:** Judged core relies strictly on the Python standard library + lazy `pqcrypto`. Full protocol capabilities run in isolated namespaces.
- **Inter-Node Cluster Boundary:** Node-to-node gossip communication over anti-entropy channels with monotonically versioned, signed revocation lists.
- **Storage Persistence Boundary:** Data transitions from in-memory state to atomic temp files, fsync, and replace with HMAC-SHA256 integrity verification.

## 4. Defenses Mapped to Evidence
| Threat Vector | Defense Mechanism | Evidence Verification |
|---|---|---|
| **Quantum Eavesdropping** | NIST FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65) | `tests/adapter/test_protected_read.py` & `tests/unit/test_suites.py` |
| **Replay & Reflection** | Monotonic sequence counters, 128-bit replay window, directional role labels | `tests/unit/test_ratchet.py` & `tests/adversarial/test_adversarial_suite.py` |
| **Unknown-Key-Share (UKS)** | Explicit transcript binding of both identities and roles into HKDF info | `tests/unit/test_suites.py` |
| **Forward Secrecy Loss** | Ephemeral KEM exchange; immediate zeroization and deletion of ephemeral keys | `tests/unit/test_suites.py` |
| **Network Loss / Bit Flips** | 16 KiB chunking + byte-slice Reed-Solomon forward error correction | `tests/property/test_fec_and_delivery.py` (205 seeds) |
| **Revocation TOCTOU Race** | Advisory file lock synchronization on every operation; use-time check | `tests/adversarial/test_adversarial_suite.py` |
| **Disk State Tampering** | HMAC-SHA256 over canonical state JSON; load fails closed on mismatch | `tests/adversarial/test_adversarial_suite.py` |
| **Log Forgery / Deletion** | Canonical JSONL, SHA-256 hash chains, ML-DSA-65 signatures, Merkle checkpoints | `tests/unit/test_audit_log.py` |
| **Lateral Movement** | Graph analysis grouping unexpected denied edges into candidate sequences | `tests/unit/test_practice_golden.py` |

## 5. Exclusions & Honest Residual Risks
1. **Hardware Root of Trust:** Without a physical TPM or HSM, an attacker with root OS access can delete local state or observe process memory. TrustLedger guarantees tamper *detection* via cryptographic MACs and signatures, but cannot prevent host-level physical destruction.
2. **Side-Channel Timing:** Cryptographic primitives rely on vetted C libraries (`pqcrypto`, `cryptography`), but high-level Python code cannot guarantee constant-time execution down to CPU cycle counts.
3. **Synthetic Event Limits:** Compliance on the 22-event practice dataset proves functional compatibility; it does not constitute an operational guarantee against unseen zero-day attacks.
