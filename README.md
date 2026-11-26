# TrustLedger

**Yugaantar DevForge Track 4: "Trust, but verify"**  
Post-Quantum Cryptographic Trust, Identity and Access Control, and Log-Based Detection.

## Overview
TrustLedger is an enterprise-grade zero-trust data access platform built for post-quantum security, resilient cluster operation, and explainable behavioral detection.

### Strict Guarantees:
- **No AI/ML**: Detection uses deterministic explainable rules, robust non-parametric statistics (median/MAD, percentiles), and graph traversal. Zero opaque black-box models.
- **Vetted Cryptography Only**: Implements NIST FIPS 203 (ML-KEM-768), NIST FIPS 204 (ML-DSA-65), RFC 8439 (ChaCha20-Poly1305), and RFC 5869 (HKDF).
- **Strict Import Tiers**: Judged core adapter runs exclusively with standard library + lazily imported `pqcrypto`.
- **Zero Hard-Coded Secrets**: Ephemeral keys and salts generated per-session/per-run with `secrets.token_bytes`.
- **Audit Tamper-Evidence**: Append-only hash-chained canonical JSON event log with Merkle checkpoints.
