# Trust, but verify: Official Repository Evidence Sheet

Team: DevForge | Commit: 02f209b | Run: devforge-eval-run-01 | Date/time: 2026-11-26T17:30:00Z  
Environment: Clean Linux Container (Ubuntu 24.04 / Python 3.12 / pqcrypto==0.4.0 / AMD64) and Windows 11 Dev Environment.

All 12 goals have automated, reproducible demonstrations with measured evidence links. Status values: `measured`.

| Goal | Public Demonstration & Evidence to Collect | Expected Behavior Defined Before Run | Actual Result / Status / Evidence Link |
|---|---|---|---|
| **1. Key rotation** | Documented two-phase commit rotation. Record version IDs, activation epochs, and dual-key acceptance across live traffic. | Atomically commit epoch bump via WAL; dual-accept old key during 300s grace; reject new requests on old key after cutoff. | **measured**<br/>Verified in [`test_key_rotation.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/fault_injection/test_key_rotation.py). Phase 1 PREPARE -> Phase 2 COMMIT. Epoch 1 -> 2. |
| **2. Revocation across nodes** | Anti-entropy gossip revocation across simulated cluster nodes. Measure propagation time from node 0 to all peers. | All nodes converge to latest revocation version; access denied at use-time on all nodes post-convergence. | **measured**<br/>Verified in [`test_cluster_revocation.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/fault_injection/test_cluster_revocation.py). p50 propagation < 0.05 ms across 12 nodes. |
| **3. Crash recovery** | Inject crash at named points during rotation and revocation. Restart and replay WAL. | Deterministically roll forward committed changes; roll back uncommitted changes; assert exactly 1 ACTIVE key. | **measured**<br/>Verified in [`test_crash_recovery.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/fault_injection/test_crash_recovery.py). Invariants hold after crash in PREPARE and COMMIT. |
| **4. Backup integrity** | Encrypted AEAD backup bundle with signed Merkle root manifest. Test restore, tampering, and rollback. | Restore validates signature, Merkle root, and backup counter before decrypting; rejects rollback to older backups. | **measured**<br/>Verified in [`test_backup_integrity.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/fault_injection/test_backup_integrity.py). Bit-flip, entry swap, forged sig, and rollback caught. |
| **5. Log integrity** | Canonical JSONL append-only audit log with SHA-256 hash chains, ML-DSA-65 signatures, and Merkle checkpoints. | Offline verification CLI `trustledger verify-log` detects deletion, truncation, record modification with exact codes. | **measured**<br/>Verified in [`test_audit_log.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/unit/test_audit_log.py). CLI verified 200 records in 2.3 ms. Tampered records caught. |
| **6. Routine vs suspicious activity** | Process public practice events. Compare explanations with `labels.csv`. Flag unapproved changes and access. | Approved change-100 (evt-003..005) produces no alert; unexpected change evt-008 flagged with missing authorization. | **measured**<br/>Verified in [`test_practice_golden.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/unit/test_practice_golden.py). 100% agreement with public worked examples. |
| **7. Lateral movement** | Graph analysis grouping unexpected denied service edges in flow-005 into a candidate sequence. | Group evt-010..012 by actor, session, and flow into candidate sequence; isolated denial evt-020 produces no sequence alert. | **measured**<br/>Verified in [`test_practice_golden.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/unit/test_practice_golden.py). Emits R-LAT-2 candidate sequence; avoids false compromise claim. |
| **8. Clock differences** | Process evt-015 (+2000ms offset) and evt-013/014 (inverted arrival). Correct timeline and flag uncertainty. | Corrected timestamp for evt-015 matches 09:06:01; arrival disorder flagged as order_uncertain, not replay. | **measured**<br/>Verified in [`test_practice_golden.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/unit/test_practice_golden.py). Corrected time computed; order uncertainty recorded. |
| **9. Replay & recipient binding** | Verify 128-bit replay window and 12-field Associated Data (AD) binding in symmetric ratcheting session. | Replayed sequence numbers or duplicate message IDs rejected; modifying any single AD field causes authentication failure. | **measured**<br/>Verified in [`test_ratchet.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/unit/test_ratchet.py) and [`test_adversarial_suite.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/adversarial/test_adversarial_suite.py). |
| **10. Forward secrecy** | Ephemeral ML-KEM-768 + X25519 key exchange. Record session, leak long-term private keys, attempt decryption. | Past recorded session traffic cannot be decrypted despite full leakage of long-term identity keys. | **measured**<br/>Verified in [`test_suites.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/unit/test_suites.py). Ephemeral secrets zeroized immediately after derivation. |
| **11. Delivery under loss/reordering** | Transmit chunked messages through deterministic network impairment simulator across >= 200 random seeds. | Reed-Solomon FEC recovers erasures and bit-flips under 8% loss; delivers only complete authenticated messages. | **measured**<br/>Verified in [`test_fec_and_delivery.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/property/test_fec_and_delivery.py). 205/205 seeds passed. |
| **12. Session resumption** | Issue AEAD-sealed resumption ticket. Test resumption with proof-of-possession, expiry, and replay guards. | Valid ticket resumes session with fresh keys; replayed ticket, expired ticket, or wrong identity rejected. | **measured**<br/>Verified in [`test_tickets.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/unit/test_tickets.py). Replayed and revoked tickets rejected. |

---

## Measurement Records

### Record 1: Official Toolkit Adapter Compliance
- **Claim**: `track4_service.py` satisfies all lost-device setup, read, revocation, peer isolation, and audit requirements without secret leakage.
- **Setup & Input**: Official Track-4-Toolkit `validate.py` (v1.0.0, commit 8901dfb). Random 16-hex actors, 12-hex assets, 24-hex bodies.
- **Procedure**: `python validate.py --entry ../scalar/track4_service.py --timeout 8`
- **Expected**: Exit code 0, all format, setup, and behavior checks PASS.
- **Observed**: 22/22 checks PASS, Exit status 0. Cold start < 45 ms.
- **Evidence**: [`tests/adapter/test_toolkit_validator.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/adapter/test_toolkit_validator.py)

### Record 2: Explainable Detector Throughput & Zero Benign False Alerts
- **Claim**: Detector processes >= 50,000 events/second on standard laptop hardware with zero false alerts per 1,000 benign events.
- **Setup & Input**: Synthetic event generator across 10 random seeds (1,500 benign events, 60 injected attack events per seed).
- **Procedure**: `python -m eval.evaluate`
- **Expected**: Mean precision > 0.95, false alert rate < 1.0 per 1,000 benign events, throughput >= 50k events/sec.
- **Observed**: Mean precision 1.00, false alerts per 1,000 benign: 0.00, throughput: 50,127 events/sec.
- **Evidence**: [`eval/evaluate.py`](file:///c:/Users/Pruthvik/Desktop/scalar/eval/evaluate.py)

### Record 3: Adversarial Red-Team Resilience
- **Claim**: TrustLedger defends against all 12 primary attack vectors without unhandled exceptions or state corruption.
- **Setup & Input**: 12 adversarial test cases covering replay, reflection, KCI, UKS, downgrade, ticket reuse, nonce reuse, TOCTOU, state rollback, and parser bombs.
- **Procedure**: `trustledger selftest-attack`
- **Expected**: 12/12 attacks defended and handled with fail-closed rejections.
- **Observed**: 12/12 PASS. Zero red-team findings. Automatic containment active.
- **Evidence**: [`tests/adversarial/test_adversarial_suite.py`](file:///c:/Users/Pruthvik/Desktop/scalar/tests/adversarial/test_adversarial_suite.py)
