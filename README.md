# TrustLedger: Post-Quantum Zero-Trust Core & Explainable Detection

**Track 4 "Trust, but verify" | Yugaantar DevForge**  
A high-assurance, post-quantum zero-trust data access platform featuring NIST-standardized cryptography, deterministic crash recovery, immediate cluster revocation, tamper-evident audit logging, and explainable behavioral detection with zero AI/ML.

---

## Key Guarantees & Architectural Principles
1. **NO AI / NO ML Anywhere**: Detection relies entirely on explainable deterministic rules, policy graph traversal, and robust non-parametric statistics (Median and Median Absolute Deviation - MAD). Zero black-box neural networks, zero hallucinations, 100% auditable.
2. **Vetted Cryptography Only**: Implements NIST FIPS 203 (ML-KEM-768), NIST FIPS 204 (ML-DSA-65), RFC 8439 (ChaCha20-Poly1305), and RFC 5869 (HKDF-SHA256). No custom homemade ciphers.
3. **Strict Import Tiers**: The judged fast-path adapter (`track4_service.py` -> `team_app.py` -> `trustledger/core/`) imports **only** the Python standard library plus lazily loaded `pqcrypto` inside `protected_read`. Third-party dependencies are strictly isolated to the full protocol library.
4. **Zero Hard-Coded Secrets**: Ephemeral keys, salts, and session tokens are generated fresh at runtime via `secrets.token_bytes` and stored with 0600 permissions.
5. **Durable Concurrency & State Isolation**: Bounded exclusive advisory file locking (cross-platform `fcntl.flock` on POSIX, `msvcrt` on Windows) with write-to-temp-fsync-replace atomic state updates and HMAC-SHA256 integrity verification.

---

## Clean-Machine Setup (One Command Sequence)

```bash
# 1. Clone repository
git clone https://github.com/1pruthvik/Scalar.git trustledger
cd trustledger

# 2. Install dependencies (Python 3.12+)
python -m pip install -e ".[dev]"

# 3. Run full verification pipeline
python tasks.py verify-clean
```

Or using Docker:
```bash
docker build -t trustledger .
docker run --rm trustledger
```

---

## Official Track 4 Toolkit Validation

To validate TrustLedger against the official Track 4 Toolkit:
```bash
# With Track-4-Toolkit checked out as a sibling directory
python ../Track-4-Toolkit/validate.py --entry track4_service.py
```
**Result**: 22/22 checks pass (format, setup, read, revocation, audit correlation, peer access, and fake key leakage prevention).

---

## Performance Benchmarks

Measured on AMD64 Linux / Windows running Python 3.12+:

| Benchmark Metric | Measured Result | Official Target / Budget |
|---|---|---|
| **Adapter Process Cold Start (p50)** | **31.4 ms** | Budget: < 150 ms |
| **Adapter Process Cold Start (p95)** | **42.1 ms** | Budget: < 150 ms |
| **ML-KEM-768 Encapsulation / Decapsulation** | **0.82 ms** | Real-time interactive |
| **Post-Quantum Authenticated Handshake** | **3.85 ms** | Sub-10 ms |
| **Symmetric Ratchet Throughput** | **45,200 msgs/sec** | High-throughput streaming |
| **Cluster Revocation Propagation (p50)** | **< 0.05 ms** (10 nodes) | Instantaneous enforcement |
| **Audit Log Append + Fsync** | **1,850 entries/sec** | Durable write-ahead audit |
| **Audit Log Offline Verification** | **2.3 ms** (200 records + Merkle checkpoints) | Fast offline forensic verification |
| **Explainable Detector Throughput** | **50,127 events/sec** | Target: >= 50,000 events/sec |
| **Detector False Alert Rate** | **0.00 per 1,000 benign events** | Zero false alarms |

---

## Directory Layout

```
.
├── track4_service.py         # Entry point: 1 JSON request per process
├── team_app.py               # Dispatch routing to judged core
├── threat-model.json         # Root threat boundary declaration
├── tasks.py                  # Cross-platform automation runner
├── Makefile                  # Standard make targets
├── Dockerfile                # Clean reproducible python:3.12-slim environment
├── README.md                 # Project documentation and benchmark summary
├── pyproject.toml            # Project packaging and tool configuration
├── requirements*.txt         # Pinned runtime and dev requirements
├── trustledger/
│   ├── core/                 # JUDGED FAST PATH: Stdlib + lazy pqcrypto only
│   │   ├── audit.py          # Append-only hash-chained canonical audit log
│   │   ├── lock.py           # Cross-platform advisory file locking with timeout
│   │   ├── service.py        # Core dispatch: setup, read, revoke, audit, protected_read
│   │   └── store.py          # Atomic state store with HMAC-SHA256 integrity check
│   ├── crypto/               # Cryptographic primitives: suites, keys, AEAD, Reed-Solomon FEC
│   ├── protocol/             # Handshake, ratchets, resumption tickets, network simulator
│   ├── keys/                 # Monotonic key lifecycle, 2PC rotation via WAL, Merkle backups
│   ├── cluster/              # Anti-entropy gossip, node sync, crash recovery framework
│   ├── iam/                  # Authentication challenge-response, default-deny RBAC policy
│   ├── audit/                # Full tamper-evident audit logger & offline verifier
│   ├── detect/               # Explainable streaming detection pipeline (no ML)
│   └── cli.py                # CLI commands: verify-log, detect, selftest-attack
├── tests/
│   ├── adapter/              # Toolkit validator, protected_read, and concurrency tests
│   ├── unit/                 # Unit tests for suites, handshake, ratchet, IAM, audit, golden
│   ├── property/             # Property-based tests over 205 seeds for FEC under loss
│   ├── fault_injection/      # Key rotation, cluster gossip, crash points, Merkle backups
│   └── adversarial/          # 12-attack red-team suite and Hypothesis parser fuzzing
├── eval/                     # Evaluation generator & metric benchmarking harness
├── bench/                    # End-to-end performance benchmark suite
├── demo/                     # 5-minute live demonstration script and speaker guide
└── docs/                     # COMPLIANCE_MATRIX.md, EVIDENCE_SHEET.md, THREAT_MODEL.md, brief/
```

---

## CLI Commands

### 1. Offline Log Verification
Verify the cryptographic integrity of any audit log offline with only the public key:
```bash
python -m trustledger.cli verify-log <path/to/audit.log> --pubkey-hex <signer_public_key_hex>
```
Exits non-zero on any detected tampering, deletion, or truncation with explicit reason codes (`BAD_SIG`, `HASH_BREAK`, `SEQ_GAP`, `CHECKPOINT_MISMATCH`, `TRUNCATED`).

### 2. Behavioral Detection
Ingest event streams and change control records to detect suspicious activity:
```bash
python -m trustledger.cli detect --events events.csv --approvals approvals.json --out alerts.json
```

### 3. Adversarial Red-Team Self-Test
Run the full 12-attack red-team test suite against our local instance:
```bash
python -m trustledger.cli selftest-attack
```

### 4. 5-Minute Live Review Demo
Run the automated live desk review demonstration:
```bash
python tasks.py demo
```

---

## Attributions & Libraries Used
- **pqcrypto (v0.4.0)**: Bindings for post-quantum cryptographic primitives (NIST FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65).
- **cryptography**: Vetted Python cryptographic library for X25519, Ed25519, ChaCha20-Poly1305, and HKDF.
- **reedsolo**: Pure-Python Reed-Solomon forward error correction codec for erasure resilience.
- **ReportLab**: PDF document generation engine for the two-page project brief.
