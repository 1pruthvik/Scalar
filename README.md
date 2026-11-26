# 🛡️ TrustLedger: Post-Quantum Zero-Trust Core & Explainable Detection

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Post-Quantum](https://img.shields.io/badge/Crypto-ML--KEM--768%20%7C%20ML--DSA--65-00C853?style=for-the-badge)](#key-guarantees--architectural-principles)
[![Zero AI/ML](https://img.shields.io/badge/Detection-Deterministic%20%7C%20Zero%20AI%2FML-7C4DFF?style=for-the-badge)](#end-to-end-system-flowcharts)
[![Track 4](https://img.shields.io/badge/Track%204-Trust%2C%20but%20verify-FF6D00?style=for-the-badge)](#official-track-4-toolkit-validation)

**Track 4 "Trust, but verify" | Yugaantar DevForge**  
A post-quantum zero-trust data access platform featuring NIST-standardized cryptography, deterministic crash recovery, cluster revocation, tamper-evident audit logging, and explainable log-based detection with zero AI/ML.

---

## End-to-End System Flowcharts

> Interactive **Mermaid** vector diagrams below visualize the complete TrustLedger pipeline from untrusted stdin JSON request to post-quantum encapsulation, anti-rollback state verification, tamper-evident logging, key rotation, and explainable zero-ML detection.

### 1. Full Platform Architecture & Data Flow

```mermaid
flowchart TB
    CLIENT["Untrusted Client / Judge Harness (JSON via stdin)"] --> DISPATCH["track4_service.py -> team_app.py -> dispatch()"]

    subgraph LAYER_A["Layer A: Judged Fast-Path Core (Stdlib-Only + Lazy pqcrypto)"]
        direction TB
        DISPATCH --> LOCK["Advisory FileLock (fcntl / msvcrt, 4.0s timeout)"]
        LOCK --> STORE["StateStore (state.json + isolated .tl-keys/.head.json)"]
        STORE -->|"HKDF-SHA256 + HMAC + Anti-Rollback Check"| VERIFY{"Integrity & Rollback OK?"}
        VERIFY -->|"Tamper / Rollback"| FAIL["Fail-Closed: integrity_violation (exit 0)"]
        VERIFY -->|"Valid"| REQCHECK{"request_id Reused?"}
        REQCHECK -->|"Yes"| REUSE["Deny: REQUEST_ID_REUSED"]
        REQCHECK -->|"No"| AUTH["Constant-Time AuthZ (ct_equal UTF-8, Owners & Revocations)"]
        AUTH --> AUDIT["Append Hash-Chained HMAC AuditLog + fsync"]
        AUDIT --> KEM{"op == protected_read?"}
        KEM -->|"Yes (Lazy Import)"| MLKEM["pqcrypto ML-KEM-768 Encapsulate + Keyed Wrap"]
        KEM -->|"No"| RESP["Flush Single-Line JSON to stdout"]
        MLKEM --> RESP
    end

    subgraph LAYER_B["Layer B: Post-Quantum Platform & Explainable Detection"]
        direction LR
        PROTO["PQ / Hybrid Handshake (ML-KEM-768 + X25519 + ML-DSA-65 + Ed25519)"] --> RATCHET["ChaCha20-Poly1305 Ratchet + 128-bit Replay Window + RS FEC"]
        KEYS["2PC Key Rotation (HMAC WAL + Crash Recovery)"] --> GOSSIP["Simulated In-Process Gossip Revocation"]
        BACKUP["Encrypted AEAD Backup + Signed Merkle Root"] --> KEYS
        AUDIT --> VERIFIER["Offline Verifier CLI (verify-log --mode signed or hmac)"]
        AUDIT --> DETECT["Explainable Detector (Clock Align -> BaselineProvider -> Median/MAD + Graph Rules)"]
        DETECT --> ALERTS["Explainable Alerts (R-PRIV, R-LAT, R-NORM, R-STAT) + Quarantine"]
    end
```

### 2. Judged Adapter Operation Sequence (`setup` -> `read` -> `protected_read` -> `revoke` -> `audit`)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client / Judge
    participant S as track4_service.py
    participant K as TRACK4_KEY_DIR (.keys.blob & .head.json)
    participant D as TRACK4_STATE_DIR (state.json & audit.log)
    participant Q as pqcrypto (ML-KEM-768)

    C->>S: setup (owners, contents, key_material)
    S->>K: Derive k_state, k_audit, k_head via HKDF-SHA256; write .head.json
    S->>D: Atomic write state.json + reset audit.log
    S-->>C: {"ready": true}

    C->>S: protected_read (actor, asset, request_id, recipient_pk_b64)
    S->>K: Verify .head.json MAC & anti-rollback version/seq/hash
    S->>D: Verify state.json HMAC & full audit.log chain
    S->>Q: Validate 1184B PK & encapsulate shared secret (before allow)
    S->>D: Append hash-chained HMAC record + fsync
    S-->>C: {"decision": "allow", "kem_ct_b64": "...", "wrapped_content": "..."}

    C->>S: revoke (actor, asset)
    S->>D: Persist revocation tombstone + update .head.json revoked_count
    S-->>C: {"revoked": true}

    C->>S: read (revoked actor, new request_id)
    S->>D: Check tombstone -> log deny -> fsync
    S-->>C: {"decision": "deny"}
```

### 3. Key Lifecycle & 2-Phase Commit Crash Recovery

```mermaid
stateDiagram-v2
    [*] --> PENDING : prepare_rotation() + HMAC WAL PREPARED
    PENDING --> REVOKED : Crash before COMMIT -> Recovery ROLLED_BACK
    PENDING --> ACTIVE : commit_rotation() + HMAC WAL COMMITTED
    ACTIVE --> GRACE : New key committed (300s dual-accept window)
    GRACE --> RETIRED : Clock >= grace_until (KEY_RETIRED)
    ACTIVE --> REVOKED : revoke_key() / device loss
    GRACE --> REVOKED : revoke_key()
    RETIRED --> [*]
    REVOKED --> [*]
```

---

## Key Guarantees & Architectural Principles
1. **NO AI / NO ML Anywhere**: Detection relies entirely on explainable deterministic rules, policy graph traversal, and robust non-parametric statistics (Median and Median Absolute Deviation - MAD).
2. **Vetted Cryptography Only**: Implements NIST FIPS 203 (ML-KEM-768), NIST FIPS 204 (ML-DSA-65), RFC 8439 (ChaCha20-Poly1305), and RFC 5869 (HKDF-SHA256).
3. **Strict Import Tiers**: The judged fast-path adapter (`track4_service.py` -> `team_app.py` -> `trustledger/core/`) imports **only** the Python standard library plus lazily loaded `pqcrypto` inside `protected_read`.
4. **Zero Hard-Coded Secrets**: Ephemeral keys, salts, and session tokens are generated fresh at runtime via `secrets.token_bytes`. Derived MAC keys are stored in `TRACK4_KEY_DIR` (isolated from `TRACK4_STATE_DIR`).
5. **Out-of-Band Peer Pinning**: Handshake authentication requires `TrustedPeerStore` pins; caller-supplied unpinned public keys fail closed.
6. **Durable Concurrency & State Isolation**: Bounded exclusive advisory file locking (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows) with write-to-temp-fsync-replace atomic updates and HMAC-SHA256 integrity checks.

---

## Clean-Machine Setup

```bash
# 1. Install dependencies (Python 3.12+)
python -m pip install -e ".[dev]"

# 2. Run full verification pipeline
python tasks.py verify-clean
```

Or using Docker:
```bash
docker build -t trustledger .
docker run --rm trustledger
```

---

## Official Track 4 Toolkit Validation

```bash
# With Track-4-Toolkit checked out as a sibling directory or via TRACK4_TOOLKIT
python ../Track-4-Toolkit/validate.py --entry track4_service.py
```

---

## Measured Performance & Evaluation Metrics

Measured locally on **Windows AMD64 (8 CPUs, Python 3.13.14)** via `python tasks.py metrics` (`build/bench-metrics.json`, `build/eval-metrics.json`, `build/metrics-summary.md`):

| Metric | Measured Result | Command |
|---|---|---|
| **Adapter Process Cold Start (p50)** | **193.2 ms** | `python -m bench.benchmark` |
| **Adapter Process Cold Start (p95)** | **203.19 ms** | `python -m bench.benchmark` |
| **PQ Authenticated Handshake Latency** | **2.9 ms** | `python -m bench.benchmark` |
| **Symmetric Ratchet Throughput** | **27,650.7 msgs/sec** | `python -m bench.benchmark` |
| **Cluster Revocation Propagation (p50)** | **0.036 ms** (10 nodes, simulated in-process) | `python -m bench.benchmark` |
| **Audit Log Append + Fsync** | **373.9 entries/sec** | `python -m bench.benchmark` |
| **Audit Log Offline Verification (200 records)** | **70.1 ms** | `python -m bench.benchmark` |
| **Detector Streaming Throughput (bench)** | **35,395.8 events/sec** | `python -m bench.benchmark` |
| **Detector Eval Mean Throughput (10 seeds)** | **91,885.31 events/sec** | `python -m eval.evaluate` |
| **Detector 10-Seed Precision / Recall / F1** | **0.8849 / 0.3333 / 0.4838** | `python -m eval.evaluate` |
| **Detector `fixtures/practice` (22 events) P / R / F1** | **1.0 / 1.0 / 1.0** (0.0 FAR/1k) | `python -m eval.evaluate` |
| **Detector Held-Out Families (6/6 suites) P / R / F1** | **1.0 / 1.0 / 1.0** (0.0 FAR/1k) | `python -m eval.evaluate` |
| **Detector False Alerts / 1,000 Benign (10-seed)** | **1.8** | `python -m eval.evaluate` |
| **Detector Median Event-Time TTA / Proc Latency** | **100.0 ms / 0.0179 ms** | `python -m eval.evaluate` |

*(Note: Windows Python subprocess spawn overhead accounts for the higher adapter cold-start latency compared to Linux containers.)*

---

## Runtime Configuration Environment Variables

- `TRACK4_STATE_DIR`: Writable state directory (`state.json`, `audit.log`, `state.lock`).
- `TRACK4_KEY_DIR`: Isolated directory for derived HMAC keys (`*.keys.blob`); must be separate from `TRACK4_STATE_DIR`.
- `TRACK4_TOOLKIT`: Optional override path to external Track-4-Toolkit (defaults to vendored `fixtures/practice/`).
- `TRACK4_VIDEO_URL`: Required public/unlisted 5-minute demo video URL (or `demo/VIDEO_URL.txt`) when generating `docs/brief/TrustLedger_Brief.pdf`.
- `DEFAULT_MAX_CLOCK_OFFSET_MS = 300000.0` (±300s) and `DEFAULT_MAX_DISORDER_WINDOW_MS = 600000.0` (10 min) in `trustledger/detect/clock.py`.
- `DEFAULT_GRACE_PERIOD_SECONDS = 300.0` (5 min) in `trustledger/keys/rotation.py`; expired grace keys transition to `RETIRED` and fail with `KEY_RETIRED` / `KEY_EXPIRED_AFTER_GRACE`.
- `TRUSTLEDGER_UI_TOKEN`: Required bearer token enabling authenticated dashboard endpoints (`/api/adapter/admin`, `/api/selftest-attack`, `/api/detect`, `/api/demo/run-step`).
- `TRUSTLEDGER_ALLOWED_ORIGINS`: Comma-separated CORS origin allowlist (default: same-origin only).

---

## Attributions & Libraries Used
- **Track-4-Toolkit (`ScalerOpenSourceLabs/Track-4-Toolkit`, v1.0.0)**: Public practice fixtures in `fixtures/practice/`.
- **pqcrypto (v0.4.0)**: Post-quantum ML-KEM-768 and ML-DSA-65 bindings.
- **cryptography**: X25519, Ed25519, ChaCha20-Poly1305, and HKDF.
- **reedsolo**: Reed-Solomon forward error correction codec.
- **ReportLab**: Two-page brief PDF generation.
