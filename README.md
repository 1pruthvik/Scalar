# TrustLedger: Post-Quantum Zero-Trust Core & Explainable Detection

**Track 4 "Trust, but verify" | Yugaantar DevForge**  
A post-quantum zero-trust data access platform featuring NIST-standardized cryptography, deterministic crash recovery, cluster revocation, tamper-evident audit logging, and explainable log-based detection with zero AI/ML.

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
