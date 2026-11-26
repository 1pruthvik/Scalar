# TrustLedger Security & Reliability Repair Report

This report documents the generic, config-driven fixes applied for the 13 curated findings (`H-01` through `H-05`, `M-01` through `M-07`, `L-01`).

## 1. Curated Findings Fixed

| ID | Severity | Files Changed | General Fix |
|---|---|---|---|
| **H-01** | High | `trustledger/ui/server.py`, `tests/unit/test_ui_security.py` | Split `/api/adapter/dispatch` into a read-only allowlist (`read`, `audit`, `protected_read`) and moved mutating operations (`setup`, `revoke`) to `/api/adapter/admin` guarded by `TRUSTLEDGER_UI_TOKEN` (`hmac.compare_digest`). Fails closed (403) when unconfigured. |
| **H-02** | High | `trustledger/core/store.py`, `trustledger/core/audit.py`, `trustledger/core/service.py`, `tests/adapter/test_adapter_adversarial.py` | Removed `keys.blob` from `TRACK4_STATE_DIR`; stored derived HMAC keys in `TRACK4_KEY_DIR` (or an isolated OS temp/sibling namespace, never inside `state_dir`), namespaced by hashed state path, with `0700`/`0600` permission checks. `AuditLog.find_request` verifies record hashes and MACs using `k_audit`. |
| **H-03** | High | `trustledger/protocol/channel.py`, `tests/property/test_fec_and_delivery.py` | Replaced unkeyed `SHA-256(chunk)` with keyed HMAC-SHA256 over canonical header fields (`version`, `message_id`, `group_idx`, `chunk_idx`, `k`, `m`, `total_length`, `whole_tag`) + chunk bytes, plus a whole-message HMAC-SHA256 tag verified after FEC reassembly. |
| **H-04** | High | `trustledger/audit/logger.py`, `trustledger/audit/verifier.py`, `tests/unit/test_audit_log.py`, `demo/demo.py`, `bench/benchmark.py` | Added `SignedAuditLogger.finalize()` emitting a signed `terminal_checkpoint` (`last_seq`, `entry_count`, `merkle_root`, `prev_hash`). `verify_log` rejects empty logs and logs missing or trailing a valid `terminal_checkpoint` with `TRUNCATED`. |
| **H-05** | High | `fixtures/practice/*`, `fixtures/ATTRIBUTION.md`, `trustledger/fixtures.py`, `Dockerfile`, `trustledger/core/lock.py`, `trustledger/cli.py`, `trustledger/cluster/gossip.py`, `trustledger/protocol/simulator.py`, `tests/adapter/test_toolkit_validator.py`, `tests/unit/test_practice_golden.py` | Vendored public practice fixtures in `fixtures/practice/` with `TRACK4_TOOLKIT` override; skipped external `validate.py` test gracefully when sibling toolkit is absent; updated `Dockerfile`; resolved all Ruff, mypy, and Bandit findings. |
| **M-01** | Medium | `trustledger/protocol/tickets.py`, `tests/unit/test_tickets.py` | Persisted used ticket IDs (with expiry pruning) and revoked identities atomically (`tmp` + `fsync` + `os.replace`) to `TRUSTLEDGER_TICKET_STORE` (or private temp store) before acknowledging resumption. |
| **M-02** | Medium | `trustledger/protocol/ratchet.py`, `trustledger/protocol/channel.py`, `tests/unit/test_ratchet.py`, `tests/property/test_fec_and_delivery.py` | Added bounded skipped-key reorder buffer in `SymmetricRatchetSession` (configurable `TRUSTLEDGER_REPLAY_WINDOW`) so out-of-order messages authenticate while replays/stale sequences fail. Bumped `ResilientChannel` to `FRAME_VERSION = 2` with length-prefixed full `message_id`. |
| **M-03** | Medium | `trustledger/crypto/keys.py`, `trustledger/protocol/handshake.py`, `tests/unit/test_suites.py`, `tests/adversarial/test_adversarial_suite.py`, `demo/demo.py` | Added `TrustedPeerStore` out-of-band fingerprint pinning; `HandshakeInitiator` and `HandshakeResponder` fail closed unless the peer's public key matches a registered pin. |
| **M-04** | Medium | `trustledger/ui/server.py`, `tests/unit/test_ui_security.py` | Required `TRUSTLEDGER_UI_TOKEN` for `/api/selftest-attack`, `/api/detect`, `/api/demo/run-step`, and `/api/adapter/admin`; added per-client rate limiting, subprocess timeouts, same-origin CORS allowlist (`TRUSTLEDGER_ALLOWED_ORIGINS`), security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Cache-Control`), and loopback default bind. |
| **M-05** | Medium | `track4_service.py`, `trustledger/ui/server.py`, `tests/adapter/test_adapter_adversarial.py`, `tests/unit/test_ui_security.py` | `track4_service.py` emits one JSON error object (`{"error": "<code>"}`) on stdout and exits 0 for malformed JSON, non-object JSON, oversize input (`TRACK4_MAX_INPUT_BYTES`, default 1 MiB), and `DispatchError`. HTTP server validates `Content-Length` before reading and returns `413` on oversize payloads. |
| **M-06** | Medium | `docs/brief/generate_brief.py`, `tests/unit/test_brief_pdf.py`, `trustledger/ui/server.py`, `trustledger/ui/static/index.html`, `docs/EVIDENCE_SHEET.md`, `README.md` | Computed git commit dynamically (`git rev-parse --short HEAD`, fallback `unknown`); removed hardcoded commit strings, Windows `file:///c:/...` paths, and placeholder video URLs; `generate_brief.py` requires `TRACK4_VIDEO_URL` (fails closed if missing) and embeds a real PDF `/Link` annotation; UI exposes and iterates all 9 `DEMO_STEPS`. |
| **M-07** | Medium | `eval/evaluate.py`, `bench/benchmark.py`, `README.md`, `docs/COMPLIANCE_MATRIX.md`, `docs/EVIDENCE_SHEET.md` | Added `median_time_to_alert_ms`, `python_version`, `platform`, and `cpu_count` to `eval/evaluate.py`; persisted `build/eval-metrics.json` and `build/bench-metrics.json`; updated docs to match measured values. |
| **L-01** | Low | `trustledger/ui/server.py`, `tests/unit/test_ui_security.py` | Enforced `type(step) is int` and membership in `DEMO_STEPS` on `/api/demo/run-step`, returning HTTP 400 `{"error": "invalid_step"}` for non-ints, booleans, floats, strings, null, out-of-range, and huge integers. |

## 2. Validation Summary

All local static, unit, property, fault-injection, adversarial, and adapter gates passed:
- `python -m compileall -q trustledger` -> exit `0`
- `ruff check trustledger` -> exit `0` (`All checks passed!`)
- `mypy trustledger` -> exit `0` (`Success: no issues found in 45 source files`)
- `bandit -r trustledger -q` -> exit `0` (0 medium/high issues)
- `python ../Track-4-Toolkit/validate.py --entry track4_service.py` -> exit `0` (`22/22 PASS`, `Local scenario passed.`)
- `pytest tests -q --timeout=60` -> exit `0` (all tests passed)
- `python tasks.py verify-clean` -> exit `0`

## 3. Honest Residual Risks & External Inputs

- **Host Storage Boundary (`TRACK4_KEY_DIR`)**: Derived MAC keys are isolated from `TRACK4_STATE_DIR`, but without an OS-level privilege separation or TPM/HSM, a root attacker with access to both directories can forge local MACs or wipe state.
- **PKI Scope**: `TrustedPeerStore` provides out-of-band fingerprint pinning rather than a full X.509 certificate authority.
- **Required External Inputs for Deployment / Final Brief**:
  - `TRACK4_VIDEO_URL`: Real public/unlisted ~5-minute demo video URL (required by `docs/brief/generate_brief.py`; no placeholder is fabricated).
  - `TRUSTLEDGER_UI_TOKEN`: Runtime bearer token to enable authenticated dashboard endpoints (`/api/adapter/admin`, `/api/demo/run-step`, `/api/selftest-attack`, `/api/detect`).
  - `TRACK4_KEY_DIR`: Optional OS-isolated directory for derived MAC keys in production.
