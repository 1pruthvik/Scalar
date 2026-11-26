"""TrustLedger Unified Command-Line Interface."""
import argparse
import json
import sys
from pathlib import Path

from trustledger.audit.verifier import verify_log


def cmd_verify_log(args: argparse.Namespace) -> int:
    log_path = Path(args.log_path)
    if not log_path.exists():
        print(f"Error: Log file not found at {log_path}", file=sys.stderr)
        return 1

    if args.pubkey:
        pk = Path(args.pubkey).read_bytes()
    elif args.pubkey_hex:
        pk = bytes.fromhex(args.pubkey_hex)
    else:
        print("Error: Either --pubkey or --pubkey-hex is required", file=sys.stderr)
        return 1

    passed, reason, entry = verify_log(log_path, pk)
    if passed:
        print(f"PASS: Log integrity verified successfully: {reason}")
        return 0
    else:
        print(f"FAIL: Log verification failed: {reason}", file=sys.stderr)
        if entry:
            print(f"Offending record: {json.dumps(entry, indent=2)}", file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trustledger", description="TrustLedger CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # verify-log
    p_verify = subparsers.add_parser("verify-log", help="Offline tamper-evident audit log verifier")
    p_verify.add_argument("log_path", help="Path to audit.log file")
    p_verify.add_argument("--pubkey", help="Path to raw public key file")
    p_verify.add_argument("--pubkey-hex", help="Hex string of signer public key")
    p_verify.set_defaults(func=cmd_verify_log)

    # detect (placeholder until P5)
    p_detect = subparsers.add_parser("detect", help="Behavioral log-based anomaly detector")
    p_detect.add_argument("--events", required=True, help="Path to events CSV or JSONL")
    p_detect.add_argument("--approvals", required=True, help="Path to approvals JSON")
    p_detect.add_argument("--out", default="alerts.json", help="Path to output alerts JSON")

    args = parser.parse_args(argv)
    if hasattr(args, "func"):
        return args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
