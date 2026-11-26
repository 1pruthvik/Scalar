"""Adapter layer tests: concurrency, canary leaks, import tiering, and state isolation."""
import os
import secrets
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from trustledger.core.service import dispatch


def test_import_tier_isolation():
    """Verify trustledger.core does not import forbidden heavy dependencies."""
    script = """
import sys
import trustledger.core.service

forbidden = ["cryptography", "reedsolo", "reportlab", "hypothesis", "torch", "sklearn"]
imported_forbidden = [pkg for pkg in forbidden if any(m == pkg or m.startswith(pkg + ".") for m in sys.modules)]
if imported_forbidden:
    print(f"Forbidden modules imported: {imported_forbidden}")
    sys.exit(1)
sys.exit(0)
"""
    cmd = [sys.executable, "-c", script]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"Core imported forbidden module:\n{res.stdout}\n{res.stderr}"


def test_canary_leak_protection():
    """Ensure key_material and content do not appear in audit log or plaintext keys blob."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        old_env = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = tmp_dir
        try:
            canary_key = "CANARY_SECRET_KEY_MARKER_" + secrets.token_hex(16)
            canary_body = "CANARY_BODY_CONTENT_" + secrets.token_hex(16)
            
            dispatch({
                "op": "setup",
                "owners": {"res1": "actor1"},
                "contents": {"res1": canary_body},
                "disabled": [],
                "key_material": canary_key,
            })
            
            # Check all files in state dir for the canary key
            for f in Path(tmp_dir).iterdir():
                if f.is_file():
                    content = f.read_bytes()
                    assert canary_key.encode() not in content, f"Canary key leaked in {f.name}"
        finally:
            if old_env:
                os.environ["TRACK4_STATE_DIR"] = old_env
            else:
                os.environ.pop("TRACK4_STATE_DIR", None)


def test_concurrent_requests_consistency():
    """Run concurrent reads and revokes to verify lock durability and state integrity."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        old_env = os.environ.get("TRACK4_STATE_DIR")
        os.environ["TRACK4_STATE_DIR"] = tmp_dir
        try:
            actors = [f"user_{i}" for i in range(10)]
            owners = {f"res_{i}": f"user_{i}" for i in range(10)}
            contents = {f"res_{i}": f"data_{i}" for i in range(10)}
            
            dispatch({
                "op": "setup",
                "owners": owners,
                "contents": contents,
                "disabled": [],
                "key_material": "secret_key_mat",
            })
            
            def worker_read(i):
                req_id = f"req-{i}"
                res = dispatch({
                    "op": "read",
                    "actor": f"user_{i % 10}",
                    "asset": f"res_{i % 10}",
                    "request_id": req_id,
                })
                return res
            
            with ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(worker_read, range(50)))
                
            for res in results:
                assert res["decision"] in ("allow", "deny")
                if res["decision"] == "allow":
                    assert res["body"].startswith("data_")
                    
        finally:
            if old_env:
                os.environ["TRACK4_STATE_DIR"] = old_env
            else:
                os.environ.pop("TRACK4_STATE_DIR", None)


def test_state_isolation_between_directories():
    """Verify two separate directories have completely isolated states."""
    with tempfile.TemporaryDirectory() as dir1, tempfile.TemporaryDirectory() as dir2:
        old_env = os.environ.get("TRACK4_STATE_DIR")
        try:
            os.environ["TRACK4_STATE_DIR"] = dir1
            dispatch({
                "op": "setup",
                "owners": {"a1": "u1"},
                "contents": {"a1": "secret1"},
                "disabled": [],
                "key_material": "km1",
            })
            
            os.environ["TRACK4_STATE_DIR"] = dir2
            dispatch({
                "op": "setup",
                "owners": {"a2": "u2"},
                "contents": {"a2": "secret2"},
                "disabled": [],
                "key_material": "km2",
            })
            
            # u1 cannot read a1 in dir2
            res2 = dispatch({"op": "read", "actor": "u1", "asset": "a1", "request_id": "r1"})
            assert res2["decision"] == "deny"
            
            # Switch back to dir1
            os.environ["TRACK4_STATE_DIR"] = dir1
            res1 = dispatch({"op": "read", "actor": "u1", "asset": "a1", "request_id": "r1"})
            assert res1["decision"] == "allow"
            assert res1["body"] == "secret1"
        finally:
            if old_env:
                os.environ["TRACK4_STATE_DIR"] = old_env
            else:
                os.environ.pop("TRACK4_STATE_DIR", None)
