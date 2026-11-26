"""Automated regression running the official Track 4 Toolkit validator."""
import subprocess
import sys
from pathlib import Path


def test_official_toolkit_validator():
    toolkit_dir = Path(__file__).resolve().parent.parent.parent.parent / "Track-4-Toolkit"
    validator = toolkit_dir / "validate.py"
    if not validator.exists():
        # Fallback if in different layout
        validator = Path("../Track-4-Toolkit/validate.py").resolve()
    
    assert validator.exists(), f"Toolkit validator not found at {validator}"
    
    repo_root = Path(__file__).resolve().parent.parent.parent
    entry = repo_root / "track4_service.py"
    
    cmd = [sys.executable, str(validator), "--entry", str(entry), "--timeout", "8"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    
    assert res.returncode == 0, f"Validator failed with exit code {res.returncode}:\n{res.stdout}\n{res.stderr}"
    assert "Local scenario passed." in res.stdout
