"""Cross-platform advisory file locking for bounded exclusive concurrency control.

Uses fcntl.flock on POSIX platforms and msvcrt.locking on Windows.
Guarantees timeout-bounded acquisition to avoid exceeding the 8-second per-op budget.
"""
import os
import sys
import time
from pathlib import Path
from types import TracebackType
from typing import Optional, Type

_IS_WINDOWS = sys.platform == "win32"

if _IS_WINDOWS:
    import msvcrt
else:
    import fcntl


class LockTimeoutError(TimeoutError):
    """Raised when lock acquisition exceeds the configured timeout."""
    pass


class FileLock:
    """Exclusive file lock with bounded wait time."""

    def __init__(self, lock_file_path: Path, timeout_seconds: float = 2.0):
        self.lock_path = Path(lock_file_path)
        self.timeout_seconds = timeout_seconds
        self._fd: Optional[int] = None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        # Open in read-write / append mode without truncating
        fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        self._fd = fd
        start = time.monotonic()
        deadline = start + self.timeout_seconds

        while True:
            try:
                if _IS_WINDOWS:
                    # Windows msvcrt locking: lock first byte non-blocking
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined]
                return
            except (OSError, IOError):
                if time.monotonic() >= deadline:
                    os.close(fd)
                    self._fd = None
                    raise LockTimeoutError(
                        f"Failed to acquire lock on {self.lock_path} within {self.timeout_seconds}s"
                    ) from None
                time.sleep(0.01)

    def release(self) -> None:
        if self._fd is not None:
            try:
                if _IS_WINDOWS:
                    os.lseek(self._fd, 0, os.SEEK_SET)
                    msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)  # type: ignore[attr-defined]
            except (OSError, IOError):
                pass
            finally:
                os.close(self._fd)
                self._fd = None

    def __enter__(self) -> "FileLock":
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None:
        self.release()
