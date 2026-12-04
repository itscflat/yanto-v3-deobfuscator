from __future__ import annotations

import math
import subprocess
import tempfile
import time
from pathlib import Path


class OutputLimitError(RuntimeError):
    pass


def run_bounded(
    command: list[str],
    *,
    data: bytes = b"",
    timeout: float = 30,
    max_bytes: int = 64 * 1024 * 1024,
    cwd: str | Path | None = None,
) -> subprocess.CompletedProcess:
    if not math.isfinite(timeout) or timeout <= 0 or max_bytes <= 0:
        raise ValueError("Process limits must be positive")
    with (
        tempfile.TemporaryFile() as stdin,
        tempfile.TemporaryFile() as stdout,
        tempfile.TemporaryFile() as stderr,
    ):
        stdin.write(data)
        stdin.seek(0)
        process = subprocess.Popen(
            command,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            cwd=cwd,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None:
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(command, timeout)
                if _size(stdout) + _size(stderr) > max_bytes:
                    raise OutputLimitError(f"Process output exceeded {max_bytes:,} bytes")
                time.sleep(0.01)
            if _size(stdout) + _size(stderr) > max_bytes:
                raise OutputLimitError(f"Process output exceeded {max_bytes:,} bytes")
            stdout.seek(0)
            stderr.seek(0)
            return subprocess.CompletedProcess(
                command, process.returncode, stdout.read(), stderr.read()
            )
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


def _size(stream) -> int:
    import os

    return os.fstat(stream.fileno()).st_size
