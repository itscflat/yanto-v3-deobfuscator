from __future__ import annotations

import os
import shutil
from pathlib import Path

from .process import run_bounded


def find_tool(name: str, explicit: str | None = None) -> str | None:
    explicit = explicit or os.environ.get("LUAU_DEOBFUSCATOR_" + name.upper().replace("-", "_"))
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.is_file():
            return str(candidate.resolve())
        return shutil.which(explicit)
    found = shutil.which(name)
    if found:
        return found
    project = Path(os.environ.get("LUAU_DEOBFUSCATOR_ROOT", Path(__file__).resolve().parents[2]))
    for directory in (project / "tools",):
        for filename in (name, name + ".exe"):
            candidate = directory / filename
            if candidate.is_file():
                return str(candidate)
    return None


def check_source(source: str, compiler: str, directory: Path, *, timeout: float = 30.0) -> dict:
    candidate = directory / "compile-check.luau"
    candidate.write_bytes(source.encode("utf-8", errors="surrogateescape"))
    checks = []
    for optimization in ("-O0", "-O1"):
        result = run_bounded(
            [compiler, "--null", optimization, str(candidate)],
            timeout=timeout,
            max_bytes=2 * 1024 * 1024,
        )
        diagnostics = (result.stdout + result.stderr).decode("utf-8", errors="replace")
        passed = (
            result.returncode == 0
            and "CompileError" not in diagnostics
            and "SyntaxError" not in diagnostics
        )
        checks.append(
            {
                "optimization": optimization,
                "exit_code": result.returncode,
                "passed": passed,
                "diagnostics": diagnostics.strip(),
            }
        )
    return {
        "performed": True,
        "passed": all(check["passed"] for check in checks),
        "checks": checks,
    }
