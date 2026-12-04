from __future__ import annotations

import base64
import json
import math
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .process import OutputLimitError, run_bounded


@dataclass
class RecoveryResult:
    source: str
    family: str = "unknown"
    passes: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    artifacts: dict[str, Any] = field(default_factory=dict)
    changed: bool = False
    complete: bool = False
    reconstructed: bool = False
    status: str = "unchanged"
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "family": self.family,
            "passes": self.passes,
            "warnings": self.warnings,
            "artifacts": self.artifacts,
            "changed": self.changed,
            "complete": self.complete,
            "reconstructed": self.reconstructed,
            "status": self.status,
            "stats": self.stats,
        }


def recover_source(
    source: str,
    *,
    input_path: str | Path | None = None,
    work_dir: str | Path | None = None,
    options: Mapping[str, Any] | None = None,
) -> RecoveryResult:

    if not isinstance(source, str):
        raise TypeError("source must be a string")
    settings = dict(options or {})
    timeout = float(settings.get("timeout", settings.get("timeout_seconds", 60)))
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be finite and positive")

    keys = {
        "family",
        "constant_pool",
        "decode_strings",
        "vm_lift",
        "inline_closures",
        "rename_locals",
        "max_steps",
        "max_string_bytes",
        "max_table_entries",
        "max_pool_layers",
        "include_ast",
        "reduce_registers",
        "normalize_proxies",
        "preserve_bootstrap",
        "cleanup",
    }
    backend_options = {key: settings[key] for key in keys if key in settings}
    request = {"source": source, "options": backend_options}
    if any(0xDC80 <= ord(character) <= 0xDCFF for character in source):
        request["source_bytes"] = base64.b64encode(
            source.encode("utf-8", errors="surrogateescape")
        ).decode("ascii")
    payload = json.dumps(request, ensure_ascii=True)
    try:
        process = run_bounded(
            [sys.executable, str(Path(__file__).with_name("worker.py"))],
            data=payload.encode("utf-8"),
            timeout=timeout,
            max_bytes=int(settings.get("max_output_bytes", 64 * 1024 * 1024)),
            cwd=Path(__file__).resolve().parent.parent,
        )
    except subprocess.TimeoutExpired:
        return RecoveryResult(
            source,
            warnings=[f"Structural recovery exceeded {timeout:g} seconds; source retained."],
        )
    except OSError as error:
        return RecoveryResult(source, warnings=[f"Structural recovery could not start: {error}"])
    except OutputLimitError as error:
        return RecoveryResult(source, status="partial", warnings=[str(error)])
    stderr = process.stderr.decode("utf-8", errors="replace")
    try:
        data = json.loads(process.stdout)
    except (ValueError, TypeError):
        return RecoveryResult(
            source,
            status="partial",
            warnings=["Structural recovery backend returned invalid JSON: " + stderr[-2000:]],
        )
    if not isinstance(data, dict):
        return RecoveryResult(
            source,
            status="partial",
            warnings=["Structural backend returned a non-object response."],
        )
    if data.get("error"):
        return RecoveryResult(
            source,
            status="partial",
            warnings=["Structural recovery unavailable: " + str(data["error"])],
            artifacts={"backend_error": str(data["error"])},
        )
    schema = {
        "source": str,
        "family": str,
        "passes": list,
        "warnings": list,
        "artifacts": dict,
        "changed": bool,
        "complete": bool,
        "reconstructed": bool,
        "status": str,
        "stats": dict,
    }
    if not isinstance(data.get("source"), str) or any(
        name in data and not isinstance(data[name], kind) for name, kind in schema.items()
    ):
        return RecoveryResult(
            source,
            status="partial",
            warnings=["Structural backend returned an invalid response schema."],
        )
    if not all(isinstance(warning, str) for warning in data.get("warnings", [])):
        return RecoveryResult(
            source,
            status="partial",
            warnings=["Structural backend returned invalid warnings."],
        )
    result = RecoveryResult(
        **{key: data[key] for key in RecoveryResult.__dataclass_fields__ if key in data}
    )
    if process.returncode:
        result.source = source
        result.changed = False
        result.complete = False
        result.reconstructed = False
        result.status = "partial"
        result.warnings.append(f"Structural backend exited with status {process.returncode}.")
    artifact_dir = settings.get("artifact_dir")
    if artifact_dir is not None or work_dir is not None:
        directory = Path(artifact_dir if artifact_dir is not None else work_dir)
        directory.mkdir(parents=True, exist_ok=True)
        report_path = directory / "structural-recovery.json"
        report = result.to_dict()
        report.pop("source", None)
        report["input_path"] = str(input_path) if input_path is not None else None
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        if artifact_dir is not None:
            result.artifacts["report_path"] = str(report_path)
    return result
