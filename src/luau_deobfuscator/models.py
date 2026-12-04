from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Pattern:
    name: str
    family: str
    confidence: float
    evidence: tuple[str, ...] = ()
    opaque: bool = False


@dataclass
class PassRecord:
    name: str
    changed: bool
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Result:
    source: str
    status: str
    family: str
    patterns: list[Pattern] = field(default_factory=list)
    passes: list[PassRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    validation: dict[str, Any] = field(default_factory=dict)

    def report(self) -> dict[str, Any]:
        output = asdict(self)
        output.pop("source")
        return output


@dataclass(frozen=True)
class Options:
    family: str = "auto"
    backend: bool = True
    rename_locals: bool = True
    assume_standard_libraries: bool = False
    formatting: str = "auto"
    max_input_bytes: int = 16 * 1024 * 1024
    max_payload_bytes: int = 16 * 1024 * 1024
    max_passes: int = 6
    max_backend_bytes: int = 64 * 1024 * 1024
    timeout: float = 30.0
    luau: str | None = None
    luau_compile: str | None = None
    check: bool = True
    artifact_dir: Path | None = None

    def __post_init__(self) -> None:
        if self.family not in {"auto", "plain", "prometheus", "luraph"}:
            raise ValueError("Unsupported family")
        if self.formatting not in {"auto", "always", "never"}:
            raise ValueError("Unsupported formatting policy")
        for name in (
            "max_input_bytes",
            "max_payload_bytes",
            "max_backend_bytes",
            "max_passes",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
            if name != "max_passes" and value > 1024 * 1024 * 1024:
                raise ValueError(f"{name} cannot exceed 1 GiB")
        if self.max_passes > 16:
            raise ValueError("max_passes must be between 1 and 16")
        if (
            isinstance(self.timeout, bool)
            or not isinstance(self.timeout, (int, float))
            or not math.isfinite(self.timeout)
            or self.timeout <= 0
        ):
            raise ValueError("timeout must be finite and positive")
        if self.artifact_dir is not None:
            object.__setattr__(self, "artifact_dir", Path(self.artifact_dir))
