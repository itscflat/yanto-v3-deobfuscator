from __future__ import annotations

import hashlib
import tempfile
from dataclasses import asdict, fields, is_dataclass
from pathlib import Path
from typing import Any

from .formatting import format_tokens
from .models import Options, PassRecord, Result
from .patterns import choose_family, detect, extract_urls
from .tools import check_source, find_tool


def _field(value: Any, name: str, default: Any = None) -> Any:
    return value.get(name, default) if isinstance(value, dict) else getattr(value, name, default)


def _json_value(value: Any) -> Any:
    if is_dataclass(value):
        return _json_value(asdict(value))
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        return {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value


def _preserve_notices(original: str, recovered: str, *, limits=None) -> str:
    from .lexical import Limits, tokenize

    notices = []
    for token in tokenize(original, limits=limits or Limits()):
        if token.kind.lower() != "comment":
            continue
        if (
            any(
                term in token.text.lower()
                for term in (
                    "copyright",
                    "mit license",
                    "permission is hereby granted",
                    "spdx-license",
                )
            )
            and token.text not in recovered
        ):
            notices.append(token.text)
    return "\n".join(notices) + "\n" + recovered if notices else recovered


def reconstruct(
    source: str, *, options: Options | None = None, input_path: Path | None = None
) -> Result:
    from .lexical import Limits, rewrite_static

    options = options or Options()
    size = len(source.encode("utf-8", errors="surrogateescape"))
    if size > options.max_input_bytes:
        raise ValueError(f"Input is {size:,} bytes; limit is {options.max_input_bytes:,}.")
    lexical_limits = Limits(
        max_source_chars=options.max_input_bytes,
        max_literal_bytes=options.max_payload_bytes,
    )
    patterns = detect(source, limits=lexical_limits)
    family = choose_family(patterns) if options.family == "auto" else options.family
    result = Result(source=source, status="simplified", family=family, patterns=patterns)
    with tempfile.TemporaryDirectory(prefix="luau-deobfuscate-") as temporary:
        work = Path(temporary)
        current = source
        static = rewrite_static(
            current,
            max_passes=options.max_passes,
            limits=lexical_limits,
            assume_standard_libraries=options.assume_standard_libraries,
        )
        current = static.source
        result.passes.append(
            PassRecord(
                "python-static-simplification",
                current != source,
                {"changes": _json_value(static.changes)},
            )
        )
        result.warnings.extend(static.warnings)
        after_static = detect(current, limits=lexical_limits)
        patterns = list({pattern.name: pattern for pattern in patterns + after_static}.values())
        result.patterns = patterns
        if options.family == "auto":
            family = choose_family(patterns)
            result.family = family

        reconstructed_vm = False
        backend_formatted = False
        if options.backend and family != "luraph":
            from .recovery import recover_source

            recovered = recover_source(
                current,
                input_path=input_path,
                work_dir=work,
                options={
                    "family": family,
                    "timeout": options.timeout,
                    "luau": options.luau,
                    "luau_compile": options.luau_compile,
                    "artifact_dir": options.artifact_dir,
                    "max_output_bytes": options.max_backend_bytes,
                    "rename_locals": options.rename_locals,
                },
            )
            candidate = _field(recovered, "source", current)
            if candidate:
                current = candidate
            result.warnings.extend(_field(recovered, "warnings", []) or [])
            backend_passes = _field(recovered, "passes", []) or []
            result.passes.append(
                PassRecord(
                    "ast-reconstruction",
                    bool(_field(recovered, "changed", False)),
                    {
                        "passes": _json_value(backend_passes),
                        "family": _field(recovered, "family", family),
                    },
                )
            )
            backend_artifacts = _json_value(_field(recovered, "artifacts", []) or [])
            if isinstance(backend_artifacts, dict):
                result.artifacts.append(
                    {"kind": "structural-recovery", "details": backend_artifacts}
                )
            else:
                result.artifacts.extend(backend_artifacts)
            backend_status = _field(recovered, "status", "")
            if backend_status == "partial":
                result.status = "partial"
            reconstructed_vm = bool(
                _field(recovered, "reconstructed", False) or backend_status == "reconstructed"
            )
            backend_formatted = bool(_field(recovered, "changed", False))

        if family == "luraph":
            from .luraph import unpack_source

            unpacked = unpack_source(source, max_payload_bytes=options.max_payload_bytes)
            metadata = {
                item.name: _json_value(getattr(unpacked, item.name))
                for item in fields(unpacked)
                if item.name not in {"prototype_graph", "stage1_graph", "source"}
            }
            prototype_graph = _field(unpacked, "prototype_graph", None)
            if isinstance(metadata, dict):
                metadata.pop("prototype_graph", None)
            payloads = _field(unpacked, "payloads", []) or []
            artifact_dir = options.artifact_dir
            for index, payload in enumerate(payloads, 1):
                data = (
                    payload
                    if isinstance(payload, bytes)
                    else _field(payload, "data", _field(payload, "payload", None))
                )
                if not isinstance(data, bytes):
                    continue
                artifact = {
                    "kind": "decoded-luraph-data",
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
                if artifact_dir:
                    artifact_dir.mkdir(parents=True, exist_ok=True)
                    destination = artifact_dir / f"luraph-payload-{index}.bin"
                    destination.write_bytes(data)
                    artifact["path"] = str(destination)
                result.artifacts.append(artifact)
            if prototype_graph is not None and artifact_dir:
                import json

                artifact_dir.mkdir(parents=True, exist_ok=True)
                graph_path = artifact_dir / "luraph-prototypes.json"
                graph_path.write_text(
                    json.dumps(prototype_graph, ensure_ascii=True), encoding="utf-8"
                )
                result.artifacts.append({"kind": "prototype-graph", "path": str(graph_path)})
            candidate = _field(unpacked, "source", None)
            if candidate:
                current = candidate
                reconstructed_vm = bool(_field(unpacked, "reconstructed", False))
            result.warnings.extend(_field(unpacked, "warnings", []) or [])
            result.passes.append(
                PassRecord("luraph-data-unpack", bool(payloads), {"inspection": metadata})
            )
            if options.backend and prototype_graph is not None:
                result.warnings.append(
                    "The Python backend extracts Luraph data and prototype graphs; Luraph source lifting is not yet supported."
                )

        before_format = current
        minified = any(pattern.name == "minified-layout" for pattern in patterns)
        if (
            options.formatting == "always"
            or options.formatting == "auto"
            and not backend_formatted
            and minified
        ):
            formatted = format_tokens(current, limits=lexical_limits)
            current = formatted.source
            result.warnings.extend(formatted.warnings)
            result.passes.append(PassRecord("token-preserving-layout", formatted.changed))
        current = _preserve_notices(source, current, limits=lexical_limits)
        opaque = any(pattern.opaque for pattern in patterns)
        if opaque and not reconstructed_vm:
            result.status = "partial"
            result.warnings.append(
                "An opaque VM or bytecode payload remains; this output is a partial reconstruction."
            )
        elif reconstructed_vm and result.status != "partial":
            result.status = "reconstructed"
        if options.check:
            compiler = find_tool("luau-compile", options.luau_compile)
            if compiler:
                result.validation = check_source(current, compiler, work, timeout=options.timeout)
                if not result.validation["passed"] and current != before_format:
                    rollback = _preserve_notices(source, before_format, limits=lexical_limits)
                    rolled_validation = check_source(
                        rollback, compiler, work, timeout=options.timeout
                    )
                    if rolled_validation["passed"]:
                        current = rollback
                        result.validation = rolled_validation
                        result.warnings.append(
                            "Layout fallback was reverted after a compiler diagnostic."
                        )
                if not result.validation["passed"]:
                    result.status = "partial"
                    result.warnings.append(
                        "The reconstructed output did not pass Luau compilation; inspect the diagnostics."
                    )
            else:
                result.validation = {
                    "performed": False,
                    "reason": "luau-compile was not found",
                }
        else:
            result.validation = {"performed": False, "reason": "disabled"}
        result.source = current
        result.urls = extract_urls(current, limits=lexical_limits)
        result.warnings = list(dict.fromkeys(str(warning) for warning in result.warnings))
        return result
