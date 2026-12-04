from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .models import Options
from .patterns import choose_family, detect, extract_urls
from .pipeline import reconstruct
from .tools import find_tool


def _positive(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return number


def _megabytes(value: str) -> float:
    number = _positive(value)
    if number > 1024 or int(number * 1024 * 1024) < 1:
        raise argparse.ArgumentTypeError("must represent between 1 byte and 1024 MiB")
    return number


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(
        description="Recognize obfuscator patterns and reconstruct readable Lua/Luau. No remote scripts are fetched or executed.",
        epilog="Exit codes: 0 = reconstructed/simplified; 2 = partial recovery; 1 = error. --allow-partial permits exit 0 for partial output.",
    )
    argument_parser.add_argument("input", help="input source file, or - for stdin")
    destination = argument_parser.add_mutually_exclusive_group()
    destination.add_argument(
        "-o",
        "--output",
        help="output file (default: INPUT.readable.luau), or - for stdout",
    )
    destination.add_argument(
        "--in-place", action="store_true", help="replace the input file explicitly"
    )
    argument_parser.add_argument(
        "--report", type=Path, help="JSON report path (default: OUTPUT.report.json)"
    )
    argument_parser.add_argument(
        "--artifacts",
        type=Path,
        help="directory for decoded data (default: OUTPUT.artifacts)",
    )
    argument_parser.add_argument(
        "--scan",
        "--inspect",
        dest="scan",
        action="store_true",
        help="print pattern/URL inspection JSON without reconstructing",
    )
    argument_parser.add_argument(
        "--family", choices=("auto", "plain", "prometheus", "luraph"), default="auto"
    )
    argument_parser.add_argument(
        "--no-backend", action="store_true", help="use the Python static passes only"
    )
    argument_parser.add_argument(
        "--no-rename",
        action="store_true",
        help="preserve local identifier names in the AST backend",
    )
    argument_parser.add_argument(
        "--assume-standard-libraries",
        action="store_true",
        help="also fold literal string.char/table.concat calls when their libraries are not shadowed",
    )
    argument_parser.add_argument(
        "--format",
        choices=("auto", "always", "never"),
        default="auto",
        help="token-layout fallback policy; AST reconstruction emits its own layout",
    )
    argument_parser.add_argument("--luau", help="optional Luau executable")
    argument_parser.add_argument(
        "--luau-compile", help="optional luau-compile executable for -O0/-O1 validation"
    )
    argument_parser.add_argument(
        "--no-check", action="store_true", help="skip the optional Luau compiler checks"
    )
    argument_parser.add_argument(
        "--timeout",
        type=_positive,
        default=30.0,
        help="backend/check timeout in seconds (default: 30)",
    )
    argument_parser.add_argument("--max-input-mb", type=_megabytes, default=16.0)
    argument_parser.add_argument("--max-payload-mb", type=_megabytes, default=16.0)
    argument_parser.add_argument("--max-backend-mb", type=_megabytes, default=64.0)
    argument_parser.add_argument(
        "--require-check",
        action="store_true",
        help="fail if luau-compile is unavailable",
    )
    argument_parser.add_argument("--max-passes", type=int, default=6)
    argument_parser.add_argument("--allow-partial", action="store_true")
    argument_parser.add_argument("--version", action="version", version=__version__)
    argument_parser.add_argument("--debug", action="store_true", help=argparse.SUPPRESS)
    return argument_parser


def _atomic_write_all(files: list[tuple[Path, bytes]]) -> None:
    staged: list[tuple[str, Path]] = []
    try:
        for destination, data in files:
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.is_dir():
                raise ValueError(f"Output is a directory: {destination}")
            with tempfile.NamedTemporaryFile(
                dir=destination.parent,
                prefix=destination.name + ".",
                suffix=".tmp",
                delete=False,
            ) as stream:
                staged.append((stream.name, destination))
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if destination.exists():
                os.chmod(stream.name, destination.stat().st_mode & 0o777)
        for temporary, destination in staged:
            os.replace(temporary, destination)
    finally:
        for temporary, _ in staged:
            Path(temporary).unlink(missing_ok=True)


def _atomic_write(destination: Path, data: bytes) -> None:
    _atomic_write_all([(destination, data)])


def _json_bytes(value: dict) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    started = time.monotonic()
    try:
        if not 1 <= arguments.max_passes <= 16:
            raise ValueError("--max-passes must be between 1 and 16")
        if arguments.require_check and (
            arguments.no_check or not find_tool("luau-compile", arguments.luau_compile)
        ):
            raise ValueError(
                "--require-check needs an available luau-compile and cannot be combined with --no-check"
            )
        for name, explicit in (
            ("luau", arguments.luau),
            ("luau-compile", arguments.luau_compile),
        ):
            if explicit and not find_tool(name, explicit):
                raise ValueError(f"{name} executable was not found: {explicit}")
        input_path = None if arguments.input == "-" else Path(arguments.input)
        limit = int(arguments.max_input_mb * 1024 * 1024)
        if input_path:
            if input_path.stat().st_size > limit:
                raise ValueError(f"Input exceeds the {limit:,}-byte limit")
            with input_path.open("rb") as stream:
                data = stream.read(limit + 1)
        else:
            data = sys.stdin.buffer.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"Input exceeds the {limit:,}-byte limit")
        source = data.decode("utf-8-sig", errors="surrogateescape")
        if arguments.scan:
            from .lexical import Limits

            lexical_limits = Limits(
                max_source_chars=limit,
                max_literal_bytes=int(arguments.max_payload_mb * 1024 * 1024),
            )
            matches = detect(source, limits=lexical_limits)
            report = {
                "version": __version__,
                "input": arguments.input,
                "sha256": hashlib.sha256(data).hexdigest(),
                "family": choose_family(matches),
                "patterns": [asdict(match) for match in matches],
                "urls": extract_urls(source, limits=lexical_limits),
            }
            if arguments.report:
                if input_path and arguments.report.resolve() == input_path.resolve():
                    raise ValueError("The report path must differ from the input file")
                _atomic_write(arguments.report, _json_bytes(report))
            print(json.dumps(report, indent=2))
            return 0
        if arguments.in_place:
            if input_path is None:
                raise ValueError("--in-place requires a file input")
            output = input_path
        elif arguments.output == "-" or arguments.output is None and input_path is None:
            output = None
        else:
            output = (
                Path(arguments.output)
                if arguments.output
                else input_path.with_name(input_path.stem + ".readable.luau")
            )
        if (
            input_path
            and output
            and output.resolve() == input_path.resolve()
            and not arguments.in_place
        ):
            raise ValueError("Input and output are the same; use --in-place explicitly")
        report_path = arguments.report or (output.with_suffix(".report.json") if output else None)
        if report_path and (
            output
            and report_path.resolve() == output.resolve()
            or input_path
            and report_path.resolve() == input_path.resolve()
        ):
            raise ValueError("The report path must differ from both input and output")
        artifact_dir = arguments.artifacts or (output.with_suffix(".artifacts") if output else None)
        for destination in (output, report_path):
            if destination and destination.is_dir():
                raise ValueError(f"Output is a directory: {destination}")
        if artifact_dir:
            if artifact_dir.exists() and not artifact_dir.is_dir():
                raise ValueError("Artifact path must be a directory")
            if any(
                path and path.resolve().is_relative_to(artifact_dir.resolve())
                for path in (input_path, output, report_path)
            ):
                raise ValueError(
                    "Artifact directory must be separate from input, output, and report paths"
                )
        options = Options(
            family=arguments.family,
            backend=not arguments.no_backend,
            rename_locals=not arguments.no_rename,
            assume_standard_libraries=arguments.assume_standard_libraries,
            formatting=arguments.format,
            max_input_bytes=limit,
            max_payload_bytes=int(arguments.max_payload_mb * 1024 * 1024),
            max_passes=arguments.max_passes,
            timeout=arguments.timeout,
            max_backend_bytes=int(arguments.max_backend_mb * 1024 * 1024),
            luau=arguments.luau,
            luau_compile=arguments.luau_compile,
            check=not arguments.no_check,
            artifact_dir=artifact_dir,
        )
        result = reconstruct(source, options=options, input_path=input_path)
        if arguments.in_place and result.status == "partial" and not arguments.allow_partial:
            raise ValueError(
                "Refusing to replace input with partial recovery; use a separate output or --allow-partial"
            )
        encoded = result.source.encode("utf-8", errors="surrogateescape")
        report = result.report()
        report.update(
            {
                "version": __version__,
                "input": arguments.input,
                "input_sha256": hashlib.sha256(data).hexdigest(),
                "output": str(output) if output else "stdout",
                "output_bytes": len(encoded),
                "output_sha256": hashlib.sha256(encoded).hexdigest(),
                "elapsed_seconds": round(time.monotonic() - started, 3),
            }
        )
        writes = [(output, encoded)] if output else []
        if report_path:
            writes.append((report_path, _json_bytes(report)))
        _atomic_write_all(writes)
        if not output:
            sys.stdout.buffer.write(encoded)
        print(
            f"{result.status}: {result.family}; {len(result.passes)} pass(es); {len(encoded):,} output bytes",
            file=sys.stderr,
        )
        if output:
            print(f"source: {output}", file=sys.stderr)
        if report_path:
            print(f"report: {report_path}", file=sys.stderr)
        for warning in result.warnings:
            print(f"warning: {warning}", file=sys.stderr)
        return 0 if result.status != "partial" or arguments.allow_partial else 2
    except BrokenPipeError:
        return 1
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130
    except (
        OSError,
        ValueError,
        RuntimeError,
        TimeoutError,
        subprocess.SubprocessError,
    ) as error:
        if arguments.debug:
            raise
        print(f"error: {error}", file=sys.stderr)
        return 1
