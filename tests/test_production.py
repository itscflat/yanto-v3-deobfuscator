import json
import math
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from luau_deobfuscator.models import Options
from luau_deobfuscator.process import OutputLimitError, run_bounded
from luau_deobfuscator.recovery import recover_source

ROOT = Path(__file__).resolve().parents[1]


class LimitsTests(unittest.TestCase):
    def test_api_options_reject_invalid_limits(self):
        for values in (
            {"timeout": math.nan},
            {"timeout": math.inf},
            {"timeout": 0},
            {"timeout": "bad"},
            {"max_input_bytes": 2**128},
            {"max_input_bytes": -1},
            {"max_payload_bytes": True},
            {"max_passes": 17},
            {"max_backend_bytes": 0},
            {"family": "fake"},
            {"formatting": "fake"},
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                Options(**values)

    def test_output_limit_applies_to_stdout_and_stderr(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream), self.assertRaises(OutputLimitError):
                run_bounded(
                    [sys.executable, "-c", f"import sys;sys.{stream}.write('x'*20000)"],
                    max_bytes=1024,
                )

    def test_timeout_stops_and_reaps_child(self):
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_bounded([sys.executable, "-c", "import time;time.sleep(30)"], timeout=0.1)
        self.assertLess(time.monotonic() - started, 3)

    def test_bounded_capture_preserves_input_and_errors(self):
        result = run_bounded(
            [
                sys.executable,
                "-c",
                "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read());sys.stderr.write('error');sys.exit(7)",
            ],
            data=b"\xffhello",
        )
        self.assertEqual(
            (result.stdout, result.stderr, result.returncode), (b"\xffhello", b"error", 7)
        )

    def test_backend_rejects_invalid_protocols(self):
        for data in (
            [],
            None,
            {"source": 1},
            {"source": "new", "warnings": [1]},
            {"source": "new", "artifacts": []},
        ):
            response = subprocess.CompletedProcess([], 0, json.dumps(data).encode(), b"")
            with (
                self.subTest(data=data),
                patch("luau_deobfuscator.recovery.run_bounded", return_value=response),
            ):
                result = recover_source("return 1")
            self.assertEqual(result.status, "partial")
            self.assertEqual(result.source, "return 1")

    def test_failed_worker_cannot_report_complete(self):
        response = subprocess.CompletedProcess(
            [],
            9,
            b'{"source":"return 2","reconstructed":true,"status":"reconstructed","complete":true}',
            b"",
        )
        with (
            patch("luau_deobfuscator.recovery.run_bounded", return_value=response),
        ):
            result = recover_source("return 1")
        self.assertFalse(result.complete)
        self.assertFalse(result.reconstructed)
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.source, "return 1")


class OutputTests(unittest.TestCase):
    def run_cli(self, directory, *arguments):
        return subprocess.run(
            [sys.executable, str(ROOT / "dist" / "deobfuscator.py"), *map(str, arguments)],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def test_report_directory_error_leaves_existing_output_untouched(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, output, report = root / "in.luau", root / "out.luau", root / "report"
            source.write_text("return 1+2", encoding="utf-8")
            output.write_text("old output", encoding="utf-8")
            report.mkdir()
            result = self.run_cli(
                directory, source, "-o", output, "--report", report, "--no-backend", "--no-check"
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(output.read_text(), "old output")

    def test_artifacts_cannot_overwrite_source(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "structural-recovery.json"
            source.write_text("return 1", encoding="utf-8")
            result = self.run_cli(
                directory,
                source,
                "-o",
                Path(directory) / "out.luau",
                "--artifacts",
                directory,
                "--no-check",
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(source.read_text(), "return 1")

    def test_in_place_partial_requires_explicit_override(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "in.luau"
            original = r'return "\027LuaXYZ"'
            source.write_text(original, encoding="utf-8")
            result = self.run_cli(directory, source, "--in-place", "--no-backend", "--no-check")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(source.read_text(), original)
            result = self.run_cli(
                directory, source, "--in-place", "--allow-partial", "--no-backend", "--no-check"
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_compiler_requirement_is_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "in.luau"
            source.write_text("return 1", encoding="utf-8")
            result = self.run_cli(directory, source, "--require-check", "--no-check")
            self.assertEqual(result.returncode, 1)
            self.assertIn("--require-check", result.stderr)


if __name__ == "__main__":
    unittest.main()
