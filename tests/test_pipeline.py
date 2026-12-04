from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from luau_deobfuscator.formatting import format_tokens
from luau_deobfuscator.models import Options
from luau_deobfuscator.patterns import choose_family, detect, extract_urls
from luau_deobfuscator.pipeline import reconstruct


class PatternTests(unittest.TestCase):
    def test_loader_words_inside_comments_and_strings_are_not_code(self):
        source = (
            '-- loadstring(game:HttpGet("https://ignored.test/x"))\nlocal s = "loadstring HttpGet"'
        )
        self.assertFalse(any(pattern.name == "remote-script-loader" for pattern in detect(source)))

    def test_decoded_literal_url_is_reported_without_fetching(self):
        source = r'local url = "\104\116\116\112\115\058\047\047example.test/source.lua"'
        self.assertEqual(extract_urls(source), ["https://example.test/source.lua"])

    def test_lph_pattern_comes_from_payload_not_comments(self):
        self.assertEqual(choose_family(detect("-- LPH& fake header\nreturn 42")), "plain")
        self.assertEqual(choose_family(detect('return "LPH&!!!!!"')), "luraph")

    def test_ordinary_comparisons_do_not_form_a_vm(self):
        source = "local function f(x) while x < 10 do x += 1 end return x end\n"
        source += "\n".join(f"if variable{i} < {i} then print({i}) end" for i in range(100))
        self.assertFalse(any(pattern.opaque for pattern in detect(source)))

    def test_reused_variable_names_across_functions_are_not_a_dispatcher(self):
        source = "local env = getfenv(); local wrap = newproxy; local unpacked = unpack\n"
        source += "\n".join(
            f"local function f{i}(value) while value < 10 do value = value + 1 end return value end"
            for i in range(50)
        )
        self.assertFalse(any(pattern.opaque for pattern in detect(source)))


class PipelineTests(unittest.TestCase):
    def test_static_reconstruction_and_standard_library_assumption(self):
        result = reconstruct(
            r'local message = "\072\105" .. string.char(33)',
            options=Options(backend=False, check=False, assume_standard_libraries=True),
        )
        self.assertEqual(result.status, "simplified")
        self.assertIn("Hi!", result.source)
        self.assertNotIn("string.char", result.source)

    def test_input_limit(self):
        with self.assertRaises(ValueError):
            reconstruct("return 42", options=Options(max_input_bytes=3))

    def test_opaque_bytecode_is_explicitly_partial(self):
        result = reconstruct(
            r'local chunk = "\027LuaXYZ"', options=Options(backend=False, check=False)
        )
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("partial reconstruction" in warning for warning in result.warnings))

    def test_license_notice_survives(self):
        result = reconstruct(
            '-- Copyright 2026 Example\nreturn "hello"',
            options=Options(backend=False, check=False),
        )
        self.assertIn("Copyright 2026 Example", result.source)

    def test_partial_backend_result_is_not_hidden_by_a_successful_vm_lift(self):
        recovery = {
            "source": "return 42",
            "status": "partial",
            "reconstructed": True,
            "changed": True,
            "warnings": ["An encrypted call remains."],
        }
        with patch("luau_deobfuscator.recovery.recover_source", return_value=recovery):
            result = reconstruct("return 1+2", options=Options(check=False))
        self.assertEqual(result.status, "partial")
        self.assertIn("An encrypted call remains.", result.warnings)

    def test_layout_preserves_tokens_and_string_newlines(self):
        source = 'local function f(x)if x then return [[one\ntwo]] else return "- -" end end;return f(true)'
        formatted = format_tokens(source)
        self.assertTrue(formatted.changed)
        self.assertIn("[[one\ntwo]]", formatted.source)
        self.assertFalse(formatted.warnings)


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *arguments: str):
        return subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve().parents[1] / "dist" / "deobfuscator.py"),
                *arguments,
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_output_report_and_no_input_overwrite(self):
        with tempfile.TemporaryDirectory(prefix="luau cli ") as directory:
            root = Path(directory)
            source = root / "input file.luau"
            target = root / "output file.luau"
            original = r'return "\072\101\108\108\111"'
            source.write_text(original, encoding="utf-8")
            result = self.run_cli(str(source), "-o", str(target), "--no-backend", "--no-check")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Hello", target.read_text(encoding="utf-8"))
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            report = json.loads(target.with_suffix(".report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "simplified")
            denied = self.run_cli(str(source), "-o", str(source), "--no-backend", "--no-check")
            self.assertEqual(denied.returncode, 1)
            self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_partial_exit_code_and_override(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "bytecode.luau"
            target = Path(directory) / "out.luau"
            source.write_text(r'return "\027LuaXYZ"', encoding="utf-8")
            result = self.run_cli(str(source), "-o", str(target), "--no-backend", "--no-check")
            self.assertEqual(result.returncode, 2, result.stderr)
            result = self.run_cli(
                str(source),
                "-o",
                str(target),
                "--no-backend",
                "--no-check",
                "--allow-partial",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(target.with_suffix(".report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "partial")


if __name__ == "__main__":
    unittest.main()
