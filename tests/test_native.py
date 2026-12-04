from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from luau_deobfuscator.evaluate import Evaluator, Flow, Unsupported
from luau_deobfuscator.render import emit
from luau_deobfuscator.syntax import parse
from luau_deobfuscator.tree import bind

ROOT = Path(__file__).resolve().parents[1]


def evaluate(source, **limits):
    ast = parse(source)
    bind(ast)
    evaluator = Evaluator(**limits)
    try:
        evaluator.block(ast["body"])
    except Flow as flow:
        if flow.kind == "return":
            return tuple(flow.values)
        raise
    return ()


class NativeLanguageTests(unittest.TestCase):
    def test_roundtrip_preserves_multiple_result_adjustment(self):
        source = "local function f() return 1, 2 end return f(), (f()), f()"
        self.assertEqual(evaluate(source), (1, 1, 1, 2))
        self.assertEqual(evaluate(emit(parse(source))), (1, 1, 1, 2))

    def test_compound_index_is_evaluated_once(self):
        source = "local calls = 0 local t = {4} local function index() calls += 1 return 1 end t[index()] += 3 return calls, t[1]"
        self.assertEqual(evaluate(source), (1, 7))

    def test_call_base_precedes_arguments(self):
        source = "local v = 0 local function maker() v = v * 10 + 1 return function(x) return v end end local function argument() v = v * 10 + 2 return 0 end return maker()(argument())"
        self.assertEqual(evaluate(source), (12,))

    def test_repeat_condition_sees_body_local(self):
        source = "local count = 0 repeat local done = count == 3 count += 1 until done return count"
        self.assertEqual(evaluate(source), (4,))

    def test_continue_and_shadowing(self):
        source = "local n = 7 local sum = 0 for n = 1, 5 do if n == 3 then continue end sum += n end return sum, n"
        self.assertEqual(evaluate(emit(parse(source))), (12, 7))

    def test_lua_truth_and_boolean_keys(self):
        self.assertEqual(
            evaluate('local t = {[true]=4, [1]=9} return 0 and 7, "" or 8, t[true], t[1]'),
            (7, "", 4, 9),
        )

    def test_prefix_literals_are_parenthesized(self):
        for source, expected in [
            ("return ({4})[1]", (4,)),
            ("return (function() return 9 end)()", (9,)),
        ]:
            self.assertEqual(evaluate(emit(parse(source))), expected)
        self.assertIn("(nil)()", emit(parse("return (nil)()")))

    def test_data_limits_apply_before_large_allocations(self):
        for source in [
            'return string.rep("ab", 1000000000)',
            "return table.unpack({}, 1, 1000000000)",
            'return table.concat({}, "", 1, 1000000000)',
            "return table.create(1000000000, 1)",
            "while true do end",
        ]:
            with self.subTest(source=source), self.assertRaises(Unsupported):
                evaluate(source, max_steps=100, max_string_bytes=100, max_table_entries=100)

    def test_unknown_application_calls_are_blocked(self):
        with self.assertRaises(Unsupported):
            evaluate('return game:HttpGet("https://invalid.example")')


class DispatcherTests(unittest.TestCase):
    source = "local bootstrap = 7\nreturn bootstrap, (function(...)\nreturn (function(environment, unpacked, proxy, metatable, getmeta, selectFn, initial)\n local cells = {}\n local vm\n local factory = function(entry, captures) return function(...) return vm(entry, {...}, captures, {}) end end\n vm = function(pc, arguments, upvalues, keeper)\n  local result, x = {}, 0\n  while pc do\n   if pc < 20 then\n    if pc < 10 then x = 0 pc = 11\n    else pc = x < arguments[1] and 21 or 31 end\n   else\n    if pc < 30 then x = x + 1 pc = 11\n    else\n     if pc < 40 then result = {x} pc = nil\n     else x = cells[upvalues[1]] result = {x} pc = nil end\n    end\n   end\n  end\n  pc = #keeper\n  return unpacked(result)\n end\n return factory(1, {})(unpacked(initial))\nend)(getfenv(), unpack, newproxy, setmetatable, getmetatable, select, {...})\nend)(5)\n"

    def lift(self, source):
        from luau_deobfuscator.lifting import lift

        ast, stats = lift(parse(source))
        self.assertEqual(stats["blocks"], 5)
        self.assertEqual(stats["functions"], 1)
        return emit(ast)

    def test_structured_loop_retains_bootstrap_and_initialization(self):
        output = self.lift(self.source)
        self.assertEqual(evaluate(self.source), (7, 5))
        self.assertEqual(evaluate(output), (7, 5))
        self.assertIn("local bootstrap = 7", output)
        self.assertNotIn("if (_pc <", output)

    def test_branch_decision_precedes_later_register_mutation(self):
        source = self.source.replace(
            "pc = x < arguments[1] and 21 or 31", "pc = x < arguments[1] and 21 or 31 x = x + 10"
        )
        self.assertEqual(evaluate(self.lift(source)), evaluate(source))
        self.assertEqual(evaluate(source), (7, 21))

    def test_unsupported_effectful_prelude_is_rejected(self):
        from luau_deobfuscator.lifting import lift

        source = self.source.replace("local result, x = {}, 0", "local result, x = {}, unknown()")
        with self.assertRaisesRegex(ValueError, "initializer"):
            lift(parse(source))

    def test_unknown_epilogue_is_rejected(self):
        from luau_deobfuscator.lifting import lift

        source = self.source.replace("pc = #keeper", "x = x + 1")
        with self.assertRaisesRegex(ValueError, "epilogue"):
            lift(parse(source))


class StandaloneBuildTests(unittest.TestCase):
    def test_repeated_builds_are_identical(self):
        spec = importlib.util.spec_from_file_location("deobfuscator_build", ROOT / "src/build.py")
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        first = hashlib.sha256(builder.build(ROOT).read_bytes()).digest()
        second = hashlib.sha256(builder.build(ROOT).read_bytes()).digest()
        self.assertEqual(first, second)

    def test_zip_defaults_and_compressor_cannot_change_build_bytes(self):
        spec = importlib.util.spec_from_file_location("deobfuscator_build", ROOT / "src/build.py")
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        expected = builder.build(ROOT).read_bytes()
        original = zipfile.ZipInfo.__init__

        def platform_defaults(entry, *args, **kwargs):
            original(entry, *args, **kwargs)
            entry.create_system = 0
            entry.create_version = 63
            entry.extract_version = 63
            entry.compress_type = zipfile.ZIP_DEFLATED

        with (
            patch.object(zipfile.ZipInfo, "__init__", platform_defaults),
            patch.object(
                zipfile.zlib, "compressobj", side_effect=AssertionError("Compression used")
            ),
        ):
            actual = builder.build(ROOT).read_bytes()
        self.assertEqual(expected, actual)
        tree = ast.parse(actual)
        encoded = next(
            ast.literal_eval(node.value)
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "PAYLOAD" for target in node.targets
            )
        )
        with zipfile.ZipFile(io.BytesIO(base64.b85decode(encoded))) as archive:
            self.assertEqual(archive.namelist(), sorted(archive.namelist()))
            for entry in archive.infolist():
                self.assertEqual(entry.compress_type, zipfile.ZIP_STORED)
                self.assertEqual(entry.create_system, 3)
                self.assertEqual(entry.create_version, 20)
                self.assertEqual(entry.extract_version, 20)
                self.assertEqual(entry.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(entry.external_attr, 0o100644 << 16)

    def test_line_endings_and_bom_cannot_change_build_bytes(self):
        spec = importlib.util.spec_from_file_location("deobfuscator_build", ROOT / "src/build.py")
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "src/luau_deobfuscator"
            package.mkdir(parents=True)
            for name in ("__init__.py", "__main__.py", "cli.py", "worker.py", "a.py", "B.py"):
                (package / name).write_bytes(b"value = 1\n")
            launcher = root / "src/launcher.py"
            launcher.write_bytes((ROOT / "src/launcher.py").read_bytes())
            target = builder.build(root)
            self.assertTrue(target.samefile(root / "dist" / "deobfuscator.py"))
            self.assertFalse((root / "deobfuscator.py").exists())
            self.assertFalse((root / "deobfuscate.py").exists())
            expected = target.read_bytes()
            for path in [*package.glob("*.py"), launcher]:
                text = path.read_text(encoding="utf-8-sig")
                path.write_bytes(b"\xef\xbb\xbf" + text.replace("\n", "\r\n").encode("utf-8"))
            self.assertEqual(expected, builder.build(root).read_bytes())

    def test_copied_artifact_runs_without_node_or_source_tree(self):
        with tempfile.TemporaryDirectory(prefix="standalone test ") as directory:
            root = Path(directory)
            target = root / "deobfuscator.py"
            target.write_bytes((ROOT / "dist" / "deobfuscator.py").read_bytes())
            source = root / "input.luau"
            source.write_text('local message = "\\072\\105" return message', encoding="utf-8")
            environment = dict(os.environ)
            environment["PATH"] = str(root)
            environment.pop("PYTHONPATH", None)
            environment.pop("LUAU_DEOBFUSCATOR_ROOT", None)
            result = subprocess.run(
                [sys.executable, "-I", str(target), str(source), "--no-check"],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            output = root / "input.readable.luau"
            self.assertIn("Hi", output.read_text())
            report = json.loads(output.with_suffix(".report.json").read_text())
            self.assertEqual(report["status"], "simplified")
            self.assertTrue(
                any(p["name"] == "ast-reconstruction" and p["changed"] for p in report["passes"])
            )
            self.assertFalse(report["warnings"])

    def test_readme_has_disclaimer_and_no_em_dash(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8-sig")
        self.assertNotIn(chr(0x2014), readme)
        self.assertIn("## Purpose and Legal Disclaimer", readme)
        self.assertIn('This software is provided "AS IS", without warranty of any kind', readme)


if __name__ == "__main__":
    unittest.main()
