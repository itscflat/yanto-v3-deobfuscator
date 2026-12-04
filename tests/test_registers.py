from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from luau_deobfuscator.tools import find_tool


class RegisterPressureTests(unittest.TestCase):
    def test_private_function_pool_preserves_recursion_shadowing_and_writes(self):
        statements = ["local base = 2"]
        for index in range(205):
            statements.append(
                f"local function fn{index}(n) if n == 0 then return base end return fn{index}(n - 1) + 1 end"
            )
        statements += [
            "local first = fn0",
            "fn0 = function() return 99 end",
            "local shadow",
        ]
        statements += [
            "do local function fn0() return 5 end shadow = fn0() end",
            "local sum = 0",
        ]
        statements += [f"sum = sum + fn{index}(0)" for index in range(205)]
        statements += [
            "assert(sum == 507 and first(0) == 2 and fn1(3) == 5 and shadow == 5)",
            'print("PASS register pooling")',
        ]
        source = "\n".join(statements)
        from luau_deobfuscator.naming import reduce_registers
        from luau_deobfuscator.render import emit
        from luau_deobfuscator.syntax import parse

        ast, stats = reduce_registers(parse(source))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "reduced.luau"
            output.write_text(emit(ast), encoding="utf-8")
            self.assertGreater(stats["functions_moved"], 70)
            self.assertLessEqual(stats["frames"][0]["after"], 135)
            compiler = find_tool("luau-compile")
            if compiler:
                compiled = subprocess.run(
                    [compiler, "--null", "-O0", str(output)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(compiled.returncode, 0, compiled.stderr)
                self.assertNotIn("CompileError", compiled.stdout + compiled.stderr)
            luau = find_tool("luau")
            if luau:
                executed = subprocess.run(
                    [luau, str(output)], capture_output=True, text=True, timeout=10
                )
                self.assertEqual(executed.returncode, 0, executed.stderr)
                self.assertIn("PASS register pooling", executed.stdout)


if __name__ == "__main__":
    unittest.main()
