import unittest

from luau_deobfuscator.luraph_backend import _resolve_runtime


class RuntimeResolutionTests(unittest.TestCase):
    def test_tokens_protect_string_and_comment_decoys(self):
        source = 'local literal = "h[60]" -- h[99]\nreturn h[9](h[33])'
        output, slots = _resolve_runtime(source)
        self.assertEqual(slots, [9, 33])
        self.assertIn('"h[60]" -- h[99]', output)
        self.assertIn("return intrinsic9(intrinsic33)", output)

    def test_tuple_and_table_helpers(self):
        output, slots = _resolve_runtime("return h[28], h[59], h[32]")
        self.assertEqual(slots, [28, 32, 59])
        self.assertIn("unpackRegisters, packArguments, intrinsic32", output)
        self.assertIn("intrinsic32 = table.move", output)

    def test_unknown_or_dynamic_runtime_rejected(self):
        for source in ["return h[60]", "return h[index]", "return __prototype[1]"]:
            with self.subTest(source=source), self.assertRaises(ValueError):
                _resolve_runtime(source)
