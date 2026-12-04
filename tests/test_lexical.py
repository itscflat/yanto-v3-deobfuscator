import unittest

from luau_deobfuscator.lexical import (
    LexError,
    Limits,
    decode_string_literal,
    encode_string_literal,
    iter_literals,
    rewrite_static,
    tokenize,
)


class LexerTests(unittest.TestCase):
    def test_lossless_offsets_and_lines(self):
        source = "--!strict\r\nlocal x = [==[\nhello ]=] world\r\n]==] -- tail\nreturn x"
        tokens = tokenize(source)
        self.assertEqual("".join(t.text for t in tokens), source)
        for token in tokens:
            self.assertEqual(source[token.start : token.end], token.text)
        local = next(t for t in tokens if t.text == "local")
        self.assertEqual((local.line, local.column), (2, 1))
        literal = next(t for t in tokens if t.kind == "string")
        self.assertEqual(literal.value, b"hello ]=] world\n")
        self.assertEqual(tokens[-1].kind, "eof")

    def test_byte_unicode_and_whitespace_escapes(self):
        literal = r'"\065\x42\u{1F642}\z  ' + "\n\t" + r'C\n\0009\#"'
        expected = b"AB" + "\U0001f642".encode() + b"C\n\x009#"
        self.assertEqual(decode_string_literal(literal), expected)
        self.assertEqual(decode_string_literal(r'"\q"'), b"q")
        self.assertEqual(decode_string_literal('"a\\\r\nb"'), b"a\nb")

    def test_literal_encoder_roundtrip_every_byte(self):
        for value in [
            bytes(range(256)),
            b"\x00123\xff",
            "caf\u00e9 \U0001f642".encode(),
            b'\n\r\t"\\',
        ]:
            self.assertEqual(decode_string_literal(encode_string_literal(value)), value)

    def test_comments_do_not_expose_decoys(self):
        source = '--[=[ "secret" string.char(65) ]=]\nlocal x="real"'
        literals = list(iter_literals(source))
        self.assertEqual([t.value for t in literals], [b"real"])
        self.assertEqual(rewrite_static(source, assume_standard_libraries=True).source, source)

    def test_templates_are_opaque_and_nested(self):
        source = 'return `value {f("}", `nested {1 + 2}`)} end`'
        tokens = tokenize(source)
        self.assertEqual("".join(t.text for t in tokens), source)
        self.assertEqual(len([t for t in tokens if t.kind == "template"]), 1)
        self.assertEqual(rewrite_static(source).source, source)

    def test_luau_number_forms(self):
        source = "0b10_10 0Xf_f 0x1.fp+2 1_000.5e-1 .5 1..2 0X00__6__886"
        values = [t.value for t in tokenize(source) if t.kind == "number"]
        self.assertEqual(values, [10, 255, 7.75, 100.05, 0.5, 1, 2, 26758])

    def test_limits_and_unterminated_inputs(self):
        for source in ['"unterminated', "[=[missing", "--[==[missing", "`open {1"]:
            with self.subTest(source=source), self.assertRaises(LexError):
                tokenize(source)
        with self.assertRaises(LexError):
            tokenize("abcdef", limits=Limits(max_source_chars=3))
        with self.assertRaises(LexError):
            tokenize("a + b", limits=Limits(max_tokens=2))
        with self.assertRaises(LexError):
            decode_string_literal('"abcd"', max_bytes=3)
        for source in [r'"\256"', r'"\x1"', r'"\u{110000}"']:
            with self.subTest(source=source), self.assertRaises(LexError):
                decode_string_literal(source)


class StaticCleanupTests(unittest.TestCase):
    def rewrite(self, source, **options):
        return rewrite_static(source, **options).source

    def test_literal_arithmetic_and_precedence(self):
        source = "return 1 + 2 * 3, -2^2, 2^-2, (7 // 2), -7 % 3, 2^3^2"
        self.assertEqual(self.rewrite(source), "return 7, -4, 0.25, 3, 2, 512")

    def test_double_rounding_and_negative_zero(self):
        self.assertEqual(self.rewrite("return 9007199254740992 + 1"), "return 9007199254740992")
        self.assertEqual(self.rewrite("return -0.0"), "return -0.0")
        self.assertEqual(self.rewrite("return 0.1 + 0.2"), "return 0.30000000000000004")
        self.assertEqual(self.rewrite("return 1e20 % 3"), "return 0")

    def test_concat_bytes_and_escape_normalization(self):
        self.assertEqual(self.rewrite(r'return "\065" .. "B" .. "\x43"'), 'return "ABC"')
        self.assertEqual(self.rewrite('return #"\U0001f642"'), "return 4")

    def test_standard_library_calls_are_opt_in(self):
        source = 'return string.char(65, 66), table.concat({"a", "b"}, "-")'
        self.assertEqual(self.rewrite(source), source)
        self.assertEqual(self.rewrite(source, assume_standard_libraries=True), 'return "AB", "a-b"')

    def test_nested_char_concat_and_bounds(self):
        source = 'return table.concat({string.char(65), "B", "C"}, ":", 2, 3)'
        self.assertEqual(self.rewrite(source, assume_standard_libraries=True), 'return "B:C"')
        self.assertEqual(
            self.rewrite("return string.char()", assume_standard_libraries=True),
            'return ""',
        )
        source = 'return table.concat({"a"}, "", 2, 1)'
        self.assertEqual(self.rewrite(source, assume_standard_libraries=True), 'return ""')

    def test_shadowed_or_written_libraries_are_not_folded(self):
        cases = [
            "local string = custom; return string.char(65)",
            "local a, string = 1, custom; return string.char(65)",
            "function f(string) return string.char(65) end",
            'local f = function(a, table) return table.concat({"a"}) end',
            "string.char = custom; return string.char(65)",
            'string["char"] = custom; return string.char(65)',
            "setfenv(1, custom); return string.char(65)",
            "return obj.string.char(65)",
        ]
        for source in cases:
            with self.subTest(source=source):
                result = self.rewrite(source, assume_standard_libraries=True)
                self.assertIn("char(65)" if "char" in source else 'concat({"a"})', result)

    def test_member_names_and_table_keys(self):
        source = 'local x = {["foo"] = 1}; return x["foo"], x["end"], x["a-b"], x["type"]'
        self.assertEqual(
            self.rewrite(source),
            'local x = {["foo"] = 1}; return x.foo, x["end"], x["a-b"], x["type"]',
        )
        self.assertEqual(self.rewrite('return x["f" .. "oo"]["bar"]'), "return x.foo.bar")

    def test_comments_inside_expressions_preserved(self):
        source = 'return 1 -- keep\n + 2, x[ -- member\n "name"]'
        self.assertEqual(self.rewrite(source), source)

    def test_dynamic_operands_are_not_reassociated(self):
        cases = [
            "return a * 1 + 2",
            "return x - -1",
            "return a / 2 * 3",
            "return 1 + 2 * x",
            "return 2^3^x",
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(self.rewrite(source), source)
        self.assertEqual(self.rewrite("return x * (1 + 2)"), "return x * 3")
        self.assertEqual(self.rewrite("return f(1 + 2), f(2 * 3)"), "return f(3), f(6)")

    def test_unknown_or_erroring_calls_remain(self):
        cases = [
            "return dangerous(1)",
            "return 1 / 0",
            "return 0 % 0",
            "return 10^10000",
            "return (-1)^0.5",
            "return string.char(256)",
            'return table.concat({"a"}, "", 0, 1)',
        ]
        for source in cases:
            with self.subTest(source=source):
                result = self.rewrite(source, assume_standard_libraries=True)

                self.assertNotEqual(result, 'return ""')
                if "dangerous" in source or "/ 0" in source or "% 0" in source:
                    self.assertEqual(result, source)

    def test_postfix_group_remains_valid(self):
        self.assertEqual(self.rewrite("return (1 + 2).field"), "return (3).field")
        self.assertEqual(self.rewrite("return (1 + 2)(x)"), "return (3)(x)")

    def test_budget_and_output_size_limits(self):
        result = rewrite_static("return 1+2, 3+4, 5+6", limits=Limits(max_fold_steps=2))
        self.assertIn("Constant-fold step budget reached", result.warnings)
        source = 'return table.concat({"abcd", "efgh"}, "-----")'
        self.assertEqual(
            self.rewrite(
                source,
                assume_standard_libraries=True,
                limits=Limits(max_literal_bytes=8),
            ),
            source,
        )
        with self.assertRaises(ValueError):
            rewrite_static("return 1", max_passes=0)

    def test_changes_are_concrete_and_second_run_is_stable(self):
        result = rewrite_static(r'local x = "\065" .. "B"; return x["name"]')
        self.assertTrue(result.changes)
        self.assertTrue(all(c.before and c.after and c.end > c.start for c in result.changes))
        self.assertEqual(rewrite_static(result.source).changes, [])


if __name__ == "__main__":
    unittest.main()
