import unittest

from luau_deobfuscator.lexical import rewrite_static, tokenize


class FoldBoundaryTests(unittest.TestCase):
    def test_number_before_end(self):
        source = "local t={1};while t[1]<2 do t[1]=t[1]+((1+1)-1)end"
        output = rewrite_static(source).source
        self.assertIn("+1 end", output)
        tokenize(output)

    def test_keyword_before_number(self):
        self.assertEqual(rewrite_static("return(1+2)").source, "return 3")

    def test_dynamic_concat_does_not_merge_into_a_number(self):
        output = rewrite_static("return (1+2)..value").source
        self.assertNotIn("3..", output)
        tokenize(output)

    def test_non_utf8_literal_source_is_lossless(self):
        source = b'return "\xff", [[\x80]]'.decode("utf-8", errors="surrogateescape")
        strings = [token.value for token in tokenize(source) if token.kind == "string"]
        self.assertEqual(strings, [b"\xff", b"\x80"])

    def test_qualified_function_parameter_shadows_library(self):
        source = "function A.B.C.D.fn(string) return string.char(65) end"
        output = rewrite_static(source, assume_standard_libraries=True).source
        self.assertIn("string.char(65)", output)


if __name__ == "__main__":
    unittest.main()
