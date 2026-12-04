import unittest

from luau_deobfuscator.strings import decode_closed_strings
from luau_deobfuscator.syntax import parse


def fixture(
    *,
    pre="",
    inside="",
    after="",
    tail="return message",
    name="decode",
    cache="cache",
    tweak="",
):
    return f"""
local {cache} = {{}}
{pre}
local function {name}(text, seed)
    {inside}
    if {cache}[seed] == nil then
        local state = seed % 65535
        local parts = {{}}
        for i = 1, #text do
            state = (state * 13 + 17) % 256
            parts[i] = string.char((string.byte(text, i) - state {tweak}) % 256)
        end
        {cache}[seed] = table.concat(parts)
    end
    return seed
end
{after}
local message = {cache}[{name}("\\169", 9)]
{tail}
"""


class CustomStringSafetyTests(unittest.TestCase):
    def analyze(self, source):
        return decode_closed_strings(parse(source))

    def assert_not_folded(self, source):
        result = self.analyze(source)
        self.assertEqual(result["stats"]["cache_reads"], 0, result)
        return result

    def test_closed_decoder_is_folded(self):
        result = self.analyze(fixture())
        self.assertEqual(result["stats"]["cache_reads"], 1, result)
        self.assertEqual(result["records"][0]["decoded"], "#")

    def test_captured_table_effect_prevents_call_removal(self):
        self.assert_not_folded(
            fixture(
                pre="local effects = {0}",
                inside="effects[1] = effects[1] + 1",
                tail="return message, effects[1]",
            )
        )

    def test_captured_scalar_effect_prevents_call_removal(self):
        self.assert_not_folded(
            fixture(
                pre="local count = 0",
                inside="count = count + 1",
                tail="return message, count",
            )
        )

    def test_reassigned_capture_is_not_a_stale_constant(self):
        result = self.analyze(
            fixture(pre="local adjustment = 1", after="adjustment = 2", tweak="+ adjustment")
        )
        if result["stats"]["cache_reads"]:
            self.assertEqual(result["records"][0]["decoded"], "%", result)

    def test_conditional_heap_assignment_is_not_unconditional(self):
        self.assert_not_folded(
            fixture(
                pre="local adjustment = {0}\nif flag then adjustment[1] = 1 end",
                tweak="+ adjustment[1]",
            )
        )

    def test_returned_cache_population_is_observable(self):
        self.assert_not_folded(fixture(tail="return cache, message"))

    def test_decoder_passed_to_unknown_code_poisoned(self):
        self.assert_not_folded(fixture(after="external(decode)"))

    def test_callback_capturing_cache_passed_to_unknown_code(self):
        self.assert_not_folded(fixture(after='external(function() cache[9] = "other" end)'))

    def test_direct_standard_library_write_invalidates_decoder(self):
        self.assert_not_folded(fixture(after="string.byte = function() return 200 end"))

    def test_unknown_code_given_standard_library_invalidates_decoder(self):
        self.assert_not_folded(fixture(after="external(string)"))

    def test_unknown_call_to_decoder_poisoned(self):
        self.assert_not_folded(fixture(after="decode(unknownCipher, unknownSeed)"))

    def test_two_decoders_cannot_disagree_on_shared_cache_seed(self):
        first = fixture(tail="")

        second = fixture(name="otherDecode", tail="return message, other", cache="cache")
        second = second.replace("local cache = {}", "", 1)
        second = second.replace(
            'local message = cache[otherDecode("\\169", 9)]',
            'local other = cache[otherDecode("\\170", 9)]',
        )
        self.assert_not_folded(first + second)

    def test_cache_export_to_global_is_observable(self):
        self.assert_not_folded(fixture(tail="_G.exportedCache = cache\nreturn message"))

    def test_captured_constant_assignment_is_not_pruned(self):
        self.assert_not_folded(
            fixture(pre="local count = 0", inside="count = 1", tail="return count, message")
        )

    def test_global_constant_assignment_is_not_pruned(self):
        self.assert_not_folded(fixture(inside="globalFlag = 1"))

    def test_unknown_index_write_can_poison_cache(self):
        self.assert_not_folded(fixture(after='cache[unknownIndex] = "other"'))

    def test_unknown_index_write_can_change_captured_parameters(self):
        self.assert_not_folded(
            fixture(
                pre="local adjustment = {0}\nadjustment[unknownIndex] = 1",
                tweak="+ adjustment[1]",
            )
        )

    def test_proxy_own_field_overrides_fallback_cache(self):
        source = fixture(
            after='local proxy = setmetatable({}, {__index=cache})\nproxy[9] = "other"'
        )
        source = source.replace("local message = cache[decode(", "local message = proxy[decode(")
        self.assert_not_folded(source)

    def test_empty_proxy_can_read_closed_cache(self):
        source = fixture(after="local proxy = setmetatable({}, {__index=cache})")
        source = source.replace("local message = cache[decode(", "local message = proxy[decode(")
        result = self.analyze(source)
        self.assertEqual(result["stats"]["cache_reads"], 1, result)

    def test_source_environment_metamethod_side_effect_is_preserved(self):
        source = fixture(inside="local unused = missingGlobal")
        source = (
            'setmetatable(getfenv(), {__index=function() print("read"); return 1 end})\n' + source
        )
        self.assert_not_folded(source)


if __name__ == "__main__":
    unittest.main()
