from __future__ import annotations

import json
import struct
import unittest

from luau_deobfuscator.luraph import (
    DecodeError,
    Limits,
    decode_ascii85,
    inspect_source,
    parse_image,
    recover_xor_key,
    resolve_constants,
    serialize_image,
    unpack_source,
)


def uleb(value: int) -> bytes:
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def packed(value: int = 0, tag: int = 5) -> bytes:
    return uleb(value * 8 + tag)


def constant_string(value: bytes) -> bytes:
    return bytes([175]) + uleb(len(value)) + value


def typed_string(value: bytes, seed: int = 87) -> bytes:
    cipher = bytearray([1, seed])
    for ch in value:
        seed = (33 * seed + 197) % 256
        cipher.append(ch ^ seed ^ 238)
    return constant_string(bytes(cipher))


def prototype(
    instructions: list[bytes],
    *,
    captures: tuple[int, ...] = (),
    registers: int = 4,
    metadata: bytes = b"",
    records: int = 0,
    parameters: int = 0,
) -> bytes:
    return (
        uleb(len(instructions) + 100053)
        + b"".join(instructions)
        + uleb(len(captures))
        + b"".join(uleb(value) for value in captures)
        + uleb(registers)
        + struct.pack("<I", records)
        + metadata
        + uleb(parameters)
    )


def image(
    constants: list[bytes], protos: list[bytes], *, typed: bool = False, root: int = 1
) -> bytes:
    return (
        uleb(98111 + len(constants))
        + bytes([167 if typed else 0])
        + b"".join(constants)
        + uleb(27517 + len(protos))
        + b"".join(protos)
        + uleb(root)
    )


def instruction(
    opcode: int,
    second: bytes | None = None,
    third: bytes | None = None,
    fourth: bytes | None = None,
) -> bytes:
    return uleb(opcode) + (second or packed()) + (third or packed()) + (fourth or packed())


def source_for(data: bytes) -> tuple[str, bytes]:

    data += bytes((-len(data)) % 4)
    groups = []
    for offset in range(0, len(data), 4):
        word = int.from_bytes(data[offset : offset + 4], "little")
        chars = bytearray(5)
        for index in range(4, -1, -1):
            word, digit = divmod(word, 85)
            chars[index] = digit + 33
        groups.append(bytes(chars))
    value = b"LPH&" + b"".join(groups)
    source = "return [====[" + value.decode("ascii") + "]====]"
    return source, data


class Ascii85Tests(unittest.TestCase):
    def test_little_endian_words_and_zero_shortcut(self):
        source, raw = source_for(b"\x01\x02\x03\x04\x00\x00\x00\x00")
        self.assertEqual(inspect_source(source).payloads[0].data, raw)
        self.assertEqual(decode_ascii85(b"LPH&z"), bytes(4))
        self.assertEqual(decode_ascii85(b"LPH&!!!!!"), bytes(4))

    def test_arbitrary_fourth_marker_byte(self):
        self.assertEqual(decode_ascii85(b"LPH!!!!!!"), bytes(4))

    def test_invalid_digits_partial_words_and_overflow(self):
        for value in (
            b"LPH&!!!!",
            b"LPH&~~~~~",
            b"LPH&uuuuu",
            b"LPH&!\n!!!",
            b"LPHz!!!!!",
        ):
            with self.subTest(value=value), self.assertRaises(DecodeError):
                decode_ascii85(value)

    def test_expansion_bound_is_checked_before_allocating(self):
        with self.assertRaisesRegex(DecodeError, "max_payload_bytes"):
            decode_ascii85(b"LPH&zz", limits=Limits(max_payload_bytes=4))

    def test_comments_and_unrelated_literals_are_not_payloads(self):
        self.assertFalse(inspect_source('-- "LPH&!!!!!"\nreturn "plain"').detected)
        result = inspect_source('return "LPH&!!!!"')
        self.assertTrue(result.detected)
        self.assertFalse(result.payloads)
        self.assertEqual(result.findings[0].code, "invalid-ascii85")


class PrototypeTests(unittest.TestCase):
    def test_constant_reader_widths_and_signedness(self):
        constants = [
            bytes([0, 7]),
            bytes([17]) + struct.pack("<Ii", 0xFFFFFFFF, -1),
            bytes([47, 13]),
            bytes([53]),
            bytes([54]) + struct.pack("<h", -32768),
            bytes([68]) + struct.pack("<i", -32),
            bytes([69]) + struct.pack("<f", 1.25),
            bytes([126]),
            bytes([184]) + struct.pack("<d", 3.125),
            bytes([185]) + struct.pack("<H", 65535),
            bytes([211]) + struct.pack("<I", 4_000_000_000),
        ]
        parsed = parse_image(image(constants, [prototype([instruction(166)])]), require_end=True)
        self.assertEqual(
            [item.value for item in parsed.constants],
            [7, -1, -13, False, -32768, -32, 1.25, True, 3.125, 65535, 4_000_000_000],
        )

    def test_wide_integers_follow_lua_number_rounding(self):
        constant = bytes([17]) + struct.pack("<Ii", 1, 2**21)
        parsed = parse_image(image([constant], [prototype([instruction(166)])]))
        self.assertEqual(parsed.constants[0].value, float(2**53))

    def test_constants_register_fields_and_metadata_runs(self):
        code = [instruction(15, third=packed(1), fourth=packed(1, 6)), instruction(166)]
        metadata = struct.pack("<IIII", 8, 1, 4, 9)
        data = image(
            [constant_string(b"unique test source")],
            [prototype(code, captures=(7, 7), metadata=metadata, records=2, parameters=1)],
        )
        parsed = parse_image(data, require_end=True)
        fields = parsed.root.fields
        self.assertEqual(fields[4], {1: 15, 2: 166})
        self.assertEqual(fields[2][1], b"unique test source")
        self.assertEqual(fields[1], {1: 4, 2: 9, 3: 9, 4: 9})
        self.assertEqual(fields[5], 1)
        self.assertEqual(fields[3][1], {1: 1, 2: 3})
        self.assertIs(fields[3][1], fields[3][2])

    def test_relative_operands_and_forward_prototype_references(self):
        first = prototype(
            [
                instruction(70, second=packed(1), third=packed(0), fourth=packed(2, 0)),
                instruction(184, third=packed(1, 2)),
            ]
        )
        second = prototype([instruction(166)])
        parsed = parse_image(image([], [first, second]), require_end=True)
        self.assertIs(parsed.root.fields[2][1], parsed.prototypes[1])
        self.assertEqual(parsed.root.fields[7][2], 1)
        self.assertEqual(parsed.root.fields[7][1], 0)

    def test_typed_scalar_decoding_and_raw_reference_cleanup(self):
        pool = [
            typed_string(b"readable changed text"),
            bytes([68]) + struct.pack("<i", -17),
            bytes([53]),
        ]
        code = [
            instruction(15, second=packed(2, 6), third=packed(3, 6), fourth=packed(1, 6)),
            instruction(166),
        ]
        parsed = parse_image(image(pool, [prototype(code)], typed=True), require_end=True)
        self.assertTrue(parsed.typed)
        self.assertEqual(resolve_constants(parsed), 3)
        fields = parsed.root.fields
        self.assertEqual(fields[6][1], 17)
        self.assertIs(fields[11][1], True)
        self.assertEqual(fields[2][1], b"readable changed text")
        for field in (7, 8, 9):
            self.assertNotIn(1, fields[field])
        self.assertEqual(resolve_constants(parsed), 0)

    def test_unencrypted_typed_string(self):
        parsed = parse_image(
            image(
                [constant_string(b"\0plain")],
                [prototype([instruction(166)])],
                typed=True,
            )
        )
        resolve_constants(parsed)
        self.assertEqual(parsed.constants[0].value, b"plain")

    def test_shared_graph_is_json_friendly_and_input_dependent(self):
        graphs = []
        for text in (b"first", b"different"):
            parsed = parse_image(
                image(
                    [constant_string(text)],
                    [prototype([instruction(15, fourth=packed(1, 6))])],
                )
            )
            graphs.append(serialize_image(parsed))
        self.assertNotEqual(graphs[0], graphs[1])
        self.assertEqual(json.loads(json.dumps(graphs[0])), graphs[0])
        self.assertIn("first", json.dumps(graphs[0]))

    def test_truncated_and_out_of_range_tables(self):
        valid = image([], [prototype([instruction(166)])])
        for data in (
            valid[:-1],
            uleb(98111) + b"\0" + uleb(27517),
            image([], [prototype([instruction(70, fourth=packed(2, 0))])]),
        ):
            with self.subTest(data=data), self.assertRaises(DecodeError):
                parse_image(data, require_end=True)

    def test_instruction_and_uleb_bounds(self):
        data = image([], [prototype([instruction(166), instruction(166)])])
        with self.assertRaisesRegex(DecodeError, "instruction count"):
            parse_image(data, limits=Limits(max_instructions=1))
        with self.assertRaisesRegex(DecodeError, "max_uleb_bytes"):
            parse_image(b"\x80" * 9)

    def test_metadata_and_graph_depth_limits(self):
        run = struct.pack("<III", 1, 2, 9)
        with self.assertRaisesRegex(DecodeError, "total metadata entries"):
            parse_image(
                image(
                    [],
                    [
                        prototype(
                            [instruction(166)],
                            captures=(1, 2),
                            registers=1,
                            metadata=run,
                            records=1,
                        )
                    ],
                ),
                limits=Limits(max_metadata_entries=3),
            )
        protos = [prototype([instruction(70, fourth=packed(index + 2, 0))]) for index in range(5)]
        protos.append(prototype([instruction(166)]))
        parsed = parse_image(image([], protos))
        with self.assertRaisesRegex(DecodeError, "max_graph_depth"):
            serialize_image(parsed, limits=Limits(max_graph_depth=4))


class EnvelopeTests(unittest.TestCase):
    @staticmethod
    def nested_image() -> bytes:

        protos = []
        for index in range(12):
            code = [instruction(146, packed(0, 3), packed(0, 3), packed(0, 3))] * (48 + index * 3)
            metadata = struct.pack("<IIII", 8, 1, 4, 9)
            protos.append(
                prototype(
                    code,
                    captures=tuple(range(index % 4)),
                    registers=5 + index,
                    metadata=metadata,
                    records=2,
                    parameters=index % 3,
                )
            )
        return image(
            [
                typed_string(b"payload from this input"),
                bytes([68]) + struct.pack("<i", -17),
                bytes([53]),
            ],
            protos,
            typed=True,
            root=7,
        )

    def test_dynamic_key_recovery_and_full_parse_validation(self):
        plain = self.nested_image()
        key = bytes([39, 89, 7, 204, 51, 72, 131, 93])
        cipher = bytes(ch ^ key[index % 8] for index, ch in enumerate(plain))
        actual, parsed = recover_xor_key(cipher)
        self.assertEqual(actual, key)
        resolve_constants(parsed)
        self.assertEqual(parsed.constants[0].value, b"payload from this input")

    def test_source_envelope_offset_and_length_xor_are_derived(self):
        plain = self.nested_image()
        key = bytes([17, 129, 83, 22, 77, 59, 205, 94])
        cipher = bytes(ch ^ key[index % 8] for index, ch in enumerate(plain))
        length_xor = 0x1098AB32
        first = image(
            [bytes([211]) + struct.pack("<I", length_xor)],
            [prototype([instruction(166)])],
        )
        prefix = bytes([97, 34, 11, 60, 128, 19, 5])
        data = first + prefix + struct.pack("<I", len(cipher) ^ length_xor) + cipher + b"\0\0"
        source, _ = source_for(data)
        result = unpack_source(source)
        self.assertEqual(result.metadata["envelope"]["offset"], len(first) + len(prefix) + 4)
        self.assertEqual(result.metadata["envelope"]["length_xor"], length_xor)
        self.assertEqual(result.metadata["envelope"]["key"], list(key))
        self.assertEqual(result.metadata["strings"], ["payload from this input"])
        self.assertIsNotNone(result.stage1_graph)
        self.assertIsNotNone(result.prototype_graph)
        self.assertFalse(result.reconstructed)

    def test_unknown_version_is_explicit_partial_data(self):
        source, _ = source_for(b"arbitrary unfamiliar payload data")
        result = unpack_source(source)
        self.assertEqual(result.status, "partial")
        self.assertIsNone(result.prototype_graph)
        self.assertTrue(any("unsupported" in warning for warning in result.warnings))

    def test_search_budget_and_source_limits(self):
        with self.assertRaises(DecodeError):
            recover_xor_key(bytes(range(256)), limits=Limits(max_key_candidates=1))
        with self.assertRaisesRegex(DecodeError, "max_source_chars"):
            inspect_source('return "LPH&!!!!!"', limits=Limits(max_source_chars=4))


if __name__ == "__main__":
    unittest.main()
