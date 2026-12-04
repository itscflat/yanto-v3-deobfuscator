from __future__ import annotations

import itertools
import math
import struct
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Any, Mapping

from .lexical import Limits as LexicalLimits
from .lexical import iter_literals


@dataclass(frozen=True)
class Limits:
    max_source_chars: int = 16 * 1024 * 1024
    max_payload_bytes: int = 16 * 1024 * 1024
    max_constants: int = 20_000
    max_prototypes: int = 2_000
    max_instructions: int = 200_000
    max_total_instructions: int = 1_000_000
    max_string_bytes: int = 8 * 1024 * 1024
    max_metadata_entries: int = 1_000_000
    max_uleb_bytes: int = 8
    max_probe_bytes: int = 4_096
    max_envelope_candidates: int = 32
    max_envelope_work: int = 2_000_000
    max_key_candidates: int = 65_536
    max_key_work: int = 100_000_000
    max_key_constants: int = 4_000
    max_graph_depth: int = 128


class DecodeError(ValueError):
    pass


@dataclass
class Finding:
    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Payload:
    data: bytes
    kind: str = "ascii85-data"
    offset: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Inspection:
    detected: bool = False
    family: str = "luraph"
    profile: str | None = None
    findings: list[Finding] = field(default_factory=list)
    payloads: list[Payload] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class UnpackResult(Inspection):
    source: str | None = None
    status: str = "partial"
    reconstructed: bool = False
    prototype_graph: dict[str, Any] | None = None
    stage1_graph: dict[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Prototype:
    fields: dict[int, Any]


@dataclass
class Constant:
    value: Any
    kind: str
    references: list[tuple[Prototype, int, int]] = field(default_factory=list)


@dataclass
class Image:
    constants: list[Constant]
    prototypes: list[Prototype]
    root_index: int
    typed: bool
    consumed: int
    total_instructions: int
    profile: str = "lph-4uleb-v1"

    @property
    def root(self) -> Prototype:
        return self.prototypes[self.root_index - 1]


def _limits(limits: Limits | Mapping[str, Any] | None, **overrides: Any) -> Limits:
    if limits is None:
        result = Limits()
    elif isinstance(limits, Limits):
        result = limits
    elif isinstance(limits, Mapping):
        result = Limits(**limits)
    else:
        raise TypeError("limits must be Limits, a mapping, or None")
    updates = {name: value for name, value in overrides.items() if value is not None}
    if updates:
        result = replace(result, **updates)
    if any(value <= 0 for value in result.__dict__.values()):
        raise ValueError("All resource limits must be positive")
    return result


def decode_ascii85(value: bytes | str, *, limits: Limits | None = None) -> bytes:

    bound = _limits(limits)
    data = value.encode("ascii") if isinstance(value, str) else value
    if not isinstance(data, bytes) or not data.startswith(b"LPH") or len(data) < 4:
        raise DecodeError("Missing LPH ASCII85 marker")

    digits = len(data) + data.count(b"z") * 4 - 4
    if digits % 5:
        raise DecodeError("LPH ASCII85 data is not a whole number of words")
    size = digits // 5 * 4
    if size > bound.max_payload_bytes:
        raise DecodeError("Decoded ASCII85 payload exceeds max_payload_bytes")
    output = bytearray()
    group: list[int] = []
    marker_remaining = 4
    for ch in data:
        if ch == 122:
            incoming = (33,) * 5
        else:
            incoming = (ch,)
        for digit in incoming:
            if marker_remaining:
                marker_remaining -= 1
                continue
            if not 33 <= digit <= 117:
                raise DecodeError("Invalid LPH ASCII85 digit")
            group.append(digit - 33)
            if len(group) == 5:
                word = 0
                for item in group:
                    word = word * 85 + item
                if word > 0xFFFFFFFF:
                    raise DecodeError("LPH ASCII85 word overflows uint32")
                output.extend(word.to_bytes(4, "little"))
                group.clear()
    return bytes(output)


class _Reader:
    def __init__(
        self,
        data: bytes,
        limits: Limits,
        key: bytes | None = None,
        work: list[int] | None = None,
    ):
        self.data, self.limits, self.key, self.pos = data, limits, key, 0
        self.work = work

    def read(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise DecodeError("Truncated binary payload")
        if self.work is not None:
            self.work[0] += count
            if self.work[0] > self.limits.max_key_work:
                raise DecodeError("XOR candidate search exceeded max_key_work")
        start = self.pos
        self.pos += count
        value = self.data[start : self.pos]
        if self.key:
            key = self.key
            value = bytes(ch ^ key[(start + i) % len(key)] for i, ch in enumerate(value))
        return value

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise DecodeError("Truncated binary payload")
        if self.work is not None:
            self.work[0] += 1
            if self.work[0] > self.limits.max_key_work:
                raise DecodeError("XOR candidate search exceeded max_key_work")
        pos = self.pos
        self.pos += 1
        return self.data[pos] ^ self.key[pos % len(self.key)] if self.key else self.data[pos]

    def skip(self, count: int) -> None:
        if count < 0 or self.pos + count > len(self.data):
            raise DecodeError("Truncated binary payload")
        self.pos += count
        if self.work is not None:
            self.work[0] += 1
            if self.work[0] > self.limits.max_key_work:
                raise DecodeError("XOR candidate search exceeded max_key_work")

    def uleb(self) -> int:
        value = 0
        for i in range(self.limits.max_uleb_bytes):
            ch = self.byte()
            value |= (ch & 127) << (7 * i)
            if ch < 128:
                if value > 2**53 - 1:
                    raise DecodeError("ULEB integer exceeds exact Lua number range")
                return value
        raise DecodeError("ULEB integer exceeds max_uleb_bytes")

    def number(self, fmt: str) -> Any:
        return struct.unpack("<" + fmt, self.read(struct.calcsize(fmt)))[0]


def _count(value: int, maximum: int, label: str, *, allow_zero: bool = True) -> int:
    if value < (0 if allow_zero else 1) or value > maximum:
        raise DecodeError(f"Invalid or oversized {label}: {value}")
    return value


def _constant(reader: _Reader) -> Constant:
    tag = reader.byte()
    if tag <= 16:
        value = reader.byte()
    elif tag <= 46:
        low, high = reader.number("I"), reader.number("i")
        value = high * 2**32 + low
        if abs(value) > 2**53:
            value = float(value)
    elif tag == 47:
        value = -reader.byte()
    elif tag <= 53:
        return Constant(False, "boolean")
    elif tag <= 67:
        value = reader.number("h")
    elif tag == 68:
        value = reader.number("i")
    elif tag <= 125:
        value = reader.number("f")
    elif tag <= 174:
        return Constant(True, "boolean")
    elif tag <= 183:
        count = _count(reader.uleb(), reader.limits.max_string_bytes, "constant string length")
        return Constant(reader.read(count), "string")
    elif tag == 184:
        value = reader.number("d")
    elif tag <= 210:
        value = reader.number("H")
    else:
        value = reader.number("I")
    return Constant(value, "number")


def _pool(reader: _Reader) -> tuple[list[Constant], bool]:
    count = _count(reader.uleb() - 98111, reader.limits.max_constants, "constant count")
    typed = reader.byte()
    return [_constant(reader) for _ in range(count)], bool(typed)


def parse_image(
    data: bytes,
    *,
    limits: Limits | None = None,
    require_end: bool = False,
    _work: list[int] | None = None,
) -> Image:

    bound = _limits(limits)
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if len(data) > bound.max_payload_bytes:
        raise DecodeError("Binary payload exceeds max_payload_bytes")
    reader = _Reader(data, bound, work=_work)
    constants, typed = _pool(reader)
    count = _count(reader.uleb() - 27517, bound.max_prototypes, "prototype count", allow_zero=False)
    prototypes: list[Prototype] = []
    links: list[tuple[dict[int, Any], int, int]] = []
    capture_descriptors: dict[int, dict[int, int]] = {}
    total = 0
    metadata_entries = 0
    for _ in range(count):
        size = _count(
            reader.uleb() - 100053,
            bound.max_instructions,
            "instruction count",
            allow_zero=False,
        )
        total += size
        _count(total, bound.max_total_instructions, "total instruction count")
        fields: dict[int, Any] = {9: {}, 11: {}, 7: {}, 8: {}, 6: {}, 2: {}, 4: {}}
        proto = Prototype(fields)
        prototypes.append(proto)
        for pc in range(1, size + 1):
            opcode = reader.uleb()

            fields[4][pc] = opcode
            for register_field, constant_field in ((8, 6), (7, 11), (9, 2)):
                packed = reader.uleb()
                value, tag = divmod(packed, 8)
                fields[register_field][pc] = value
                if tag == 2:
                    fields[register_field][pc] = pc - value
                elif tag == 7:
                    fields[register_field][pc] = pc + value
                elif tag == 6:
                    if not 1 <= value <= len(constants):
                        raise DecodeError("Constant index outside pool")
                    item = constants[value - 1]
                    if typed:
                        item.references.append((proto, pc, constant_field))
                    else:
                        fields[constant_field][pc] = item.value
                elif tag == 0:
                    links.append((fields[constant_field], pc, value))
                elif tag != 5:
                    pass
        capture_count = _count(reader.uleb(), bound.max_metadata_entries, "capture count")
        metadata_entries += capture_count
        _count(metadata_entries, bound.max_metadata_entries, "total metadata entries")
        fields[3] = {}
        for index in range(1, capture_count + 1):
            packed = reader.uleb()
            fields[3][index] = capture_descriptors.setdefault(
                packed, {1: packed // 4, 2: packed % 4}
            )
        fields[10] = _count(reader.uleb(), bound.max_metadata_entries, "register count")
        metadata_count = _count(
            reader.number("I"), bound.max_metadata_entries, "metadata record count"
        )
        metadata: dict[int, int] = {}
        cursor = 1
        for _ in range(metadata_count):
            value = reader.number("I")
            if value % 2 == 0:
                metadata_entries += 1
                _count(
                    metadata_entries,
                    bound.max_metadata_entries,
                    "total metadata entries",
                )
                metadata[cursor] = value // 2
                cursor += 1
            else:
                end, repeated = reader.number("I"), reader.number("I")
                if end < cursor or end > bound.max_metadata_entries:
                    raise DecodeError("Invalid metadata run")
                metadata_entries += end - cursor + 1
                _count(
                    metadata_entries,
                    bound.max_metadata_entries,
                    "total metadata entries",
                )
                for index in range(cursor, end + 1):
                    metadata[index] = repeated
                cursor = end + 1
        fields[1] = metadata
        fields[5] = _count(reader.uleb(), bound.max_metadata_entries, "parameter metadata")
    for destination, pc, index in links:
        if not 1 <= index <= len(prototypes):
            raise DecodeError("Prototype reference outside table")
        destination[pc] = prototypes[index - 1]
    root_index = reader.uleb()
    if not 1 <= root_index <= len(prototypes):
        raise DecodeError("Root prototype outside table")
    if require_end and reader.pos != len(data):
        raise DecodeError("Unexpected bytes after binary image")
    return Image(constants, prototypes, root_index, typed, reader.pos, total)


def resolve_constants(
    image: Image, *, multiplier: int = 33, addend: int = 197, character_xor: int = 238
) -> int:

    if not image.typed:
        return 0
    if not all(
        isinstance(value, int) and 0 <= value <= 255
        for value in (multiplier, addend, character_xor)
    ):
        raise ValueError("Typed string decoder parameters must be unsigned bytes")
    raw_fields = {2: 9, 6: 8, 11: 7}
    for item in image.constants:
        if item.kind == "boolean":
            value = not item.value
        elif item.kind == "number":
            value = -item.value
        elif item.kind == "string":
            cipher = item.value
            if not cipher:
                raise DecodeError("Empty typed string wrapper")
            if cipher[0] == 0:
                value = cipher[1:]
            else:
                if len(cipher) < 2:
                    raise DecodeError("Truncated typed string wrapper")
                seed = cipher[1]
                output = bytearray()
                for ch in cipher[2:]:
                    seed = (multiplier * seed + addend) % 256
                    output.append(ch ^ seed ^ character_xor)
                value = bytes(output)
        else:
            raise DecodeError("Unsupported typed constant kind")
        item.value = value
        for prototype, pc, constant_field in item.references:
            prototype.fields[constant_field][pc] = value
            prototype.fields[raw_fields[constant_field]].pop(pc, None)
    image.typed = False
    return len(image.constants)


def serialize_image(image: Image, *, limits: Limits | None = None) -> dict[str, Any]:

    seen: dict[int, int] = {}
    bound = _limits(limits)

    def encode(value: Any, depth: int = 0) -> Any:
        if depth > bound.max_graph_depth:
            raise DecodeError("Prototype graph exceeds max_graph_depth")
        if isinstance(value, Prototype):
            return encode(value.fields, depth)
        if isinstance(value, dict):
            identity = id(value)
            if identity in seen:
                return {"$ref": seen[identity]}
            number = len(seen)
            seen[identity] = number
            return {
                "$id": number,
                "entries": [[encode(k, depth + 1), encode(v, depth + 1)] for k, v in value.items()],
            }
        if isinstance(value, bytes):
            return value.decode("latin1")
        if isinstance(value, float) and not math.isfinite(value):
            return {"$number": "nan" if math.isnan(value) else "-inf" if value < 0 else "inf"}
        return value

    return encode(image.root)


def _header_candidate(
    cipher: bytes, key: bytes, limits: Limits, work: list[int]
) -> tuple[int, int]:
    reader = _Reader(cipher, limits, key, work)
    count = _count(
        reader.uleb() - 98111,
        min(limits.max_constants, limits.max_key_constants),
        "constant count",
    )
    if reader.byte() == 0:
        raise DecodeError("Encrypted nested profile requires typed pool")

    for _ in range(count):
        tag = reader.byte()
        if tag <= 16 or tag == 47:
            width = 1
        elif tag <= 46 or tag == 184:
            width = 8
        elif tag <= 53 or 126 <= tag <= 174:
            width = 0
        elif tag <= 67 or 185 <= tag <= 210:
            width = 2
        elif 175 <= tag <= 183:
            width = _count(reader.uleb(), limits.max_string_bytes, "constant string length")
        else:
            width = 4
        reader.skip(width)
    prototypes = _count(
        reader.uleb() - 27517,
        limits.max_prototypes,
        "prototype count",
        allow_zero=False,
    )
    _count(
        reader.uleb() - 100053,
        limits.max_instructions,
        "instruction count",
        allow_zero=False,
    )
    return prototypes, reader.pos


def recover_xor_key(
    cipher: bytes, *, limits: Limits | None = None, _work: list[int] | None = None
) -> tuple[bytes, Image]:

    bound = _limits(limits)
    if len(cipher) < 32 or len(cipher) > bound.max_payload_bytes:
        raise DecodeError("Invalid encrypted payload size")
    modes = [Counter(cipher[index::8]).most_common(1)[0][0] for index in range(8)]
    choices = [tuple(mode ^ value for value in range(4)) for mode in modes]
    work, found = _work if _work is not None else [0], []
    for tested, candidate in enumerate(itertools.product(*choices), 1):
        if tested > bound.max_key_candidates:
            raise DecodeError("XOR search exceeded max_key_candidates")
        key = bytes(candidate)
        try:
            _header_candidate(cipher, key, bound, work)
        except DecodeError as error:
            if work[0] > bound.max_key_work:
                raise error
            continue
        work[0] += len(cipher)
        if work[0] > bound.max_key_work:
            raise DecodeError("XOR candidate search exceeded max_key_work")
        decoded = bytes(ch ^ key[index % 8] for index, ch in enumerate(cipher))
        try:
            image = parse_image(decoded, limits=bound, require_end=True, _work=work)
        except DecodeError as error:
            if work[0] > bound.max_key_work:
                raise error
            continue
        found.append((key, image))
        if len(found) > 1:
            raise DecodeError("Ambiguous XOR envelope keys")
    if len(found) != 1:
        raise DecodeError("No supported eight-byte XOR envelope key found")
    return found[0]


def _envelope_candidates(data: bytes, first: Image, limits: Limits) -> list[tuple[int, int, int]]:
    numbers = {
        int(item.value) & 0xFFFFFFFF
        for item in first.constants
        if item.kind == "number"
        and isinstance(item.value, (int, float))
        and math.isfinite(item.value)
        and int(item.value) == item.value
        and -0x80000000 <= item.value <= 0xFFFFFFFF
    }
    candidates = set()
    work = 0
    end = min(len(data) - 4, first.consumed + limits.max_probe_bytes)
    for position in range(first.consumed, end + 1):
        word = int.from_bytes(data[position : position + 4], "little")
        for number in numbers:
            work += 1
            if work > limits.max_envelope_work:
                raise DecodeError("Envelope search exceeded max_envelope_work")
            length = word ^ number
            trailing = len(data) - position - 4 - length
            if length >= 32 and 0 <= trailing <= 16:
                candidates.add((position + 4, length, number))
                if len(candidates) > limits.max_envelope_candidates:
                    raise DecodeError("Too many possible encrypted envelopes")
    return sorted(candidates)


def inspect_source(
    source: str,
    *,
    limits: Limits | Mapping[str, Any] | None = None,
    max_payload_bytes: int | None = None,
) -> Inspection:
    bound = _limits(limits, max_payload_bytes=max_payload_bytes)
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    if len(source) > bound.max_source_chars:
        raise DecodeError("Source exceeds max_source_chars")
    result = Inspection()
    lexical_limits = LexicalLimits(
        max_source_chars=bound.max_source_chars,
        max_literal_bytes=bound.max_payload_bytes * 2,
    )
    for token in iter_literals(source, limits=lexical_limits):
        value = token.value
        if not isinstance(value, bytes) or not value.startswith(b"LPH"):
            continue
        result.detected = True
        try:
            decoded = decode_ascii85(value, limits=bound)
        except (DecodeError, UnicodeError) as error:
            result.findings.append(Finding("invalid-ascii85", str(error), {"offset": token.start}))
            continue
        result.payloads.append(
            Payload(
                decoded,
                offset=token.start,
                metadata={"marker": value[:4].decode("ascii", errors="replace")},
            )
        )
        result.findings.append(
            Finding(
                "lph-ascii85",
                "Decoded little-endian LPH ASCII85 words.",
                {"offset": token.start, "bytes": len(decoded)},
            )
        )
    if result.detected:
        result.profile = "lph-ascii85"
    return result


def unpack_source(
    source: str,
    *,
    limits: Limits | Mapping[str, Any] | None = None,
    max_payload_bytes: int | None = None,
) -> UnpackResult:
    bound = _limits(limits, max_payload_bytes=max_payload_bytes)
    inspected = inspect_source(source, limits=bound)
    result = UnpackResult(**inspected.__dict__)
    if not result.detected:
        result.status = "unrecognized"
        return result
    for payload in list(result.payloads):
        try:
            first = parse_image(payload.data, limits=bound)
        except DecodeError as error:
            result.warnings.append(
                "LPH data extracted, but its binary profile is unsupported: " + str(error)
            )
            continue
        image = first
        result.stage1_graph = serialize_image(first, limits=bound)
        result.profile = first.profile
        result.metadata["first_stage"] = {
            "constants": len(first.constants),
            "prototypes": len(first.prototypes),
            "instructions": first.total_instructions,
            "consumed": first.consumed,
            "trailing_bytes": len(payload.data) - first.consumed,
        }
        if first.consumed != len(payload.data):
            try:
                candidates = _envelope_candidates(payload.data, first, bound)
            except DecodeError as error:
                candidates = []
                result.warnings.append(str(error))
            matches = []
            key_work = [0]
            for offset, length, length_xor in candidates:
                try:
                    key, nested = recover_xor_key(
                        payload.data[offset : offset + length],
                        limits=bound,
                        _work=key_work,
                    )
                except DecodeError:
                    continue
                matches.append((offset, length, length_xor, key, nested))
            if len(matches) == 1:
                offset, length, length_xor, key, image = matches[0]
                decoded = bytes(
                    ch ^ key[i % 8] for i, ch in enumerate(payload.data[offset : offset + length])
                )
                result.payloads.append(
                    Payload(
                        decoded,
                        "xor-envelope",
                        offset,
                        {"key": list(key), "length_xor": length_xor},
                    )
                )
                result.metadata["envelope"] = {
                    "offset": offset,
                    "length": length,
                    "length_xor": length_xor,
                    "key": list(key),
                }
            else:
                result.warnings.append(
                    "Parsed the first-stage prototype table; nested envelope is unsupported or ambiguous."
                )
        resolved = resolve_constants(image)
        result.prototype_graph = serialize_image(image, limits=bound)
        result.metadata["image"] = {
            "constants": len(image.constants),
            "prototypes": len(image.prototypes),
            "instructions": image.total_instructions,
            "typed_constants_resolved": resolved,
            "root_index": image.root_index,
            "consumed": image.consumed,
        }
        result.metadata["strings"] = [
            item.value.decode("latin1") for item in image.constants if isinstance(item.value, bytes)
        ]
        result.findings.append(
            Finding(
                "prototype-table",
                "Recovered validated prototype and constant tables without executing bytecode.",
                result.metadata["image"],
            )
        )
        break
    if result.prototype_graph is not None:
        result.status = "extracted"
        result.warnings.append(
            "Prototype data was recovered; a matching opcode/source backend is required for readable Luau."
        )
    return result


inspect = inspect_source
unpack = unpack_source

__all__ = [
    "Limits",
    "DecodeError",
    "Finding",
    "Payload",
    "Inspection",
    "UnpackResult",
    "Prototype",
    "Constant",
    "Image",
    "decode_ascii85",
    "parse_image",
    "resolve_constants",
    "serialize_image",
    "recover_xor_key",
    "inspect_source",
    "unpack_source",
    "inspect",
    "unpack",
]
