from __future__ import annotations

import math
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Iterator

KEYWORDS = frozenset(
    "and break do else elseif end false for function if in local nil not or repeat return then true until while continue type export".split()
)
TRIVIA = frozenset({"whitespace", "comment", "eof"})


@dataclass(frozen=True)
class Limits:
    max_source_chars: int = 4_000_000
    max_tokens: int = 500_000
    max_literal_bytes: int = 1_000_000
    max_nesting: int = 64
    max_expression_tokens: int = 512
    max_fold_steps: int = 1_000_000


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    start: int
    end: int
    line: int
    column: int
    value: object = None


class LexError(ValueError):
    def __init__(self, message: str, offset: int = 0):
        self.offset = offset
        super().__init__(f"{message} at character {offset}")


LexerError = LexError


@dataclass(frozen=True)
class Change:
    start: int
    end: int
    before: str
    after: str
    reason: str
    pass_number: int = 1


@dataclass
class RewriteResult:
    source: str
    changes: list[Change] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


_LONG_OPEN = re.compile(r"\[(=*)\[")
_NUMBER = re.compile(
    r"(?:0[xX](?:[0-9a-fA-F_]+(?:\.(?!\.)[0-9a-fA-F_]*)?|\.[0-9a-fA-F_]+)(?:[pP][+-]?[0-9_]+)?"
    r"|0[bB][01_]+|(?:[0-9][0-9_]*(?:\.(?!\.)[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9_]+)?)"
)
_SYMBOLS = (
    "...",
    "..=",
    "//=",
    "::",
    "->",
    "==",
    "~=",
    "<=",
    ">=",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "^=",
    "..",
    "//",
)
_ESCAPE = {
    "a": 7,
    "b": 8,
    "f": 12,
    "n": 10,
    "r": 13,
    "t": 9,
    "v": 11,
    "\\": 92,
    '"': 34,
    "'": 39,
}
_SPACE = " \t\v\f\r\n"
_UNICODE_ESCAPE = re.compile(r"u\{([0-9a-fA-F]{1,8})\}")


def _quoted(source: str, start: int, max_bytes: int) -> tuple[int, bytes]:
    quote, i, output = source[start], start + 1, bytearray()
    while i < len(source):
        character = source[i]
        if character == quote:
            return i + 1, bytes(output)
        if character in "\r\n":
            raise LexError("Unescaped newline in quoted string", i)
        if character != "\\":
            try:
                output.extend(character.encode("utf-8", errors="surrogateescape"))
            except UnicodeEncodeError as error:
                raise LexError("Invalid Unicode source character", i) from error
            i += 1
        else:
            i += 1
            if i >= len(source):
                raise LexError("Unterminated escape", i)
            escape = source[i]
            if escape in _ESCAPE:
                output.append(_ESCAPE[escape])
                i += 1
            elif escape in "\r\n":
                output.append(10)
                i += 2 if escape == "\r" and source[i : i + 2] == "\r\n" else 1
            elif escape == "z":
                i += 1
                while i < len(source) and source[i] in _SPACE:
                    i += 1
            elif escape == "x":
                digits = source[i + 1 : i + 3]
                if len(digits) != 2 or re.fullmatch(r"[0-9a-fA-F]{2}", digits) is None:
                    raise LexError("Hex escape requires two digits", i)
                output.append(int(digits, 16))
                i += 3
            elif escape == "u":
                match = _UNICODE_ESCAPE.match(source, i)
                if not match:
                    raise LexError("Malformed Unicode escape", i)
                codepoint = int(match.group(1), 16)
                if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                    raise LexError("Unicode escape out of range", i)
                output.extend(chr(codepoint).encode("utf-8"))
                i = match.end()
            elif escape.isascii() and escape.isdigit():
                end = i
                while (
                    end < min(i + 3, len(source))
                    and source[end].isascii()
                    and source[end].isdigit()
                ):
                    end += 1
                number = int(source[i:end])
                if number > 255:
                    raise LexError("Decimal byte escape out of range", i)
                output.append(number)
                i = end
            else:
                output.extend(escape.encode("utf-8", errors="surrogateescape"))
                i += 1
        if len(output) > max_bytes:
            raise LexError("Decoded string exceeds literal limit", start)
    raise LexError("Unterminated quoted string", start)


def _long(source: str, start: int, max_bytes: int, decode: bool = True) -> tuple[int, bytes | None]:
    opening = _LONG_OPEN.match(source, start)
    if not opening:
        raise LexError("Expected long string delimiter", start)
    closing = "]" + opening.group(1) + "]"
    end = source.find(closing, opening.end())
    if end < 0:
        raise LexError("Unterminated long string/comment", start)
    value = None
    if decode:
        body = source[opening.end() : end]
        if body.startswith("\r\n"):
            body = body[2:]
        elif body.startswith(("\n", "\r")):
            body = body[1:]
        value = (
            body.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8", errors="surrogateescape")
        )
        if len(value) > max_bytes:
            raise LexError("Decoded string exceeds literal limit", start)
    return end + len(closing), value


def decode_string_literal(text: str, *, max_bytes: int = 1_000_000) -> bytes:
    if not text:
        raise LexError("Expected string literal")
    if text[0] in "\"'":
        end, value = _quoted(text, 0, max_bytes)
    elif _LONG_OPEN.match(text):
        end, value = _long(text, 0, max_bytes)
    else:
        raise LexError("Expected quoted or long string literal")
    if end != len(text):
        raise LexError("Trailing text after string literal", end)
    assert isinstance(value, bytes)
    return value


def encode_string_literal(value: bytes) -> str:

    try:
        decoded = value.decode("utf-8")
    except UnicodeDecodeError:
        decoded = None
    output = ['"']
    units = decoded if decoded is not None else value
    for unit in units:
        character = unit if isinstance(unit, str) else chr(unit)
        if character in {'"', "\\"}:
            output.append("\\" + character)
        elif character in {"\n", "\r", "\t"}:
            output.append({"\n": "\\n", "\r": "\\r", "\t": "\\t"}[character])
        elif (decoded is not None and character.isprintable()) or (
            decoded is None and 32 <= ord(character) <= 126
        ):
            output.append(character)
        else:
            data = character.encode("utf-8") if decoded is not None else bytes([ord(character)])
            output.extend(f"\\{byte:03d}" for byte in data)
    output.append('"')
    return "".join(output)


quote_bytes = encode_string_literal


def decode_number_literal(text: str) -> int | float | None:
    clean = text.replace("_", "")
    if len(clean) > 512:
        return None
    try:
        if clean.lower().startswith("0b"):
            value = float(int(clean[2:], 2))
        elif clean.lower().startswith("0x"):
            value = float.fromhex(clean)
        else:
            value = float(clean)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(value):
        return None
    return int(value) if value.is_integer() and value != 0 else value


class _Scanner:
    def __init__(self, source: str, limits: Limits):
        self.source, self.limits = source, limits

    def comment_end(self, start: int) -> int:
        if _LONG_OPEN.match(self.source, start + 2):
            return _long(self.source, start + 2, self.limits.max_literal_bytes, False)[0]
        end = start + 2
        while end < len(self.source) and self.source[end] not in "\r\n":
            end += 1
        return end

    def template_end(self, start: int, depth: int = 0) -> int:
        if depth >= self.limits.max_nesting:
            raise LexError("Template nesting limit", start)
        source, i = self.source, start + 1
        while i < len(source):
            if source[i] == "\\":
                i += 2
            elif source[i] == "`":
                return i + 1
            elif source[i] == "{":
                i = self.interpolation_end(i, depth + 1)
            else:
                i += 1
        raise LexError("Unterminated interpolated string", start)

    def interpolation_end(self, start: int, depth: int) -> int:
        source, i, braces = self.source, start + 1, 1
        while i < len(source):
            if source.startswith("--", i):
                i = self.comment_end(i)
            elif source[i] in "\"'":
                i = _quoted(source, i, self.limits.max_literal_bytes)[0]
            elif _LONG_OPEN.match(source, i):
                i = _long(source, i, self.limits.max_literal_bytes, False)[0]
            elif source[i] == "`":
                i = self.template_end(i, depth)
            elif source[i] == "{":
                braces += 1
                if braces + depth > self.limits.max_nesting:
                    raise LexError("Template nesting limit", i)
                i += 1
            elif source[i] == "}":
                braces -= 1
                i += 1
                if not braces:
                    return i
            else:
                i += 1
        raise LexError("Unterminated interpolation", start)


def tokenize(source: str, *, limits: Limits = Limits()) -> list[Token]:
    if len(source) > limits.max_source_chars:
        raise LexError("Source exceeds size limit")
    scanner, tokens = _Scanner(source, limits), []
    position, line, column = 0, 1, 1
    while position < len(source):
        start, token_line, token_column, value = position, line, column, None
        character = source[position]
        if character in _SPACE:
            position += 1
            while position < len(source) and source[position] in _SPACE:
                position += 1
            kind = "whitespace"
        elif source.startswith("--", position):
            position = scanner.comment_end(position)
            kind = "comment"
        elif character in "\"'":
            position, value = _quoted(source, position, limits.max_literal_bytes)
            kind = "string"
        elif _LONG_OPEN.match(source, position):
            position, value = _long(source, position, limits.max_literal_bytes)
            kind = "string"
        elif character == "`":
            position = scanner.template_end(position)
            kind = "template"
        elif character.isascii() and (
            character.isdigit()
            or character == "."
            and position + 1 < len(source)
            and source[position + 1].isdigit()
        ):
            match = _NUMBER.match(source, position)
            if not match:
                raise LexError("Malformed number", position)
            position = match.end()
            kind = "number"
            value = decode_number_literal(match.group(0))
        elif character.isascii() and (character.isalpha() or character == "_"):
            position += 1
            while (
                position < len(source)
                and source[position].isascii()
                and (source[position].isalnum() or source[position] == "_")
            ):
                position += 1
            kind = "keyword" if source[start:position] in KEYWORDS else "identifier"
        else:
            symbol = next(
                (item for item in _SYMBOLS if source.startswith(item, position)),
                character,
            )
            position += len(symbol)
            kind = "symbol"
        text = source[start:position]
        tokens.append(Token(kind, text, start, position, token_line, token_column, value))
        if len(tokens) > limits.max_tokens:
            raise LexError("Token count limit", start)
        newlines = list(re.finditer(r"\r\n|\r|\n", text))
        if newlines:
            line += len(newlines)
            column = len(text) - newlines[-1].end() + 1
        else:
            column += len(text)
    tokens.append(Token("eof", "", len(source), len(source), line, column))
    return tokens


lex = tokenize


def iter_literals(source: str, *, limits: Limits = Limits()) -> Iterator[Token]:
    return (
        token for token in tokenize(source, limits=limits) if token.kind in {"string", "number"}
    )


class _NotConstant(Exception):
    pass


class _Budget(Exception):
    pass


@dataclass
class _Constant:
    kind: str
    value: object
    start: int
    end: int
    changed: bool = False


class _Parser:
    PRECEDENCE = {
        "..": (4, 4),
        "+": (5, 6),
        "-": (5, 6),
        "*": (6, 7),
        "/": (6, 7),
        "//": (6, 7),
        "%": (6, 7),
        "^": (8, 8),
    }

    def __init__(
        self,
        tokens: list[Token],
        start: int,
        limits: Limits,
        budget: list[int],
        libraries: set[str],
    ):
        self.tokens, self.position, self.start = tokens, start, start
        self.limits, self.budget, self.libraries = limits, budget, libraries

    def take(self) -> Token:
        self.budget[0] += 1
        if self.budget[0] > self.limits.max_fold_steps:
            raise _Budget
        if self.position - self.start >= self.limits.max_expression_tokens:
            raise _NotConstant
        token = self.tokens[self.position]
        self.position += 1
        return token

    def peek(self) -> str:
        return self.tokens[self.position].text if self.position < len(self.tokens) else ""

    def expect(self, text: str) -> None:
        if self.take().text != text:
            raise _NotConstant

    def expression(self, minimum: int = 0, depth: int = 0) -> _Constant:
        if depth > self.limits.max_nesting:
            raise _NotConstant
        left = self.atom(depth)
        while self.peek() in self.PRECEDENCE:
            operator = self.peek()
            precedence, right_minimum = self.PRECEDENCE[operator]
            if precedence < minimum:
                break
            self.take()
            right = self.expression(right_minimum, depth + 1)
            left = self.binary(operator, left, right)
        return left

    def atom(self, depth: int) -> _Constant:
        token = self.take()
        start = self.position - 1
        if token.kind == "number" and token.value is not None:
            return _Constant("number", token.value, start, self.position)
        if token.kind == "string":
            return _Constant("string", token.value, start, self.position)
        if token.text in {"true", "false", "nil"}:
            return _Constant(
                token.text,
                {"true": True, "false": False, "nil": None}[token.text],
                start,
                self.position,
            )
        if token.text in {"-", "#", "not"}:
            operand = self.expression(7, depth + 1)
            if token.text == "-" and operand.kind == "number":
                value = -float(operand.value)
                kind = "number"
            elif token.text == "#" and operand.kind == "string":
                value = len(operand.value)
                kind = "number"
            elif token.text == "not":
                value = operand.value is False or operand.value is None
                kind = "true" if value else "false"
            else:
                raise _NotConstant
            return _Constant(kind, value, start, self.position, True)
        if token.text == "(":
            value = self.expression(0, depth + 1)
            self.expect(")")
            return _Constant(value.kind, value.value, start, self.position, True)
        if token.text == "{":
            values = []
            while self.peek() != "}":
                values.append(self.expression(0, depth + 1))
                if self.peek() not in {",", ";"}:
                    break
                self.take()
            self.expect("}")
            return _Constant("array", values, start, self.position)
        if token.kind == "identifier" and token.text in self.libraries:
            library = token.text
            self.expect(".")
            method = self.take().text
            self.expect("(")
            arguments = []
            while self.peek() != ")":
                arguments.append(self.expression(0, depth + 1))
                if self.peek() != ",":
                    break
                self.take()
            self.expect(")")
            if library == "string" and method == "char":
                values = [self.integer(argument) for argument in arguments]
                if not all(0 <= value <= 255 for value in values):
                    raise _NotConstant
                result = bytes(values)
            elif (
                library == "table"
                and method == "concat"
                and 1 <= len(arguments) <= 4
                and arguments[0].kind == "array"
            ):
                values = arguments[0].value
                separator = (
                    arguments[1].value
                    if len(arguments) > 1 and arguments[1].kind == "string"
                    else b""
                )
                if len(arguments) > 1 and arguments[1].kind != "string":
                    raise _NotConstant
                first = self.integer(arguments[2]) if len(arguments) > 2 else 1
                last = self.integer(arguments[3]) if len(arguments) > 3 else len(values)
                if first > last:
                    result = b""
                elif (
                    first < 1
                    or last > len(values)
                    or not all(value.kind == "string" for value in values[first - 1 : last])
                ):
                    raise _NotConstant
                else:
                    selected = values[first - 1 : last]
                    size = sum(len(value.value) for value in selected) + len(separator) * max(
                        0, len(selected) - 1
                    )
                    if size > self.limits.max_literal_bytes:
                        raise _NotConstant
                    result = separator.join(value.value for value in selected)
            else:
                raise _NotConstant
            if len(result) > self.limits.max_literal_bytes:
                raise _NotConstant
            return _Constant("string", result, start, self.position, True)
        raise _NotConstant

    @staticmethod
    def integer(constant: _Constant) -> int:
        if (
            constant.kind != "number"
            or not math.isfinite(float(constant.value))
            or not float(constant.value).is_integer()
        ):
            raise _NotConstant
        return int(constant.value)

    def binary(self, operator: str, left: _Constant, right: _Constant) -> _Constant:
        if operator == ".." and left.kind == right.kind == "string":
            if len(left.value) + len(right.value) > self.limits.max_literal_bytes:
                raise _NotConstant
            return _Constant("string", left.value + right.value, left.start, right.end, True)
        if left.kind != "number" or right.kind != "number" or operator == "..":
            raise _NotConstant
        a, b = float(left.value), float(right.value)
        try:
            if operator == "+":
                result = a + b
            elif operator == "-":
                result = a - b
            elif operator == "*":
                result = a * b
            elif operator == "/":
                result = a / b
            elif operator == "//":
                result = math.floor(a / b)
            elif operator == "%":
                result = a - math.floor(a / b) * b
            elif operator == "^":
                if abs(b) > 1024:
                    raise _NotConstant
                result = math.pow(a, b)
            else:
                raise _NotConstant
        except (ArithmeticError, ValueError):
            raise _NotConstant from None
        if not math.isfinite(float(result)):
            raise _NotConstant
        return _Constant("number", result, left.start, right.end, True)


def _number_text(value: int | float) -> str:
    number = float(value)
    if number == 0 and math.copysign(1, number) < 0:
        return "-0.0"
    if number.is_integer() and abs(number) <= 2**53:
        return str(int(number))
    return format(number, ".17g")


def _render(constant: _Constant) -> str:
    if constant.kind == "string":
        return encode_string_literal(constant.value)
    if constant.kind == "number":
        return _number_text(constant.value)
    if constant.kind in {"true", "false", "nil"}:
        return constant.kind
    raise _NotConstant


def _library_bindings(tokens: list[Token]) -> set[str]:

    disabled = set()
    for index, token in enumerate(tokens):
        if token.text in {"setfenv", "_ENV"}:
            disabled.update({"string", "table"})
        if token.text not in {"string", "table"}:
            continue
        previous = tokens[index - 1].text if index else ""
        following = tokens[index + 1].text if index + 1 < len(tokens) else ""
        if previous in {"local", "for", "function"} or following in {
            "=",
            "+=",
            "-=",
            "*=",
            "/=",
        }:
            disabled.add(token.text)
        if following in {".", "["}:
            for look in tokens[index + 2 : index + 10]:
                if look.text in {"=", "+=", "-=", "*=", "/="}:
                    disabled.add(token.text)
                    break
                if look.text in {"(", ")", ";"}:
                    break

        cursor = index - 1
        while cursor >= 0 and index - cursor < 128:
            if tokens[cursor].text in {"local", "for"}:
                if all(
                    t.kind == "identifier" or t.text in {",", ":", "?"}
                    for t in tokens[cursor + 1 : index]
                ):
                    disabled.add(token.text)
                break
            if tokens[cursor].text == "(":
                before = tokens[cursor - 1].text if cursor else ""
                header = cursor - 1
                while header >= 0 and (
                    tokens[header].kind == "identifier" or tokens[header].text in {".", ":"}
                ):
                    header -= 1
                declared_function = header >= 0 and tokens[header].text == "function"
                if (
                    before == "function"
                    or declared_function
                    or any(t.text == "function" for t in tokens[max(0, cursor - 4) : cursor])
                ):
                    disabled.add(token.text)
                break
            if tokens[cursor].text in {"=", ";", "end", "return", "do", ")", "}"}:
                break
            cursor -= 1
    return {"string", "table"} - disabled


def _can_end_expression(token: Token) -> bool:
    return token.kind in {
        "identifier",
        "number",
        "string",
        "template",
    } or token.text in {")", "]", "true", "false", "nil"}


def rewrite_static(
    source: str,
    *,
    max_passes: int = 4,
    limits: Limits = Limits(),
    assume_standard_libraries: bool = False,
) -> RewriteResult:
    if not 1 <= max_passes <= 16:
        raise ValueError("max_passes must be between 1 and 16")
    result = RewriteResult(source)
    budget = [0]
    for pass_number in range(1, max_passes + 1):
        tokens = tokenize(result.source, limits=limits)
        significant = [token for token in tokens if token.kind not in TRIVIA]
        libraries = _library_bindings(significant) if assume_standard_libraries else set()
        candidates: list[Change] = []
        comments = [token for token in tokens if token.kind == "comment"]
        comment_starts = [token.start for token in comments]
        comment_ends = [token.end for token in comments]

        def has_comment(start: int, end: int) -> bool:
            index = bisect_right(comment_ends, start)
            return index < len(comment_starts) and comment_starts[index] < end

        for token in significant:
            if token.kind == "string" and token.text.startswith(('"', "'")) and "\\" in token.text:
                replacement = encode_string_literal(token.value)
                if replacement != token.text:
                    candidates.append(
                        Change(
                            token.start,
                            token.end,
                            token.text,
                            replacement,
                            "decoded string escapes",
                            pass_number,
                        )
                    )
        for index, token in enumerate(significant):
            previous = significant[index - 1] if index else None
            if token.text == "(" and previous is not None and _can_end_expression(previous):
                continue
            if previous is not None and previous.text in {".", ":"}:
                continue
            if previous is not None and previous.text in _Parser.PRECEDENCE and token.text != "(":
                continue
            if token.text == "-" and previous is not None and _can_end_expression(previous):
                continue
            if not (
                token.kind in {"number", "string"}
                or token.text in {"(", "-", "#", "not", "{"}
                or token.text in libraries
            ):
                continue
            try:
                parser = _Parser(significant, index, limits, budget, libraries)
                constant = parser.expression()
                if not constant.changed:
                    continue
                replacement = _render(constant)
                end_token = significant[constant.end - 1]
                following = significant[constant.end] if constant.end < len(significant) else None
                if following is not None and (
                    following.text in {"(", "[", ".", ":", "{"}
                    or following.kind in {"string", "template"}
                ):
                    replacement = "(" + replacement + ")"
                before = result.source[token.start : end_token.end]
                if replacement == before or has_comment(token.start, end_token.end):
                    continue
                candidates.append(
                    Change(
                        token.start,
                        end_token.end,
                        before,
                        replacement,
                        "folded literal expression",
                        pass_number,
                    )
                )
            except _Budget:
                if "Constant-fold step budget reached" not in result.warnings:
                    result.warnings.append("Constant-fold step budget reached")
                break
            except (_NotConstant, IndexError, OverflowError):
                pass
        for index in range(1, len(significant) - 2):
            opening, name, closing = significant[index : index + 3]
            if (
                opening.text != "["
                or name.kind != "string"
                or closing.text != "]"
                or not _can_end_expression(significant[index - 1])
            ):
                continue
            try:
                identifier = name.value.decode("ascii")
            except UnicodeDecodeError:
                continue
            if (
                re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", identifier) is None
                or identifier in KEYWORDS
            ):
                continue
            if has_comment(opening.start, closing.end):
                continue
            candidates.append(
                Change(
                    opening.start,
                    closing.end,
                    result.source[opening.start : closing.end],
                    "." + identifier,
                    "normalized literal member",
                    pass_number,
                )
            )
        selected, end = [], -1
        for change in sorted(candidates, key=lambda item: (item.start, -(item.end - item.start))):
            if change.start >= end:
                selected.append(change)
                end = change.end
        if not selected:
            break
        chunks, start = [], 0
        for change in selected:
            replacement = change.after

            left = result.source[change.start - 1] if change.start else ""
            right = result.source[change.end] if change.end < len(result.source) else ""
            if (
                replacement
                and left
                and (
                    (left.isalnum() or left == "_")
                    and (replacement[0].isalnum() or replacement[0] == "_")
                    or left == "-"
                    and replacement[0] == "-"
                )
            ):
                replacement = " " + replacement
            if (
                replacement
                and right
                and (replacement[-1].isalnum() or replacement[-1] == "_")
                and (right.isalnum() or right == "_")
            ):
                replacement += " "
            elif replacement and replacement[-1].isdigit() and right == ".":
                replacement += " "
            chunks.extend([result.source[start : change.start], replacement])
            start = change.end
        chunks.append(result.source[start:])
        result.source = "".join(chunks)
        result.changes.extend(selected)
    return result
