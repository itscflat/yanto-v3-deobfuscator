from __future__ import annotations

import re
from collections import Counter

from .models import Pattern

_TRIVIA = {"whitespace", "comment", "eof", "space", "newline"}


def _kind(token) -> str:
    return token.kind.lower()


_NUMERIC_TEST = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?:<=|>=|<|>)\s*\(*\s*-?\s*(?:0[xXbB][0-9a-fA-F_]+|\d)"
)


def _dispatch_depth(tokens) -> int:

    maximum = 0
    for start, token in enumerate(tokens):
        if token.text != "if":
            continue
        position, variable, depth = start, None, 0
        while position < len(tokens) and tokens[position].text == "if":
            end = position + 1
            while end < min(len(tokens), position + 80) and tokens[end].text not in {
                "then",
                "do",
                "function",
                "end",
            }:
                end += 1
            if end >= len(tokens) or tokens[end].text != "then":
                break
            comparison = _NUMERIC_TEST.search(
                " ".join(item.text for item in tokens[position + 1 : end])
            )
            if comparison is None or variable is not None and comparison.group(1) != variable:
                break
            variable = comparison.group(1)
            depth += 1
            maximum = max(maximum, depth)
            position = end + 1
    return maximum


def detect(source: str, *, limits=None) -> list[Pattern]:

    from .lexical import Limits, tokenize

    tokens = tokenize(source, limits=limits or Limits())
    significant = [token for token in tokens if _kind(token) not in _TRIVIA]
    literals = [token for token in significant if _kind(token) == "string"]
    code_tokens = [token for token in significant if _kind(token) != "string"]
    words = Counter(token.text for token in code_tokens)
    code = " ".join(token.text for token in code_tokens)
    matches: list[Pattern] = []

    lph = [
        token
        for token in literals
        if isinstance(token.value, bytes)
        and (
            token.value.startswith(b"LPH&")
            or token.value.startswith(b"LPH")
            and len(token.value) >= 40
        )
    ]
    if lph:
        matches.append(
            Pattern(
                "lph-ascii85-payload",
                "luraph",
                1.0,
                (f"{len(lph)} LPH-framed string payload(s)",),
                True,
            )
        )
    elif (
        {"buffer", "bit32"}.issubset(words)
        and sum(len(token.text) for token in literals) > 4096
        and words["function"] > 40
    ):
        matches.append(
            Pattern(
                "buffer-bit32-vm",
                "unknown-vm",
                0.75,
                ("large encoded data with many buffer/bit32 VM methods",),
                True,
            )
        )

    runtime_names = set(words).intersection(
        {"getfenv", "newproxy", "setmetatable", "getmetatable", "unpack", "select"}
    )
    numeric_comparisons = len(
        re.findall(r"(?:<|>|<=|>=|==|~=)\s*(?:\(|-)?\s*(?:0[xXbB][0-9a-fA-F_]+|\d)", code)
    )
    dispatch_variables = Counter(
        re.findall(
            r"\b([A-Za-z_]\w*)\s*(?:<=|>=|<|>)\s*\(?\s*-?\s*(?:0[xXbB][0-9a-fA-F_]+|\d)",
            code,
        )
    )
    dominant_dispatch = dispatch_variables.most_common(1)
    dispatch_count = dominant_dispatch[0][1] if dominant_dispatch else 0
    decision_depth = _dispatch_depth(code_tokens)
    if (
        len(runtime_names) >= 3
        and words["while"]
        and words["function"] >= 5
        and dispatch_count >= 12
        and decision_depth >= 3
    ):
        matches.append(
            Pattern(
                "numeric-dispatch-vm",
                "prometheus",
                0.93,
                (
                    f"{numeric_comparisons} numeric dispatch comparisons",
                    "runtime aliases: " + ", ".join(sorted(runtime_names)),
                ),
                True,
            )
        )
    elif (
        not lph
        and words["while"] >= 1
        and words["function"] >= 5
        and dispatch_count >= 35
        and decision_depth >= 3
    ):
        matches.append(
            Pattern(
                "numeric-dispatch-vm",
                "unknown-vm",
                0.65,
                (f"{numeric_comparisons} numeric comparisons in nested functions",),
                True,
            )
        )

    number_values = {token.value for token in code_tokens if _kind(token) == "number"}
    if 35184372088832 in number_values and 257 in number_values:
        matches.append(
            Pattern(
                "prometheus-prng-string-encryption",
                "prometheus",
                0.98,
                ("45-bit PRNG modulus and 257-state secondary generator",),
            )
        )

    pools = 0
    for index, token in enumerate(significant):
        if (
            token.text != "{"
            or index + 1 >= len(significant)
            or _kind(significant[index + 1]) != "string"
        ):
            continue
        sample = significant[index + 1 : index + 64]
        if sum(_kind(item) == "string" for item in sample) >= 10:
            pools += 1
    if pools:
        matches.append(
            Pattern(
                "literal-string-pool",
                "constant-pool",
                0.85,
                (f"{pools} dense string-table candidate(s)",),
            )
        )

    escaped = sum(
        bool(re.search(r"\\(?:[0-9]{1,3}|x[0-9a-fA-F]{2}|u\{|z)", token.text)) for token in literals
    )
    if escaped:
        matches.append(
            Pattern(
                "escaped-string-literals",
                "lexical",
                1.0,
                (f"{escaped} encoded string literal(s)",),
            )
        )
    if words["string"] and words["char"] or words["table"] and words["concat"]:
        matches.append(
            Pattern(
                "literal-string-construction",
                "lexical",
                0.8,
                ("string.char or table.concat references",),
            )
        )
    if words["loadstring"] or words["load"]:
        if words["HttpGet"] or words["HttpGetAsync"] or words["request"] or words["http_request"]:
            matches.append(
                Pattern(
                    "remote-script-loader",
                    "loader",
                    0.95,
                    ("compiler and HTTP source loader references",),
                )
            )
    if any(
        isinstance(token.value, bytes) and token.value.startswith(b"\x1bLua") for token in literals
    ):
        matches.append(
            Pattern(
                "embedded-lua-bytecode",
                "unknown-vm",
                1.0,
                ("PUC Lua bytecode signature in a string",),
                True,
            )
        )
    lines = source.splitlines() or [source]
    if len(source) > 500 and (
        max(map(len, lines), default=0) > 1000 or len(source) / max(1, len(lines)) > 250
    ):
        matches.append(
            Pattern(
                "minified-layout",
                "lexical",
                0.95,
                (f"longest line: {max(map(len, lines), default=0)} characters",),
            )
        )
    return matches


def choose_family(patterns: list[Pattern]) -> str:
    for family in ("luraph", "prometheus", "unknown-vm"):
        if any(pattern.family == family for pattern in patterns):
            return family
    return "plain"


def extract_urls(source: str, *, limits=None) -> list[str]:

    from .lexical import Limits, tokenize

    found = set()
    for token in tokenize(source, limits=limits or Limits()):
        if _kind(token) != "string" or not isinstance(token.value, bytes):
            continue
        text = token.value.decode("utf-8", errors="replace")
        for match in re.finditer(r"https?://[^\s\"'<>\x00-\x1f]+", text):
            found.add(match.group(0))
    return sorted(found)
