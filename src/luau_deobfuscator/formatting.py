from __future__ import annotations

from dataclasses import dataclass


@dataclass
class FormatResult:
    source: str
    changed: bool
    warnings: list[str]


def format_tokens(source: str, *, limits=None) -> FormatResult:

    from .lexical import Limits, tokenize

    limits = limits or Limits()

    trivia = {"whitespace", "eof", "space", "newline"}
    tokens = [
        token for token in tokenize(source, limits=limits) if token.kind.lower() not in trivia
    ]
    lines: list[str] = []
    current = ""
    indent = 0
    delimiters: list[tuple[str, bool]] = []
    awaiting_function_parameters = False

    def newline() -> None:
        nonlocal current
        if current.strip():
            lines.append("    " * min(max(indent, 0), 64) + current.rstrip())
        current = ""

    def emit(text: str, *, space: bool = False) -> None:
        nonlocal current
        if space and current and not current.endswith(" "):
            current += " "
        current += text

    operators = {
        "=",
        "+",
        "-",
        "*",
        "/",
        "//",
        "%",
        "^",
        "..",
        "==",
        "~=",
        "<",
        ">",
        "<=",
        ">=",
        "and",
        "or",
        "+=",
        "-=",
        "*=",
        "/=",
        "//=",
        "%=",
        "^=",
        "..=",
        "->",
        "::",
    }
    statements = {
        "local",
        "return",
        "for",
        "while",
        "repeat",
        "if",
        "break",
        "continue",
    }
    previous = ""
    for index, token in enumerate(tokens):
        text = token.text
        following = tokens[index + 1].text if index + 1 < len(tokens) else ""
        if token.kind.lower() == "comment":
            emit(text, space=bool(current))
            newline()
            previous = ""
            continue
        if text in {"end", "else", "elseif", "until"}:
            newline()
            indent = max(0, indent - 1)
            emit(text)
            if text == "else":
                newline()
                indent += 1
            elif (
                text == "end"
                and following
                not in {"(", ")", "]", "}", ",", ";", ".", ":", "else", "elseif"} | operators
            ):
                newline()
        elif text == "{":
            emit(text, space=bool(current) and previous not in {"(", "[", ".", ":"})
            empty = following == "}"
            delimiters.append(("{", empty))
            if not empty:
                newline()
                indent += 1
        elif text == "}":
            empty = delimiters.pop()[1] if delimiters and delimiters[-1][0] == "{" else False
            if not empty:
                newline()
                indent = max(0, indent - 1)
            emit(text)
        elif text == "(":
            emit(
                text,
                space=previous in {"if", "while", "until", "return", "and", "or", "not"},
            )
            delimiters.append(("(", awaiting_function_parameters))
            awaiting_function_parameters = False
        elif text == ")":
            emit(text)
            function_parameters = (
                delimiters.pop()[1] if delimiters and delimiters[-1][0] == "(" else False
            )
            if function_parameters:
                newline()
                indent += 1
        elif text == "[":
            emit(text)
            delimiters.append(("[", False))
        elif text == "]":
            emit(text)
            if delimiters and delimiters[-1][0] == "[":
                delimiters.pop()
        elif text == ";":
            emit(text)
            newline()
        elif text == ",":
            emit(text)
            if delimiters and delimiters[-1][0] == "{" and not delimiters[-1][1]:
                newline()
            else:
                emit(" ")
        elif text in {".", ":"}:
            emit(text)
        elif text in operators:
            emit(text, space=True)
            emit(" ")
        elif text in {"then", "do"}:
            emit(text, space=True)
            newline()
            indent += 1
        else:
            if (
                text in statements
                and current
                and previous
                not in operators | {"(", "[", ",", "return", "then", "do", "else", "elseif"}
            ):
                newline()
            emit(text, space=bool(current) and previous not in {"(", "[", ".", ":"})
            if text == "function":
                awaiting_function_parameters = True
            elif text == "repeat":
                newline()
                indent += 1
        previous = text
    newline()
    candidate = "\n".join(lines) + "\n"
    before = [(token.kind, token.text) for token in tokens]
    after = [
        (token.kind, token.text)
        for token in tokenize(candidate, limits=limits)
        if token.kind.lower() not in trivia
    ]
    if before != after:
        return FormatResult(
            source,
            False,
            ["Token formatter skipped because layout would change the token stream."],
        )
    return FormatResult(candidate, candidate != source, [])
