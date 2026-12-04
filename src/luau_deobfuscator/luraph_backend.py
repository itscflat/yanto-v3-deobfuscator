from .lexical import Limits, tokenize


def _resolve_runtime(source: str) -> tuple[str, list[int]]:

    native = {
        5: "bit32.band",
        9: "coroutine.wrap",
        13: "table.create",
        21: "bit32.bxor",
        32: "table.move",
        33: "coroutine.yield",
        46: "bit32.rshift",
    }
    local = {27: "unpackRegisters", 28: "unpackRegisters", 59: "packArguments"}
    tokens = [
        token
        for token in tokenize(
            source, limits=Limits(max_source_chars=8_000_000, max_tokens=1_000_000)
        )
        if token.kind not in {"whitespace", "comment", "eof"}
    ]
    edits, used = [], set()
    for index, token in enumerate(tokens):
        if token.kind != "identifier" or token.text != "h":
            continue
        if (
            index + 3 >= len(tokens)
            or tokens[index + 1].text != "["
            or tokens[index + 3].text != "]"
        ):
            raise ValueError("Unresolved dynamic VM runtime access")
        number = tokens[index + 2].value
        if not isinstance(number, (int, float)) or not float(number).is_integer():
            raise ValueError("Unresolved VM runtime index")
        slot = int(number)
        if slot in native:
            replacement = "intrinsic" + str(slot)
        elif slot in local:
            replacement = local[slot]
        else:
            raise ValueError(f"Unsupported remaining VM runtime slot {slot}")
        used.add(slot)
        edits.append((token.start, tokens[index + 3].end, replacement))
    for start, end, replacement in reversed(edits):
        source = source[:start] + replacement + source[end:]
    forbidden = {
        "h",
        "x",
        "I",
        "Q",
        "A",
        "k",
        "a",
        "o",
        "E",
        "H",
        "g",
        "_",
        "__prototype",
    }
    remaining = [
        token.text
        for token in tokenize(
            source, limits=Limits(max_source_chars=8_000_000, max_tokens=1_000_000)
        )
        if token.kind == "identifier" and token.text in forbidden
    ]
    if remaining:
        raise ValueError("Unresolved VM metadata remains: " + ", ".join(sorted(set(remaining))))
    prefix = ""
    prefix += "".join(
        f"local intrinsic{slot} = {native[slot]}\n" for slot in sorted(used) if slot in native
    )
    return prefix + source, sorted(used)
