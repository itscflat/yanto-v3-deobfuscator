from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from luau_deobfuscator.assumptions import native_mutations
from luau_deobfuscator.lifting import lift
from luau_deobfuscator.naming import reduce_registers, rename
from luau_deobfuscator.patterns import choose_family, detect
from luau_deobfuscator.render import emit
from luau_deobfuscator.strings import decode_closed_strings
from luau_deobfuscator.syntax import parse
from luau_deobfuscator.transforms import normalize_proxies, simplify, unpack_pools


def recover(source, options=None):
    options = options or {}
    requested = options.get("family", "auto")
    family = choose_family(detect(source)) if requested == "auto" else requested
    result = {
        "source": source,
        "family": family,
        "passes": [],
        "warnings": [],
        "artifacts": {},
        "changed": False,
        "complete": False,
        "reconstructed": False,
        "status": "unchanged",
        "stats": {},
    }
    ast = parse(source)
    mutations = native_mutations(ast)
    safe = not mutations
    if not safe:
        result["warnings"].append(
            "Native library mutation prevents decoder assumptions: " + ", ".join(mutations)
        )

    def record(name, stats):
        result["passes"].append({"name": name, "details": stats})

    if safe and options.get("normalize_proxies", True):
        ast, stats = normalize_proxies(ast)
        record("proxy-normalization", stats)
    ast = simplify(ast)
    if safe and options.get("constant_pool", True):
        try:
            ast, stats = unpack_pools(ast, options.get("max_steps", 10_000_000))
            record("constant-pools", stats)
        except (ValueError, TypeError, ArithmeticError) as error:
            result["warnings"].append("Constant pool retained: " + str(error))
    if family == "prometheus" and options.get("vm_lift", True) and safe:
        try:
            ast, stats = lift(ast)
            result["stats"].update(stats)
            result["reconstructed"] = True
            record("dispatcher-reconstruction", stats)
        except (ValueError, KeyError, TypeError) as error:
            result["warnings"].append("Dispatcher retained: " + str(error))
    if safe and options.get("decode_strings", True):
        decoded = decode_closed_strings(ast, options.get("max_steps", 1_000_000))
        ast = decoded["ast"]
        record("closed-string-decoders", decoded["stats"])
    if options.get("reduce_registers", True):
        ast, stats = reduce_registers(ast)
        record("register-pressure", stats)
    if options.get("rename_locals", True):
        ast, stats = rename(ast)
        record("binding-names", stats)
    output = emit(ast)
    parse(output)
    result["source"] = output
    result["changed"] = output != source
    result["status"] = (
        "reconstructed"
        if result["reconstructed"]
        else "partial"
        if family != "plain"
        else "simplified"
    )
    result["complete"] = family == "plain"
    if result["reconstructed"]:
        result["warnings"].append(
            "Dispatcher reconstructed; unresolved runtime string decoders are retained."
        )
        result["status"] = "partial"
    return result


def main():
    try:
        request = json.loads(sys.stdin.buffer.read())
        source = request["source"]
        if "source_bytes" in request:
            source = base64.b64decode(request["source_bytes"], validate=True).decode(
                "utf-8", errors="surrogateescape"
            )
        result = recover(source, request.get("options"))
    except Exception as error:
        result = {"error": type(error).__name__ + ": " + str(error)}
    sys.stdout.write(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
