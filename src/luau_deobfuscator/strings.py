from __future__ import annotations

from .assumptions import native_mutations
from .evaluate import Evaluator, Flow, Table, first
from .transforms import parents
from .tree import bind, literal, transform, walk


def decode_closed_strings(ast, max_steps=1_000_000):
    bindings, _, _ = bind(ast)
    links = parents(ast)
    records, replacements = [], {}
    stats = {"cache_reads": 0, "recognized_decoders": 0}
    result = {"ast": ast, "stats": stats, "records": records, "warnings": []}
    if native_mutations(ast):
        return result
    candidates = {}
    for binding in bindings:
        fn = binding.initializer or {}
        if fn.get("type") != "FunctionDeclaration" or len(fn["parameters"]) != 2:
            continue
        mods = [
            n["right"].get("value")
            for n in walk(fn)
            if n["type"] == "BinaryExpression" and n["operator"] == "%"
        ]
        if mods.count(256) < 2:
            continue
        owned = {p["_binding"] for p in fn["parameters"] if "_binding" in p}
        owned.update(
            v["_binding"]
            for n in walk(fn["body"])
            if n["type"] == "LocalStatement"
            for v in n["variables"]
        )
        owned.update(
            n["variable"]["_binding"]
            for n in walk(fn["body"])
            if n["type"] == "ForNumericStatement"
        )
        caches = set()
        valid = True
        for n in walk(fn["body"]):
            if n["type"] == "AssignmentStatement":
                for target in n["variables"]:
                    if target["type"] == "Identifier" and target.get("_binding") not in owned:
                        valid = False
                    elif target["type"] in {"IndexExpression", "MemberExpression"}:
                        base = target["base"]
                        if base["type"] != "Identifier":
                            valid = False
                        elif base.get("_binding") not in owned:
                            caches.add(base.get("_binding"))
            if n["type"] == "Identifier" and "_binding" not in n:
                parent, field = links[id(n)]
                if field not in {"identifier", "key"} and n["name"] not in {
                    "string",
                    "table",
                    "math",
                    "unpack",
                    "type",
                    "select",
                }:
                    valid = False
        if not valid or len(caches) != 1 or None in caches:
            continue
        cache = next(iter(caches))
        free = {
            n["_binding"]
            for n in walk(fn["body"])
            if n["type"] == "Identifier" and "_binding" in n and n["_binding"] not in owned
        }
        free.discard(cache)
        if any(
            bindings[index].initializer
            and bindings[index].initializer.get("type")
            not in {"NumericLiteral", "StringLiteral", "BooleanLiteral", "NilLiteral"}
            for index in free
        ):
            continue
        candidates[binding.id] = (fn, cache, free)
    if not candidates:
        return result
    stats["recognized_decoders"] = len(candidates)
    tracked = {cache for _, cache, _ in candidates.values()}
    reads = []
    proxies = set()
    allowed_calls = set()
    for node in walk(ast):
        if (
            node["type"] == "LocalStatement"
            and len(node["variables"]) == 1
            and len(node["init"]) == 1
        ):
            value = node["init"][0]
            if (
                value.get("type") == "CallExpression"
                and value["base"].get("name") == "setmetatable"
                and "_binding" not in value["base"]
                and len(value["arguments"]) == 2
                and value["arguments"][0].get("type") == "TableConstructorExpression"
                and not value["arguments"][0]["fields"]
            ):
                meta = value["arguments"][1]
                if (
                    meta.get("type") == "TableConstructorExpression"
                    and len(meta["fields"]) == 1
                    and meta["fields"][0].get("key", {}).get("name") == "__index"
                    and meta["fields"][0]["value"].get("_binding") in tracked
                ):
                    proxies.add(node["variables"][0]["_binding"])
                    allowed_calls.add(id(value))
    outer = set()

    def collect_outer(node):
        if isinstance(node, list):
            for value in node:
                collect_outer(value)
        elif isinstance(node, dict):
            outer.add(id(node))
            if node["type"] == "FunctionDeclaration":
                return
            for key, value in node.items():
                if not key.startswith("_") and isinstance(value, (dict, list)):
                    collect_outer(value)

    collect_outer(ast)
    candidate_nodes = {id(fn) for fn, _, _ in candidates.values()}
    for index in tracked | proxies:
        for ref in bindings[index].references:
            if id(ref) not in outer:
                ancestor = links[id(ref)][0]
                while ancestor and ancestor["type"] != "FunctionDeclaration":
                    ancestor = links[id(ancestor)][0]
                if ancestor and id(ancestor) in candidate_nodes:
                    continue
                return result
            parent, field = links[id(ref)]
            if (
                parent["type"] == "IndexExpression"
                and field == "base"
                and parent["index"].get("type") == "CallExpression"
                and parent["index"]["base"].get("_binding") in candidates
            ):
                reads.append(parent)
            elif (
                parent["type"] == "TableKeyString"
                and field == "value"
                and parent["key"]["name"] == "__index"
            ):
                pass
            else:
                return result
    for index in candidates:
        for ref in bindings[index].references:
            if id(ref) not in outer:
                continue
            parent, field = links[id(ref)]
            owner = links[id(parent)][0]
            if (
                parent["type"] != "CallExpression"
                or field != "base"
                or owner.get("type") != "IndexExpression"
                or owner["index"] is not parent
            ):
                return result
    for node in walk(ast):
        if (
            id(node) in outer
            and node["type"] == "CallExpression"
            and id(node) not in allowed_calls
            and node["base"].get("_binding") not in candidates
        ):
            return result
        if id(node) in outer and node["type"] in {
            "IfStatement",
            "WhileStatement",
            "ForNumericStatement",
            "ForGenericStatement",
            "RepeatStatement",
        }:
            return result
    seen = {}
    for node in reads:
        args = node["index"]["arguments"]
        if (
            len(args) != 2
            or args[0].get("type") != "StringLiteral"
            or args[1].get("type") != "NumericLiteral"
        ):
            return result
        cache = candidates[node["index"]["base"]["_binding"]][1]
        key = (cache, args[1]["value"])
        if key in seen and seen[key] != args[0]["value"]:
            return result
        seen[key] = args[0]["value"]
    evaluator = Evaluator(max_steps=max_steps)
    writes = []
    captured_tables = set()
    set_original = evaluator.set

    def set_value(table, index, value):
        if table in captured_tables:
            writes.append((table, index, value))
        set_original(table, index, value)

    evaluator.set = set_value
    try:
        for statement in ast["body"]:
            contained = [node for node in reads if any(n is node for n in walk(statement))]
            for node in contained:
                call = node["index"]
                if (
                    len(call["arguments"]) != 2
                    or call["arguments"][0].get("type") != "StringLiteral"
                    or call["arguments"][1].get("type") != "NumericLiteral"
                ):
                    return result
                _, cache_id, _ = candidates[call["base"]["_binding"]]
                cache = evaluator.global_scope.get(cache_id)
                if not isinstance(cache, Table):
                    return result
                captured_tables = {
                    v for v in evaluator.global_scope.values.values() if isinstance(v, Table)
                }
                writes.clear()
                decoded = first(evaluator.expression(node))
                seed = call["arguments"][1]["value"]
                if not isinstance(decoded, str) or any(
                    table is not cache or key != seed or not isinstance(value, str)
                    for table, key, value in writes
                ):
                    return result
                records.append(
                    {"key": seed, "input": call["arguments"][0]["value"], "decoded": decoded}
                )
                replacements[id(node)] = decoded
            if statement["type"] != "ReturnStatement":
                evaluator.statement(statement, evaluator.global_scope)
        if any(
            a["key"] == b["key"] and a["decoded"] != b["decoded"] for a in records for b in records
        ):
            records.clear()
            return result
    except (ValueError, TypeError, ArithmeticError, Flow, KeyError):
        records.clear()
        return result
    result["ast"] = transform(
        ast, lambda node: literal(replacements[id(node)]) if id(node) in replacements else node
    )
    stats["cache_reads"] = len(replacements)
    return result
