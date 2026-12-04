from __future__ import annotations

import re

from .lifting import member, table
from .tree import bind, identifier, transform, walk


def reduce_registers(ast, threshold=160, target=135):
    bindings, scopes, _ = bind(ast)
    used = {n["name"] for n in walk(ast) if n["type"] == "Identifier"}
    replacements, frames = {}, []
    for scope in scopes:
        if scope.kind not in {"chunk", "function"}:
            continue
        owned = [b for b in bindings if b.scope is scope]
        if len(owned) <= threshold:
            continue
        candidates = [
            b for b in owned if b.kind == "function" and b.statement and b.statement.get("isLocal")
        ]
        selected = candidates[: len(owned) - target + 1]
        if not selected:
            continue
        index = len(frames) + 1
        name = "__deobfHelpers" + str(index)
        while name in used:
            index += 1
            name = "__deobfHelpers" + str(index)
        used.add(name)
        for binding in selected:
            replacements[binding.id] = member(identifier(name), "helper" + str(binding.id))
        frames.append(
            {
                "scope": scope,
                "table": name,
                "before": len(owned),
                "moved": len(selected),
                "after": len(owned) - len(selected) + 1,
            }
        )

    def rewrite(node):
        if (
            node["type"] == "FunctionDeclaration"
            and node.get("isLocal")
            and node.get("identifier", {}).get("_binding") in replacements
        ):
            node["isLocal"] = False
        if node["type"] == "Identifier" and node.get("_binding") in replacements:
            from copy import deepcopy

            return deepcopy(replacements[node["_binding"]])
        return node

    for frame in frames:
        frame["scope"].body.insert(
            0,
            {
                "type": "LocalStatement",
                "variables": [identifier(frame["table"])],
                "init": [table()],
            },
        )
    ast = transform(ast, rewrite)
    return ast, {
        "functions_moved": len(replacements),
        "frames": [{k: v for k, v in frame.items() if k != "scope"} for frame in frames],
    }


def rename(ast):
    bindings, scopes, globals_ = bind(ast)
    used = {n["name"] for n in globals_}
    used.update(
        b.name for b in bindings if not re.fullmatch(r"[iIlL1_\d]{5,}|[a-zA-Z]_\d+", b.name)
    )
    changes = 0
    for binding in bindings:
        if binding.name in used:
            continue
        base = (
            "callback"
            if binding.kind == "function"
            else "argument"
            if binding.kind == "parameter"
            else "value"
        )
        value = binding.initializer or {}
        if (
            value.get("type") == "CallExpression"
            and value["base"].get("type") == "MemberExpression"
            and value["base"]["identifier"]["name"] == "GetService"
            and value["arguments"]
            and value["arguments"][0].get("type") == "StringLiteral"
        ):
            service = value["arguments"][0]["value"]
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", service):
                base = service[0].lower() + service[1:]
        name, suffix = base, 1
        while name in used:
            suffix += 1
            name = base + str(suffix)
        used.add(name)
        binding.node["name"] = name
        for reference in binding.references:
            reference["name"] = name
        changes += 1
    return ast, {"bindings_renamed": changes}
