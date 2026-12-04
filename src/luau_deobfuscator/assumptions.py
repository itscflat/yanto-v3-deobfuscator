from __future__ import annotations

from .transforms import parents
from .tree import bind, walk


def native_mutations(ast):
    bindings, _, _ = bind(ast)
    links = parents(ast)
    libraries = {"string", "table", "math", "bit32", "buffer", "utf8"}
    primitives = {
        "unpack",
        "select",
        "tonumber",
        "tostring",
        "type",
        "pairs",
        "ipairs",
        "setmetatable",
        "getmetatable",
        "rawget",
        "rawset",
        "getfenv",
        "setfenv",
    }
    aliases, evidence = {}, set()

    def resolve(node):
        if not node:
            return None
        kind = node.get("type")
        if kind == "Identifier":
            if "_binding" in node:
                return aliases.get(node["_binding"])
            if node["name"] in libraries:
                return ("library", node["name"])
            if node["name"] in primitives:
                return ("primitive", node["name"])
            if node["name"] in {"_G", "_ENV"}:
                return ("environment", node["name"])
        if (
            kind == "CallExpression"
            and resolve(node["base"]) == ("primitive", "getfenv")
            and len(node["arguments"]) <= 1
        ):
            return ("environment", "getfenv()")
        if kind in {"IndexExpression", "MemberExpression"}:
            base = resolve(node["base"])
            key = (
                node["identifier"]["name"]
                if kind == "MemberExpression"
                else node["index"].get("value")
            )
            if base and base[0] == "environment":
                return (
                    ("library", key)
                    if key in libraries
                    else ("primitive", key)
                    if key in primitives
                    else None
                )
            if base and base[0] == "library":
                return base
        return None

    for _ in range(3):
        for binding in bindings:
            if any(
                links[id(ref)][0].get("type") == "AssignmentStatement"
                and links[id(ref)][1] == "variables"
                for ref in binding.references
            ):
                continue
            value = resolve(binding.initializer)
            if value:
                aliases[binding.id] = value

    def target(node):
        if node["type"] == "Identifier":
            if "_binding" not in node and node["name"] in libraries | primitives | {"_G", "_ENV"}:
                evidence.add(node["name"])
        elif node["type"] in {"MemberExpression", "IndexExpression"}:
            base = resolve(node["base"])
            key = (
                node["identifier"]["name"]
                if node["type"] == "MemberExpression"
                else node["index"].get("value")
            )
            if base and (
                base[0] == "library" or base[0] == "environment" and key in libraries | primitives
            ):
                evidence.add(base[1] + "." + str(key))

    for node in walk(ast):
        if node["type"] in {"AssignmentStatement", "CompoundAssignmentStatement"}:
            for variable in node.get("variables", [node.get("variable")]):
                target(variable)
        elif (
            node["type"] == "FunctionDeclaration"
            and node.get("identifier")
            and not node.get("isLocal")
        ):
            target(node["identifier"])
        elif node["type"] == "CallExpression":
            fn = resolve(node["base"])
            first = resolve(node["arguments"][0]) if node["arguments"] else None
            if (
                fn == ("primitive", "setfenv")
                or fn in {("primitive", "rawset"), ("primitive", "setmetatable")}
                and first
                and first[0] in {"library", "environment"}
            ):
                evidence.add(fn[1])
    return sorted(evidence)
