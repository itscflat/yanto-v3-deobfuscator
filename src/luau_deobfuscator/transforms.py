from __future__ import annotations

from copy import deepcopy

from .evaluate import Evaluator, Table, Unsupported
from .tree import bind, identifier, literal, transform, walk


def parents(ast):
    result = {}

    def visit(node, parent=None, field=None):
        if isinstance(node, list):
            for item in node:
                visit(item, parent, field)
        elif isinstance(node, dict):
            result[id(node)] = (parent, field)
            for name, value in node.items():
                if not name.startswith("_") and isinstance(value, (dict, list)):
                    visit(value, node, name)

    visit(ast)
    return result


def pure(node):
    kind = node.get("type")
    return (
        kind in {"Identifier", "StringLiteral", "NumericLiteral", "BooleanLiteral", "NilLiteral"}
        or kind == "UnaryExpression"
        and pure(node["argument"])
        or kind in {"BinaryExpression", "LogicalExpression"}
        and pure(node["left"])
        and pure(node["right"])
    )


def simplify(node, environment=None):
    environment = environment or {}
    evaluator = Evaluator(max_steps=1000)

    def fold(value):
        if not isinstance(value, dict):
            return value
        if value["type"] == "Identifier" and value.get("_binding") in environment:
            return deepcopy(environment[value["_binding"]])
        result = {
            name: (
                [fold(item) for item in item]
                if isinstance(item, list)
                else fold(item)
                if isinstance(item, dict)
                else item
            )
            for name, item in value.items()
        }
        kind = result.get("type")
        if kind == "LogicalExpression" and result["left"]["type"] in {
            "NumericLiteral",
            "StringLiteral",
            "BooleanLiteral",
            "NilLiteral",
        }:
            from .evaluate import truth

            condition = truth(result["left"].get("value"))
            return (
                result["right"]
                if (
                    result["operator"] == "and"
                    and condition
                    or result["operator"] == "or"
                    and not condition
                )
                else result["left"]
            )
        if (
            kind == "UnaryExpression"
            and result["argument"]["type"].endswith("Literal")
            or kind in {"BinaryExpression", "LogicalExpression"}
            and all(result[side]["type"].endswith("Literal") for side in ("left", "right"))
        ):
            try:
                evaluator.steps = 0
                value = evaluator.expression(result)
                if not isinstance(value, (Table, tuple)):
                    return literal(value)
            except (Unsupported, TypeError, ValueError, ArithmeticError):
                pass
        return result

    return fold(node)


def normalize_proxies(ast):
    bindings, _, _ = bind(ast)
    links = parents(ast)
    aliases = set()
    for _ in range(4):
        for binding in bindings:
            init = binding.initializer or {}
            if init.get("type") == "Identifier" and (
                init.get("name") == "setmetatable"
                and "_binding" not in init
                or init.get("_binding") in aliases
            ):
                aliases.add(binding.id)
    operators = {
        "+": "__add",
        "-": "__sub",
        "*": "__mul",
        "/": "__div",
        "%": "__mod",
        "^": "__pow",
        "..": "__concat",
    }

    def member(node):
        if node.get("type") == "MemberExpression":
            return node["identifier"]["name"]
        if node.get("type") == "IndexExpression" and node["index"].get("type") == "StringLiteral":
            return node["index"]["value"]
        return None

    def getter(node, self_id, field):
        return node and (
            node.get("type") in {"MemberExpression", "IndexExpression"}
            and node["base"].get("_binding") == self_id
            and member(node) == field
            or node.get("type") == "CallExpression"
            and node["base"].get("name") == "rawget"
            and "_binding" not in node["base"]
            and len(node["arguments"]) == 2
            and node["arguments"][0].get("_binding") == self_id
            and node["arguments"][1].get("value") == field
        )

    infos = {}
    written = {
        id(variable)
        for node in walk(ast)
        if node.get("type") == "AssignmentStatement"
        for variable in node["variables"]
    }
    for binding in bindings:
        call = binding.initializer or {}
        base = call.get("base", {})
        if (
            call.get("type") != "CallExpression"
            or not (
                base.get("name") == "setmetatable"
                and "_binding" not in base
                or base.get("_binding") in aliases
            )
            or len(call["arguments"]) != 2
        ):
            continue
        data, meta = call["arguments"]
        if (
            data.get("type") != "TableConstructorExpression"
            or len(data["fields"]) != 1
            or meta.get("type") != "TableConstructorExpression"
        ):
            continue
        field = data["fields"][0]
        name = (
            field["key"].get("name", field["key"].get("value"))
            if field["type"] != "TableValue"
            else None
        )
        if not isinstance(name, str):
            continue
        methods = {}
        for item in meta["fields"]:
            method = item.get("key", {}).get("name", item.get("key", {}).get("value"))
            fn = item["value"]
            if (
                method not in {*operators.values(), "__index"}
                or fn.get("type") != "FunctionDeclaration"
                or not fn["parameters"]
                or len(fn["body"]) != 1
            ):
                break
            self_id = fn["parameters"][0].get("_binding")
            statement = fn["body"][0]
            if (
                statement["type"] == "ReturnStatement"
                and len(statement["arguments"]) == 1
                and getter(statement["arguments"][0], self_id, name)
            ):
                methods[method] = "get"
            elif (
                statement["type"] == "AssignmentStatement"
                and len(statement["variables"]) == len(statement["init"]) == 1
                and len(fn["parameters"]) > 1
                and getter(statement["variables"][0], self_id, name)
                and statement["init"][0].get("_binding") == fn["parameters"][1].get("_binding")
            ):
                methods[method] = "set"
            else:
                break
        else:
            if methods:
                infos[binding.id] = {
                    "binding": binding,
                    "field": name,
                    "value": field["value"],
                    "methods": methods,
                    "call": call,
                }
    for binding_id, info in list(infos.items()):
        for ref in info["binding"].references:
            parent, _ = links[id(ref)]
            kind = parent.get("type") if parent else None
            if (
                kind == "BinaryExpression"
                and parent["left"] is ref
                and (
                    info["methods"].get(operators.get(parent["operator"])) == "set"
                    or info["methods"].get(operators.get(parent["operator"])) == "get"
                    and pure(parent["right"])
                )
            ):
                continue
            if kind in {"MemberExpression", "IndexExpression"} and parent["base"] is ref:
                name = member(parent)
                mode = "get" if name == info["field"] else info["methods"].get("__index")
                if (
                    name == info["field"]
                    and info["methods"].get("__index") == "set"
                    and id(parent) not in written
                    or mode is None
                    or mode == "get"
                    and kind == "IndexExpression"
                    and not pure(parent["index"])
                    or id(parent) in written
                    and name != info["field"]
                ):
                    break
                continue
            break
        else:
            continue
        del infos[binding_id]
    noops = {
        b.id
        for b in bindings
        if b.initializer
        and b.initializer.get("type") == "FunctionDeclaration"
        and not b.initializer["body"]
    }
    noops.update(
        index
        for index, info in infos.items()
        if info["value"].get("type") == "FunctionDeclaration"
        and not info["value"]["body"]
        and not any(
            links[id(ref)][0].get("type") == "BinaryExpression"
            and info["methods"].get(operators.get(links[id(ref)][0]["operator"])) == "set"
            or id(links[id(ref)][0]) in written
            for ref in info["binding"].references
        )
    )
    stats = {"boxes": len(infos), "reads": 0, "writes": 0, "discarded_noops": 0}

    def ref(info):
        return {"type": "Identifier", "name": info["binding"].name, "_binding": info["binding"].id}

    def setter(info, value):
        stats["writes"] += 1
        argument = identifier("_proxyValue")
        return {
            "type": "CallExpression",
            "base": {
                "type": "FunctionDeclaration",
                "identifier": None,
                "isLocal": False,
                "parameters": [argument],
                "body": [
                    {"type": "AssignmentStatement", "variables": [ref(info)], "init": [argument]},
                    {"type": "ReturnStatement", "arguments": [literal(None)]},
                ],
            },
            "arguments": [value],
            "_proxyAssignment": info["binding"].id,
        }

    def expr(node):
        if not isinstance(node, dict):
            return node
        if node.get("type") == "BinaryExpression" and node["left"].get("_binding") in infos:
            info = infos[node["left"]["_binding"]]
            mode = info["methods"].get(operators.get(node["operator"]))
            if mode == "get":
                stats["reads"] += 1
                return ref(info)
            if mode == "set":
                return setter(info, expr(node["right"]))
        if (
            node.get("type") in {"MemberExpression", "IndexExpression"}
            and node["base"].get("_binding") in infos
        ):
            info = infos[node["base"]["_binding"]]
            name = member(node)
            mode = "get" if name == info["field"] else info["methods"].get("__index")
            if mode == "get":
                stats["reads"] += 1
                return ref(info)
            if mode == "set":
                return setter(
                    info,
                    literal(name) if node["type"] == "MemberExpression" else expr(node["index"]),
                )
        if node.get("type") == "FunctionDeclaration":
            node["body"] = body(node["body"])
            return node
        for name, value in list(node.items()):
            if not name.startswith("_"):
                if isinstance(value, list):
                    node[name] = [expr(item) for item in value]
                elif isinstance(value, dict):
                    node[name] = expr(value)
        return node

    def body(nodes):
        output = []
        for node in nodes:
            kind = node["type"]
            if kind in {"LocalStatement", "AssignmentStatement"}:
                values = []
                for index, value in enumerate(node["init"]):
                    info = (
                        infos.get(node["variables"][index].get("_binding"))
                        if index < len(node["variables"])
                        else None
                    )
                    values.append(expr(info["value"] if info and value is info["call"] else value))
                node["init"] = values
                node["variables"] = [
                    value if value["type"] == "Identifier" else expr(value)
                    for value in node["variables"]
                ]
            elif kind == "FunctionDeclaration":
                node["body"] = body(node["body"])
            elif kind == "IfStatement":
                for clause in node["clauses"]:
                    if "condition" in clause:
                        clause["condition"] = expr(clause["condition"])
                    clause["body"] = body(clause["body"])
            elif "body" in node:
                for name in ["condition", "iterators", "start", "end", "step"]:
                    if node.get(name):
                        node[name] = (
                            [expr(v) for v in node[name]]
                            if isinstance(node[name], list)
                            else expr(node[name])
                        )
                node["body"] = body(node["body"])
            else:
                node = expr(node)
            if (
                node["type"] == "CallStatement"
                and node["expression"]["type"] == "CallExpression"
                and node["expression"]["base"].get("_binding") in noops
            ):
                stats["discarded_noops"] += 1
                for arg in node["expression"]["arguments"]:
                    if "_proxyAssignment" in arg:
                        output.append(
                            {
                                "type": "AssignmentStatement",
                                "variables": [ref(infos[arg["_proxyAssignment"]])],
                                "init": arg["arguments"],
                            }
                        )
                    elif arg["type"] == "CallExpression":
                        output.append({"type": "CallStatement", "expression": arg})
                    elif not pure(arg):
                        output.append(
                            {
                                "type": "LocalStatement",
                                "variables": [identifier("_discarded")],
                                "init": [arg],
                            }
                        )
            else:
                output.append(node)
        return output

    ast["body"] = body(ast["body"])
    return ast, stats


def unpack_pools(ast, max_steps=10_000_000):
    bind(ast)
    stats = {"pools": 0, "entries": 0, "calls": 0}
    for fn in list(walk(ast)):
        if fn.get("type") != "FunctionDeclaration" or not fn["body"]:
            continue
        start = next(
            (
                index
                for index, statement in enumerate(fn["body"])
                if statement["type"] == "LocalStatement"
                and statement["init"]
                and statement["init"][0].get("type") == "TableConstructorExpression"
                and len(statement["init"][0]["fields"]) >= 3
                and all(
                    field["value"].get("type") == "StringLiteral"
                    for field in statement["init"][0]["fields"]
                )
            ),
            None,
        )
        if start is None:
            continue
        first_stmt = fn["body"][start]
        boundary = next(
            (i for i, s in enumerate(fn["body"]) if i > start and s["type"] == "ReturnStatement"),
            None,
        )
        if boundary is None:
            continue
        evaluator = Evaluator(max_steps=max_steps)
        prefix = fn["body"][start:boundary]
        declared_ids = {
            v["_binding"]
            for statement in prefix
            for node in walk(statement)
            if node["type"] == "LocalStatement"
            for v in node["variables"]
        }
        declared_ids.update(
            n["variable"]["_binding"]
            for statement in prefix
            for n in walk(statement)
            if n["type"] == "ForNumericStatement"
        )
        declared_ids.update(
            v["_binding"]
            for statement in prefix
            for n in walk(statement)
            if n["type"] == "ForGenericStatement"
            for v in n["variables"]
        )
        declared_ids.update(
            p["_binding"]
            for statement in prefix
            for n in walk(statement)
            if n["type"] == "FunctionDeclaration"
            for p in n["parameters"]
            if "_binding" in p
        )
        declared_ids.update(
            n["identifier"]["_binding"]
            for statement in prefix
            for n in walk(statement)
            if n["type"] == "FunctionDeclaration" and n.get("isLocal")
        )
        for statement in prefix:
            for node in walk(statement):
                if node["type"] == "AssignmentStatement" and any(
                    v["type"] == "Identifier" and v.get("_binding") not in declared_ids
                    for v in node["variables"]
                ):
                    raise Unsupported("Constant pool prefix writes external state")
        evaluator.block(prefix)
        pool = evaluator.global_scope.get(first_stmt["variables"][0]["_binding"])
        if not isinstance(pool, Table):
            raise Unsupported("Unresolved constant pool")
        pool_id = first_stmt["variables"][0]["_binding"]
        accessors = {}
        bindings, _, _ = bind(ast)
        for binding in bindings:
            value = binding.initializer or {}
            if (
                value.get("type") == "FunctionDeclaration"
                and len(value["body"]) == 1
                and value["body"][0]["type"] == "ReturnStatement"
                and len(value["body"][0]["arguments"]) == 1
            ):
                lookup = value["body"][0]["arguments"][0]
                if (
                    lookup.get("type") == "IndexExpression"
                    and lookup["base"].get("_binding") == pool_id
                ):
                    accessors[binding.id] = (value, lookup)

        def replace(node):
            if (
                node.get("type") != "CallExpression"
                or node["base"].get("_binding") not in accessors
            ):
                return node
            fn_, lookup = accessors[node["base"]["_binding"]]
            try:
                values = [evaluator.expression(arg) for arg in node["arguments"]]
                from .evaluate import Scope

                scope = Scope(evaluator.global_scope)
                for param, value in zip(fn_["parameters"], values):
                    scope.values[param["_binding"]] = value
                index = evaluator.expression(lookup["index"], scope)
                value = pool.get(index)
                if isinstance(value, str):
                    stats["calls"] += 1
                    return literal(value)
            except (Unsupported, TypeError, ArithmeticError, ValueError):
                pass
            return node

        ast = transform(ast, replace)
        declared = {
            node.get("_binding")
            for statement in prefix
            for node in walk(statement)
            if node.get("type") == "Identifier" and "_binding" in node
        }
        if not any(
            node.get("_binding") in declared
            for statement in fn["body"][boundary:]
            for node in walk(statement)
            if node.get("type") == "Identifier"
        ):
            fn["body"] = fn["body"][:start] + fn["body"][boundary:]
        stats["pools"] += 1
        stats["entries"] += len(pool.values)
    return ast, stats
