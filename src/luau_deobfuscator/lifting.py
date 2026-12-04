from __future__ import annotations

from .dispatch import extract
from .graphs import structure
from .transforms import simplify
from .tree import identifier as ident
from .tree import literal, transform, walk


def call(base, *args):
    return {"type": "CallExpression", "base": base, "arguments": list(args)}


def member(base, name):
    return {"type": "MemberExpression", "base": base, "indexer": ".", "identifier": ident(name)}


def table(values=()):
    return {
        "type": "TableConstructorExpression",
        "fields": [{"type": "TableValue", "value": value} for value in values],
    }


def local(names, values=()):
    return {
        "type": "LocalStatement",
        "variables": [ident(name) for name in names],
        "init": list(values),
    }


def assign(target, value):
    return {"type": "AssignmentStatement", "variables": [target], "init": [value]}


def function(params, body):
    return {
        "type": "FunctionDeclaration",
        "identifier": None,
        "isLocal": False,
        "parameters": params,
        "body": body,
    }


def returning(value):
    return {"type": "ReturnStatement", "arguments": [value]}


def lift(ast):
    cfg = extract(ast)
    fn, loop, roles = cfg["fn"], cfg["loop"], cfg["roles"]
    params = fn["parameters"]
    if len(params) != 4 or params[0].get("_binding") != cfg["pc"]:
        raise ValueError("Unsupported VM parameter protocol")
    position = fn["body"].index(loop)
    initialization = fn["body"][:position]
    if any(s["type"] != "LocalStatement" for s in initialization):
        raise ValueError("Unsupported VM prelude")
    if any(
        n["type"]
        in {"CallExpression", "FunctionDeclaration", "IndexExpression", "MemberExpression"}
        for s in initialization
        for value in s["init"]
        for n in walk(value)
    ):
        raise ValueError("Unsupported register initializer")
    epilogue = fn["body"][position + 1 :]
    end = epilogue[-1] if epilogue else {}
    returned = end.get("arguments", [])
    if end.get("type") != "ReturnStatement" or len(returned) != 1:
        raise ValueError("Unsupported VM return protocol")
    invocation = returned[0]
    if (
        invocation.get("type") != "CallExpression"
        or len(invocation["arguments"]) != 1
        or invocation["arguments"][0].get("_binding") != roles["returnRegister"]
        or invocation["base"].get("_binding") != roles.get("unpack")
    ):
        raise ValueError("Unsupported VM return protocol")
    for statement in epilogue[:-1]:
        values = statement.get("init", [])
        targets = statement.get("variables", [])
        if (
            statement["type"] != "AssignmentStatement"
            or len(targets) != 1
            or targets[0].get("_binding") != cfg["pc"]
            or len(values) != 1
            or values[0].get("operator") != "#"
            or values[0].get("argument", {}).get("_binding") != params[3].get("_binding")
        ):
            raise ValueError("Unsupported VM epilogue")
    registers = [v for s in initialization for v in s["variables"]]
    names = {v["_binding"]: "_r" + str(i + 1) for i, v in enumerate(registers)}
    names.update(
        {
            p["_binding"]: name
            for p, name in zip(params, ["_pc", "arguments", "upvalues", "referenceKeeper"])
        }
    )
    names.update(
        {
            binding: role
            for role, binding in roles.items()
            if role
            in {
                "environment",
                "unpack",
                "newproxy",
                "setmetatable",
                "getmetatable",
                "select",
                "initialArguments",
            }
        }
    )
    functions = {
        state: "main" if state == cfg["main"] else "handler" + str(i + 1)
        for i, state in enumerate(cfg["functions"])
    }
    free = {roles.get("releaseCell"), roles.get("releaseCaptures")}
    for b in cfg["blocks"]:
        for node in walk(b["body"]):
            declarations = (
                node.get("variables", [])
                if node["type"] == "LocalStatement"
                else node.get("parameters", [])
                if node["type"] == "FunctionDeclaration"
                else [node["variable"]]
                if node["type"] == "ForNumericStatement"
                else node.get("variables", [])
                if node["type"] == "ForGenericStatement"
                else []
            )
            for variable in declarations:
                if "_binding" in variable and variable["_binding"] not in names:
                    names[variable["_binding"]] = "_blockLocal" + str(variable["_binding"])
    facts = {}

    def convert(node):
        if isinstance(node, list):
            return [convert(value) for value in node]
        if not isinstance(node, dict):
            return node
        kind, binding = node.get("type"), node.get("_binding")
        if kind == "Identifier":
            if binding in names:
                return ident(names[binding])
            if binding is not None:
                raise ValueError("Unresolved external binding: " + node["name"])
            return ident(node["name"])
        if kind == "IndexExpression" and node["base"].get("_binding") == roles["cellStore"]:
            return member(convert(node["index"]), "value")
        if kind == "CallExpression":
            base = node["base"].get("_binding")
            if base == roles.get("allocation"):
                return table()
            if base in free and base is not None:
                return literal(None)
            if base in cfg["factories"]:
                state = simplify(node["arguments"][0], facts)
                if state.get("type") != "NumericLiteral" or state["value"] not in functions:
                    raise ValueError("Unresolved closure entry")
                arity = cfg["factories"][base]["arity"]
                return call(
                    member(ident("closures"), "vararg" if arity < 0 else "arity" + str(arity)),
                    member(ident("functions"), functions[state["value"]]),
                    convert(node["arguments"][1]),
                )
        if kind == "MemberExpression":
            return {
                **node,
                "base": convert(node["base"]),
                "identifier": ident(node["identifier"]["name"]),
            }
        if kind == "TableKeyString":
            return {**node, "key": ident(node["key"]["name"]), "value": convert(node["value"])}
        return {
            key: convert(value)
            for key, value in node.items()
            if not key.startswith("_") and key not in {"raw", "loc", "range"}
        }

    blocks = {}
    for b in cfg["blocks"]:
        facts = {cfg["pc"]: literal(b["incoming"][0])} if len(b["incoming"]) == 1 else {}
        output = []
        pc_assignments = [
            s
            for s in b["body"]
            if s["type"] == "AssignmentStatement"
            and any(v.get("_binding") == cfg["pc"] for v in s["variables"])
        ]
        last = pc_assignments[-1] if pc_assignments else None
        for s in b["body"]:
            if s["type"] == "CallStatement":
                value = convert(s["expression"])
                if value["type"] == "CallExpression":
                    output.append({"type": "CallStatement", "expression": value})
                continue
            if s["type"] not in {"LocalStatement", "AssignmentStatement"}:
                raise ValueError("Unsupported VM block statement: " + s["type"])
            values = [simplify(value, facts) for value in s["init"]]
            output.append(
                {
                    "type": s["type"],
                    "variables": convert(s["variables"]),
                    "init": convert(s["init"]),
                }
            )
            if s is last and len(b["edges"]) == 2:
                output.append(
                    assign(
                        ident("_condition"),
                        {
                            "type": "BinaryExpression",
                            "operator": "==",
                            "left": ident("_pc"),
                            "right": literal(b["edges"][0]["state"]),
                        },
                    )
                )
            for i, variable in enumerate(s["variables"]):
                if variable["type"] == "Identifier":
                    facts[variable["_binding"]] = values[i] if i < len(values) else literal(None)
        edges = b["edges"]
        end = (
            {
                "kind": "branch",
                "condition": ident("_condition"),
                "yes": edges[0]["block"],
                "no": edges[1]["block"],
            }
            if len(edges) == 2
            else {"kind": "jump", "target": edges[0]["block"]}
            if edges
            else {
                "kind": "return",
                "arguments": [call(ident("unpack"), ident(names[roles["returnRegister"]]))],
            }
        )
        blocks[b["key"]] = {"body": output, "terminator": end}
    environment = {
        "type": "LogicalExpression",
        "operator": "or",
        "left": {
            "type": "LogicalExpression",
            "operator": "and",
            "left": ident("getfenv"),
            "right": call(ident("getfenv")),
        },
        "right": ident("_ENV"),
    }
    body = [
        local(["environment"], [environment]),
        local(
            ["unpack"],
            [
                {
                    "type": "LogicalExpression",
                    "operator": "or",
                    "left": ident("unpack"),
                    "right": member(ident("table"), "unpack"),
                }
            ],
        ),
        local(["initialArguments"], [table([{"type": "VarargLiteral", "value": "..."}])]),
        local(["functions"], [table()]),
        local(["closures"], [table()]),
    ]
    for arity in sorted({f["arity"] for f in cfg["factories"].values()}):
        arguments = (
            [{"type": "VarargLiteral", "value": "..."}]
            if arity < 0
            else [ident("argument" + str(i + 1)) for i in range(arity)]
        )
        closure = function(arguments, [returning(call(ident("fn"), ident("captures"), *arguments))])
        body.append(
            assign(
                member(ident("closures"), "vararg" if arity < 0 else "arity" + str(arity)),
                function([ident("fn"), ident("captures")], [returning(closure)]),
            )
        )
    facts = {}
    for state, graph in cfg["functions"].items():
        statements = [
            local(["arguments"], [table([{"type": "VarargLiteral", "value": "..."}])]),
            local(
                ["_pc", "_condition"] + [names[v["_binding"]] for v in registers], [literal(state)]
            ),
        ]
        statements.extend(
            {
                "type": "AssignmentStatement",
                "variables": convert(s["variables"]),
                "init": convert(s["init"]),
            }
            for s in initialization
            if s["init"]
        )
        statements.extend(structure(blocks, graph))
        body.append(
            assign(
                member(ident("functions"), functions[state]),
                function(
                    [ident("upvalues"), {"type": "VarargLiteral", "value": "..."}], statements
                ),
            )
        )
    arity = min(cfg["entries"][cfg["main"]]["arities"])
    body.append(
        returning(
            call(
                call(
                    member(ident("closures"), "vararg" if arity < 0 else "arity" + str(arity)),
                    member(ident("functions"), "main"),
                    table(),
                ),
                call(ident("unpack"), ident("initialArguments")),
            )
        )
    )
    replacement = function([{"type": "VarargLiteral", "value": "..."}], body)
    ast = transform(
        cfg["ast"],
        lambda n: (
            call(replacement, {"type": "VarargLiteral", "value": "..."})
            if n is cfg["invocation"]
            else n
        ),
    )
    return ast, {"functions": len(functions), "blocks": len(blocks), "registers": len(registers)}
