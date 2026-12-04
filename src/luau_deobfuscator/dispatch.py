from __future__ import annotations

from copy import deepcopy

from .graphs import analyze
from .transforms import parents, simplify
from .tree import bind, literal, walk


def extract(input_ast):
    ast = simplify(deepcopy(input_ast))
    bindings, _, _ = bind(ast)
    links = parents(ast)
    candidates = []
    for fn in walk(ast):
        if fn.get("type") != "FunctionDeclaration":
            continue
        for loop in fn["body"]:
            if loop["type"] != "WhileStatement" or loop["condition"]["type"] != "Identifier":
                continue
            pc = loop["condition"].get("_binding")
            count = sum(
                node.get("type") == "IfClause"
                and node.get("condition", {}).get("type") == "BinaryExpression"
                and node["condition"]["left"].get("_binding") == pc
                and node["condition"]["right"].get("type") == "NumericLiteral"
                for node in walk(loop)
            )
            if count > 2:
                candidates.append((count, fn, loop))
    if not candidates:
        raise ValueError("No supported dispatcher found")
    _, fn, loop = max(candidates, key=lambda value: value[0])
    pc = loop["condition"]
    pc_id = pc["_binding"]
    parent = links[id(fn)][0]
    vmvar = (
        parent["variables"][parent["init"].index(fn)]
        if parent.get("type") in {"AssignmentStatement", "LocalStatement"}
        else fn.get("identifier")
    )
    if not vmvar:
        raise ValueError("VM binding missing")
    vm_id = vmvar["_binding"]

    def owner(node):
        node = links[id(node)][0]
        while node and node.get("type") != "FunctionDeclaration":
            node = links[id(node)][0]
        return node

    factories = {}
    for statement in walk(ast):
        if statement.get("type") not in {"AssignmentStatement", "LocalStatement"}:
            continue
        for index, value in enumerate(statement["init"]):
            if index >= len(statement["variables"]):
                continue
            variable = statement["variables"][index]
            if (
                value.get("type") != "FunctionDeclaration"
                or not value["parameters"]
                or variable.get("type") != "Identifier"
                or variable.get("_binding") == vm_id
            ):
                continue
            calls = [
                node
                for node in walk(value)
                if node.get("type") == "CallExpression"
                and node["base"].get("_binding") == vm_id
                and node["arguments"]
                and node["arguments"][0].get("_binding") == value["parameters"][0].get("_binding")
            ]
            if not calls:
                continue
            inner = owner(calls[0])
            factories[variable["_binding"]] = {
                "name": variable["name"],
                "binding": variable["_binding"],
                "arity": -1
                if any(p["type"] == "VarargLiteral" for p in inner["parameters"])
                else len(inner["parameters"]),
            }
    blocks = []

    def threshold(condition):
        if condition.get("type") != "BinaryExpression":
            return None
        left, right, op = condition["left"], condition["right"], condition["operator"]
        if right.get("_binding") == pc_id and left.get("type") == "NumericLiteral":
            left, right = right, left
            op = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}.get(op)
        if (
            left.get("_binding") != pc_id
            or right.get("type") != "NumericLiteral"
            or op not in {"<", "<=", ">", ">="}
        ):
            return None
        return right["value"] + (1 if op in {"<=", ">"} else 0), op in {">", ">="}

    def split(body, lo=None, hi=None):
        if (
            len(body) == 1
            and body[0]["type"] == "IfStatement"
            and all(
                clause["type"] == "ElseClause" or threshold(clause["condition"])
                for clause in body[0]["clauses"]
            )
        ):
            for clause in body[0]["clauses"]:
                if clause["type"] == "ElseClause":
                    split(clause["body"], lo, hi)
                    return
                cut, invert = threshold(clause["condition"])
                yeslo = max(lo, cut) if lo is not None else cut
                yeshi = min(hi, cut) if hi is not None else cut
                first, last = (yeslo, hi) if invert else (lo, yeshi)
                if first is None or last is None or first < last:
                    split(clause["body"], first, last)
                if invert:
                    hi = yeshi
                else:
                    lo = yeslo
            raise ValueError("Incomplete dispatcher branch")
        blocks.append({"lo": lo, "hi": hi, "body": body})

    split(loop["body"])
    blocks.sort(key=lambda block: -float("inf") if block["lo"] is None else block["lo"])
    for index, block in enumerate(blocks):
        block["key"] = f"block_{index}"

    def block_for(state):
        return next(
            block
            for block in blocks
            if (block["lo"] is None or state >= block["lo"])
            and (block["hi"] is None or state < block["hi"])
        )

    entries = {}
    main = None

    def add(state, factory):
        if isinstance(state, bool) or not isinstance(state, (int, float)):
            return
        entry = entries.setdefault(
            state, {"state": state, "block": block_for(state)["key"], "arities": set()}
        )
        entry["arities"].add(factory["arity"])
        return entry

    for node in walk(ast):
        if (
            node.get("type") != "CallExpression"
            or node["base"].get("_binding") not in factories
            or not node["arguments"]
            or node["arguments"][0].get("type") != "NumericLiteral"
        ):
            continue
        current = node
        while current and current is not fn:
            current = links[id(current)][0]
        if current is None:
            main = node["arguments"][0]["value"]
            add(main, factories[node["base"]["_binding"]])

    def resolve(block, initial=None):
        values = {} if initial is None else {pc_id: literal(initial)}
        for statement in block["body"]:
            values_ = (
                [simplify(value, values) for value in statement["init"]]
                if statement["type"] in {"AssignmentStatement", "LocalStatement"}
                else [simplify(statement, values)]
            )
            for value in values_:
                for node in walk(value):
                    if (
                        node.get("type") == "CallExpression"
                        and node["base"].get("_binding") in factories
                        and node["arguments"]
                        and node["arguments"][0].get("type") == "NumericLiteral"
                    ):
                        add(node["arguments"][0]["value"], factories[node["base"]["_binding"]])
            if statement["type"] in {"AssignmentStatement", "LocalStatement"}:
                for index, target in enumerate(statement["variables"]):
                    if target["type"] == "Identifier":
                        values[target["_binding"]] = (
                            values_[index] if index < len(values_) else literal(None)
                        )
        block["finalPc"] = values.get(pc_id, pc)
        block["edges"] = []
        block.pop("dynamic", None)

        def edge(value):
            kind = value["type"]
            if kind == "NumericLiteral":
                block["edges"].append(
                    {"state": value["value"], "block": block_for(value["value"])["key"]}
                )
            elif (
                kind == "LogicalExpression"
                and value["operator"] == "or"
                and value["left"].get("type") == "LogicalExpression"
                and value["left"]["operator"] == "and"
                and value["left"]["right"]["type"] == value["right"]["type"] == "NumericLiteral"
            ):
                edge(value["left"]["right"])
                edge(value["right"])
            elif (
                kind == "NilLiteral"
                or kind == "BooleanLiteral"
                and value["value"] is False
                or kind == "IndexExpression"
            ):
                pass
            else:
                block["dynamic"] = value

        edge(block["finalPc"])

    for block in blocks:
        resolve(block)
    incoming = {block["key"]: set() for block in blocks}
    for entry in entries.values():
        incoming[entry["block"]].add(entry["state"])
    for block in blocks:
        for edge in block["edges"]:
            incoming[edge["block"]].add(edge["state"])
    for block in blocks:
        block["incoming"] = list(incoming[block["key"]])
        if len(block["incoming"]) == 1:
            resolve(block, block["incoming"][0])
    host = owner(fn)
    if not host:
        raise ValueError("VM host missing")
    invocation = links[id(host)][0]
    if invocation.get("type") != "CallExpression" or invocation["base"] is not host:
        raise ValueError("Unsupported VM host invocation")
    roles = {}
    for param, argument in zip(host["parameters"], invocation["arguments"]):
        names = {
            node["name"]
            for node in walk(argument)
            if node.get("type") == "Identifier" and "_binding" not in node
        }
        role = (
            "environment"
            if names & {"getfenv", "_ENV", "_G"}
            else "unpack"
            if "unpack" in names
            else next(
                (
                    name
                    for name in ["newproxy", "setmetatable", "getmetatable", "select"]
                    if name in names
                ),
                None,
            )
        )
        if argument.get("type") == "TableConstructorExpression" and any(
            field["value"].get("type") == "VarargLiteral" for field in argument["fields"]
        ):
            role = "initialArguments"
        if role:
            roles[role] = param["_binding"]
    params = fn["parameters"]
    stores = {}
    for node in walk(loop):
        if (
            node.get("type") == "IndexExpression"
            and node["base"].get("type") == "Identifier"
            and node["index"].get("type") == "IndexExpression"
            and node["index"]["base"].get("_binding") == params[2].get("_binding")
        ):
            index = node["base"]["_binding"]
            stores[index] = stores.get(index, 0) + 1
    if not stores:
        raise ValueError("Unsupported capture storage")
    roles["cellStore"] = max(stores, key=stores.get)
    for statement in walk(host):
        if statement.get("type") not in {"AssignmentStatement", "LocalStatement"}:
            continue
        for variable, value in zip(statement["variables"], statement["init"]):
            if (
                variable.get("type") != "Identifier"
                or value.get("type") != "FunctionDeclaration"
                or variable.get("_binding") == vm_id
                or variable.get("_binding") in factories
            ):
                continue
            body = value["body"]
            if (
                not value["parameters"]
                and body
                and body[-1]["type"] == "ReturnStatement"
                and body[-1]["arguments"]
                and body[-1]["arguments"][0]["type"] == "Identifier"
            ):
                roles["allocation"] = variable["_binding"]
            if len(value["parameters"]) == 1 and body:
                if (
                    body[0]["type"] == "AssignmentStatement"
                    and len(body) > 1
                    and body[1]["type"] == "IfStatement"
                ):
                    roles["releaseCell"] = variable["_binding"]
                if body[0]["type"] == "ForNumericStatement":
                    roles["retainCaptures"] = variable["_binding"]
                if any(item["type"] == "WhileStatement" for item in body):
                    roles["releaseCaptures"] = variable["_binding"]
    returns = [statement for statement in fn["body"] if statement["type"] == "ReturnStatement"]
    ret = returns[-1]["arguments"][0] if returns and returns[-1]["arguments"] else None
    if (
        not ret
        or ret.get("type") != "CallExpression"
        or not ret["arguments"]
        or ret["arguments"][0].get("type") != "Identifier"
    ):
        raise ValueError("Unsupported VM return protocol")
    roles["returnRegister"] = ret["arguments"][0]["_binding"]
    for block in blocks:
        final = block["finalPc"]
        if final["type"] == "IndexExpression" and final["base"].get("_binding") != roles.get(
            "environment"
        ):
            block["dynamic"] = final
    graph = {
        block["key"]: {"successors": [edge["block"] for edge in block["edges"]]} for block in blocks
    }
    functions = {state: analyze(graph, entry["block"]) for state, entry in entries.items()}
    if any(block.get("dynamic") for block in blocks):
        raise ValueError("Unresolved VM program-counter target")
    if main is None:
        raise ValueError("Missing main entry")
    return {
        "ast": ast,
        "fn": fn,
        "loop": loop,
        "pc": pc_id,
        "blocks": blocks,
        "entries": entries,
        "main": main,
        "factories": factories,
        "roles": roles,
        "functions": functions,
        "host": host,
        "invocation": invocation,
        "bindings": bindings,
    }
