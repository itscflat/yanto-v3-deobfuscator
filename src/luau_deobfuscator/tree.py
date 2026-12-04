from __future__ import annotations

from dataclasses import dataclass, field


def walk(node):
    if isinstance(node, dict):
        yield node
        for name, value in node.items():
            if not name.startswith("_") and name not in {"range", "loc", "raw"}:
                yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def transform(node, callback):
    if isinstance(node, list):
        return [transform(value, callback) for value in node]
    if not isinstance(node, dict):
        return node
    result = callback(node)
    if result is not node:
        return result
    for name, value in list(node.items()):
        if not name.startswith("_") and isinstance(value, (dict, list)):
            node[name] = transform(value, callback)
    return node


@dataclass
class Scope:
    parent: Scope | None
    kind: str
    body: list
    names: dict = field(default_factory=dict)


@dataclass
class Binding:
    id: int
    name: str
    scope: Scope
    kind: str
    node: dict
    initializer: dict | None = None
    statement: dict | None = None
    references: list = field(default_factory=list)


def bind(ast):
    bindings = []
    scopes = []
    globals_ = []

    def declare(node, scope, kind, initializer=None, statement=None):
        item = Binding(len(bindings), node["name"], scope, kind, node, initializer, statement)
        node["_binding"] = item.id
        bindings.append(item)
        scope.names[item.name] = item
        return item

    def reference(node, scope):
        current = scope
        while current:
            if node["name"] in current.names:
                item = current.names[node["name"]]
                node["_binding"] = item.id
                item.references.append(node)
                return
            current = current.parent
        node.pop("_binding", None)
        globals_.append(node)

    def expression(node, scope):
        if not node:
            return
        if isinstance(node, list):
            for item in node:
                expression(item, scope)
            return
        kind = node.get("type")
        if kind == "Identifier":
            reference(node, scope)
        elif kind == "FunctionDeclaration":
            inner = Scope(scope, "function", node["body"])
            scopes.append(inner)
            if (
                node.get("identifier", {}).get("indexer") == ":"
                if node.get("identifier")
                else False
            ):
                declare({"type": "Identifier", "name": "self"}, inner, "parameter")
            for param in node["parameters"]:
                if param["type"] == "Identifier":
                    declare(param, inner, "parameter")
            statements(node["body"], inner)
        elif kind == "MemberExpression":
            expression(node["base"], scope)
        elif kind == "TableKeyString":
            expression(node["value"], scope)
        else:
            for name, value in node.items():
                if not name.startswith("_") and isinstance(value, (dict, list)):
                    expression(value, scope)

    def child(body, parent, kind="block"):
        scope = Scope(parent, kind, body)
        scopes.append(scope)
        return scope

    def statements(body, scope):
        for node in body:
            kind = node["type"]
            if kind == "LocalStatement":
                expression(node["init"], scope)
                for index, variable in enumerate(node["variables"]):
                    declare(
                        variable,
                        scope,
                        "local",
                        node["init"][index] if index < len(node["init"]) else None,
                        node,
                    )
            elif kind == "FunctionDeclaration":
                if node.get("identifier"):
                    if node.get("isLocal"):
                        declare(node["identifier"], scope, "function", node, node)
                    else:
                        expression(node["identifier"], scope)
                expression(node, scope)
            elif kind == "IfStatement":
                for clause in node["clauses"]:
                    expression(clause.get("condition"), scope)
                    statements(clause["body"], child(clause["body"], scope))
            elif kind == "RepeatStatement":
                inner = child(node["body"], scope, "loop")
                statements(node["body"], inner)
                expression(node["condition"], inner)
            elif kind in {"DoStatement", "WhileStatement"}:
                expression(node.get("condition"), scope)
                statements(node["body"], child(node["body"], scope))
            elif kind in {"ForNumericStatement", "ForGenericStatement"}:
                for name in ("start", "end", "step", "iterators"):
                    expression(node.get(name), scope)
                inner = child(node["body"], scope, "loop")
                for variable in node.get("variables", [node.get("variable")]):
                    declare(variable, inner, "iterator")
                statements(node["body"], inner)
            else:
                expression(node, scope)

    root = child(ast["body"], None, "chunk")
    statements(ast["body"], root)
    return bindings, scopes, globals_


def identifier(name):
    return {"type": "Identifier", "name": name}


def literal(value):
    return {
        "type": "NilLiteral"
        if value is None
        else "BooleanLiteral"
        if isinstance(value, bool)
        else "NumericLiteral"
        if isinstance(value, (int, float))
        else "StringLiteral",
        "value": value,
    }
