from __future__ import annotations

import math

from .lexical import encode_string_literal


def expression(node):
    kind = node["type"]
    if kind == "Identifier":
        return node["name"]
    if kind == "StringLiteral":
        return encode_string_literal(node["value"].encode("latin1"))
    if kind == "NumericLiteral":
        value = float(node["value"])
        if math.isnan(value):
            return "(0/0)"
        if math.isinf(value):
            return "(-1/0)" if value < 0 else "(1/0)"
        if value == 0 and math.copysign(1, value) < 0:
            return "-0.0"
        return str(int(value)) if value.is_integer() and abs(value) <= 2**53 else repr(value)
    if kind == "NilLiteral":
        return "nil"
    if kind == "BooleanLiteral":
        return "true" if node["value"] else "false"
    if kind == "VarargLiteral":
        return "..."
    if kind == "ParenthesizedExpression":
        return "(" + expression(node["expression"]) + ")"
    if kind in {"BinaryExpression", "LogicalExpression"}:
        return (
            "("
            + expression(node["left"])
            + " "
            + node["operator"]
            + " "
            + expression(node["right"])
            + ")"
        )
    if kind == "UnaryExpression":
        return (
            "("
            + node["operator"]
            + (" " if node["operator"] == "not" else "")
            + expression(node["argument"])
            + ")"
        )
    if kind == "IndexExpression":
        return prefix(node["base"]) + "[" + expression(node["index"]) + "]"
    if kind == "MemberExpression":
        return prefix(node["base"]) + node["indexer"] + expression(node["identifier"])
    if kind == "CallExpression":
        base = prefix(node["base"])
        return base + "(" + ", ".join(expression(item) for item in node["arguments"]) + ")"
    if kind == "TableConstructorExpression":
        values = []
        for item in node["fields"]:
            if item["type"] == "TableValue":
                values.append(expression(item["value"]))
            elif item["type"] == "TableKeyString":
                values.append(expression(item["key"]) + " = " + expression(item["value"]))
            else:
                values.append("[" + expression(item["key"]) + "] = " + expression(item["value"]))
        return "{" + ", ".join(values) + "}"
    if kind == "FunctionDeclaration":
        return (
            "function("
            + ", ".join(expression(item) for item in node["parameters"])
            + ")\n"
            + block(node["body"], 1)
            + "\nend"
        )
    raise ValueError(f"Unsupported expression: {kind}")


def block(nodes, depth=0):
    lines = []
    pad = "    " * depth
    for node in nodes:
        kind = node["type"]
        if kind in {"AssignmentStatement", "LocalStatement"}:
            text = ("local " if kind == "LocalStatement" else "") + ", ".join(
                expression(value) for value in node["variables"]
            )
            if node["init"]:
                text += " = " + ", ".join(expression(value) for value in node["init"])
            lines.extend(pad + line for line in (text + ";").splitlines())
        elif kind == "CompoundAssignmentStatement":
            lines.append(
                pad
                + expression(node["variable"])
                + " "
                + node["operator"]
                + "= "
                + expression(node["value"])
                + ";"
            )
        elif kind == "CallStatement":
            lines.extend(pad + line for line in (expression(node["expression"]) + ";").splitlines())
        elif kind == "ReturnStatement":
            lines.extend(
                pad + line
                for line in (
                    "return"
                    + (
                        " " + ", ".join(expression(value) for value in node["arguments"])
                        if node["arguments"]
                        else ""
                    )
                    + ";"
                ).splitlines()
            )
        elif kind in {"BreakStatement", "ContinueStatement"}:
            lines.append(pad + ("break" if kind == "BreakStatement" else "continue") + ";")
        elif kind == "FunctionDeclaration":
            lines.append(
                pad
                + ("local " if node.get("isLocal") else "")
                + "function "
                + expression(node["identifier"])
                + "("
                + ", ".join(expression(value) for value in node["parameters"])
                + ")"
            )
            lines.append(block(node["body"], depth + 1))
            lines.append(pad + "end")
        elif kind == "IfStatement":
            for index, clause in enumerate(node["clauses"]):
                lines.append(
                    pad
                    + (
                        "else"
                        if "condition" not in clause
                        else ("if " if index == 0 else "elseif ")
                        + expression(clause["condition"])
                        + " then"
                    )
                )
                lines.append(block(clause["body"], depth + 1))
            lines.append(pad + "end")
        elif kind in {
            "WhileStatement",
            "RepeatStatement",
            "DoStatement",
            "ForNumericStatement",
            "ForGenericStatement",
        }:
            if kind == "WhileStatement":
                start, end = "while " + expression(node["condition"]) + " do", "end"
            elif kind == "RepeatStatement":
                start, end = "repeat", "until " + expression(node["condition"])
            elif kind == "DoStatement":
                start, end = "do", "end"
            elif kind == "ForNumericStatement":
                start = (
                    "for "
                    + expression(node["variable"])
                    + " = "
                    + expression(node["start"])
                    + ", "
                    + expression(node["end"])
                    + (", " + expression(node["step"]) if node.get("step") else "")
                    + " do"
                )
                end = "end"
            else:
                start, end = (
                    "for "
                    + ", ".join(expression(value) for value in node["variables"])
                    + " in "
                    + ", ".join(expression(value) for value in node["iterators"])
                    + " do",
                    "end",
                )
            lines.extend([pad + start, block(node["body"], depth + 1), pad + end])
        else:
            raise ValueError(f"Unsupported statement: {kind}")
    return "\n".join(line for line in lines if line)


def emit(ast):
    return block(ast["body"]) + "\n"


def prefix(node):
    value = expression(node)
    return (
        value
        if node["type"]
        in {
            "Identifier",
            "IndexExpression",
            "MemberExpression",
            "CallExpression",
            "ParenthesizedExpression",
        }
        else "(" + value + ")"
    )
