from __future__ import annotations

from .lexical import Limits, tokenize


class ParseError(ValueError):
    pass


class Parser:
    precedence = {
        "or": (1, 2),
        "and": (2, 3),
        "<": (3, 4),
        ">": (3, 4),
        "<=": (3, 4),
        ">=": (3, 4),
        "~=": (3, 4),
        "==": (3, 4),
        "..": (4, 4),
        "+": (5, 6),
        "-": (5, 6),
        "*": (6, 7),
        "/": (6, 7),
        "//": (6, 7),
        "%": (6, 7),
        "^": (8, 8),
    }

    def __init__(self, source, limits=None):
        self.tokens = [
            t
            for t in tokenize(
                source,
                limits=limits
                or Limits(max_source_chars=16 * 1024 * 1024, max_literal_bytes=16 * 1024 * 1024),
            )
            if t.kind not in {"comment", "whitespace"}
        ]
        self.pos = 0
        self.depth = 0

    def at(self, *values):
        return self.tokens[self.pos].text in values

    def take(self, value=None):
        token = self.tokens[self.pos]
        if value is not None and token.text != value:
            raise ParseError(
                f"Expected {value!r}, got {token.text!r} at {token.line}:{token.column}"
            )
        self.pos += 1
        return token

    def name(self):
        token = self.take()
        if token.kind != "identifier" and token.text not in {"type", "export"}:
            raise ParseError(f"Expected identifier at {token.line}:{token.column}")
        return {"type": "Identifier", "name": token.text}

    def block(self, stop=()):
        self.depth += 1
        if self.depth > 256:
            raise ParseError("Block nesting limit exceeded")
        result = []
        while not self.at(*stop, ""):
            if self.at(";"):
                self.take()
            else:
                result.append(self.statement())
        self.depth -= 1
        return result

    def values(self):
        result = [self.expression()]
        while self.at(","):
            self.take()
            result.append(self.expression())
        return result

    def function(self, identifier=None, local=False):
        self.take("(")
        parameters = []
        while not self.at(")"):
            parameters.append(self.expression() if self.at("...") else self.name())
            if not self.at(","):
                break
            self.take()
        self.take(")")
        body = self.block(("end",))
        self.take("end")
        return {
            "type": "FunctionDeclaration",
            "identifier": identifier,
            "isLocal": local,
            "parameters": parameters,
            "body": body,
        }

    def statement(self):
        if self.at("local"):
            self.take()
            if self.at("function"):
                self.take()
                return self.function(self.name(), True)
            names = [self.name()]
            while self.at(","):
                self.take()
                names.append(self.name())
            initial = []
            if self.at("="):
                self.take()
                initial = self.values()
            return {"type": "LocalStatement", "variables": names, "init": initial}
        if self.at("function"):
            self.take()
            name = self.name()
            while self.at(".", ":"):
                op = self.take().text
                name = {
                    "type": "MemberExpression",
                    "base": name,
                    "indexer": op,
                    "identifier": self.name(),
                }
            return self.function(name)
        if self.at("return"):
            self.take()
            values = [] if self.at("end", "else", "elseif", "until", ";", "") else self.values()
            return {"type": "ReturnStatement", "arguments": values}
        if self.at("break", "continue"):
            return {
                "type": "BreakStatement" if self.take().text == "break" else "ContinueStatement"
            }
        if self.at("if"):
            self.take()
            clauses = []
            while True:
                condition = self.expression()
                self.take("then")
                clauses.append(
                    {
                        "type": "IfClause" if not clauses else "ElseifClause",
                        "condition": condition,
                        "body": self.block(("elseif", "else", "end")),
                    }
                )
                if not self.at("elseif"):
                    break
                self.take()
            if self.at("else"):
                self.take()
                clauses.append({"type": "ElseClause", "body": self.block(("end",))})
            self.take("end")
            return {"type": "IfStatement", "clauses": clauses}
        if self.at("while"):
            self.take()
            condition = self.expression()
            self.take("do")
            body = self.block(("end",))
            self.take("end")
            return {"type": "WhileStatement", "condition": condition, "body": body}
        if self.at("repeat"):
            self.take()
            body = self.block(("until",))
            self.take("until")
            return {"type": "RepeatStatement", "body": body, "condition": self.expression()}
        if self.at("do"):
            self.take()
            body = self.block(("end",))
            self.take("end")
            return {"type": "DoStatement", "body": body}
        if self.at("for"):
            self.take()
            names = [self.name()]
            if self.at("="):
                self.take()
                first = self.expression()
                self.take(",")
                last = self.expression()
                step = None
                if self.at(","):
                    self.take()
                    step = self.expression()
                node = {
                    "type": "ForNumericStatement",
                    "variable": names[0],
                    "start": first,
                    "end": last,
                    "step": step,
                }
            else:
                while self.at(","):
                    self.take()
                    names.append(self.name())
                self.take("in")
                node = {
                    "type": "ForGenericStatement",
                    "variables": names,
                    "iterators": self.values(),
                }
            self.take("do")
            node["body"] = self.block(("end",))
            self.take("end")
            return node
        first = self.expression()
        if self.at("=", ","):
            variables = [first]
            while self.at(","):
                self.take()
                variables.append(self.expression())
            self.take("=")
            return {"type": "AssignmentStatement", "variables": variables, "init": self.values()}
        if self.at("+=", "-=", "*=", "/=", "//=", "%=", "^=", "..="):
            op = self.take().text[:-1]
            return {
                "type": "CompoundAssignmentStatement",
                "variable": first,
                "operator": op,
                "value": self.expression(),
            }
        if first["type"] not in {"CallExpression", "TableCallExpression", "StringCallExpression"}:
            token = self.tokens[self.pos]
            raise ParseError(f"Expected assignment or call at {token.line}:{token.column}")
        return {"type": "CallStatement", "expression": first}

    def expression(self, minimum=0):
        token = self.take()
        text = token.text
        if token.kind == "number":
            left = {"type": "NumericLiteral", "value": token.value}
        elif token.kind == "string":
            left = {"type": "StringLiteral", "value": token.value.decode("latin1")}
        elif text in {"nil", "true", "false"}:
            left = {
                "type": "NilLiteral" if text == "nil" else "BooleanLiteral",
                "value": None if text == "nil" else text == "true",
            }
        elif text == "...":
            left = {"type": "VarargLiteral", "value": "..."}
        elif text in {"-", "#", "not"}:
            left = {"type": "UnaryExpression", "operator": text, "argument": self.expression(7)}
        elif text == "function":
            left = self.function()
        elif text == "(":
            left = {"type": "ParenthesizedExpression", "expression": self.expression()}
            self.take(")")
        elif text == "{":
            fields = []
            while not self.at("}"):
                if self.at("["):
                    self.take()
                    key = self.expression()
                    self.take("]")
                    self.take("=")
                    fields.append({"type": "TableKey", "key": key, "value": self.expression()})
                elif (
                    self.tokens[self.pos].kind == "identifier" or self.at("type", "export")
                ) and self.tokens[self.pos + 1].text == "=":
                    key = self.name()
                    self.take("=")
                    fields.append(
                        {"type": "TableKeyString", "key": key, "value": self.expression()}
                    )
                else:
                    fields.append({"type": "TableValue", "value": self.expression()})
                if not self.at(",", ";"):
                    break
                self.take()
            self.take("}")
            left = {"type": "TableConstructorExpression", "fields": fields}
        elif token.kind == "identifier" or text in {"type", "export"}:
            left = {"type": "Identifier", "name": text}
        else:
            raise ParseError(f"Unexpected {text!r} at {token.line}:{token.column}")
        while True:
            if self.at("[", ".", ":", "(", "{") or self.tokens[self.pos].kind == "string":
                if self.at("["):
                    self.take()
                    index = self.expression()
                    self.take("]")
                    left = {"type": "IndexExpression", "base": left, "index": index}
                elif self.at(".", ":"):
                    op = self.take().text
                    left = {
                        "type": "MemberExpression",
                        "base": left,
                        "indexer": op,
                        "identifier": self.name(),
                    }
                elif self.at("("):
                    self.take()
                    arguments = [] if self.at(")") else self.values()
                    self.take(")")
                    left = {"type": "CallExpression", "base": left, "arguments": arguments}
                elif self.at("{"):
                    left = {
                        "type": "CallExpression",
                        "base": left,
                        "arguments": [self.expression(9)],
                    }
                else:
                    argument = self.take()
                    left = {
                        "type": "CallExpression",
                        "base": left,
                        "arguments": [
                            {"type": "StringLiteral", "value": argument.value.decode("latin1")}
                        ],
                    }
                continue
            pair = self.precedence.get(self.tokens[self.pos].text)
            if pair is None or pair[0] < minimum:
                break
            op = self.take().text
            left = {
                "type": "LogicalExpression" if op in {"and", "or"} else "BinaryExpression",
                "operator": op,
                "left": left,
                "right": self.expression(pair[1]),
            }
        return left


def parse(source):
    parser = Parser(source)
    body = parser.block()
    if parser.tokens[parser.pos].kind != "eof":
        raise ParseError("Unexpected trailing source")
    ast = {"type": "Chunk", "body": body}

    def normalize(value):
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if not isinstance(value, dict):
            return value
        value = {name: normalize(item) for name, item in value.items()}
        if value.get("type") == "ParenthesizedExpression" and value["expression"]["type"] not in {
            "CallExpression",
            "VarargLiteral",
        }:
            return value["expression"]
        return value

    return normalize(ast)
