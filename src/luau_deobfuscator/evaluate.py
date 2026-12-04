from __future__ import annotations

import math


class Unsupported(ValueError):
    pass


class Flow(Exception):
    def __init__(self, kind, values=()):
        self.kind, self.values = kind, values


class Multi(tuple):
    pass


def first(value):
    return (value[0] if value else None) if isinstance(value, Multi) else value


def truth(value):
    return value is not None and value is not False


class Table:
    def __init__(self, values=None, meta=None, userdata=False):
        self.values = {}
        self.meta = meta
        self.userdata = userdata
        for key, value in (values or {}).items():
            self.set(key, value)

    @staticmethod
    def key(key):
        if key is None or isinstance(key, float) and math.isnan(key):
            raise Unsupported("Invalid table key")
        return ("boolean", key) if isinstance(key, bool) else key

    def get(self, key):
        return self.values.get(self.key(key))

    def set(self, key, value):
        key = self.key(key)
        if value is None:
            self.values.pop(key, None)
        else:
            self.values[key] = value

    def length(self):
        index = 1
        while self.get(index) is not None:
            index += 1
        return index - 1


class Scope:
    def __init__(self, parent=None):
        self.parent = parent
        self.values = {}
        self.varargs = Multi()

    def get(self, key):
        if key in self.values:
            return self.values[key]
        return self.parent.get(key) if self.parent else None

    def set(self, key, value):
        if key in self.values or self.parent is None:
            self.values[key] = value
        else:
            self.parent.set(key, value)


class Native:
    def __init__(self, name, function):
        self.name, self.function = name, function


class Closure:
    def __init__(self, node, scope):
        self.node, self.scope = node, scope


def key(node):
    return node.get("_binding", "global:" + node.get("name", ""))


class Evaluator:
    def __init__(
        self, max_steps=10_000_000, max_string_bytes=8 * 1024 * 1024, max_table_entries=200_000
    ):
        self.steps = 0
        self.max_steps = max_steps
        self.max_string_bytes = max_string_bytes
        self.max_table_entries = max_table_entries
        self.global_scope = Scope()
        self.globals = Table()
        self.stdlib()

    def tick(self):
        self.steps += 1
        if self.steps > self.max_steps:
            raise Unsupported("Data interpreter step budget exceeded")

    def string(self, value):
        if not isinstance(value, str) or len(value) > self.max_string_bytes:
            raise Unsupported("Invalid or oversized data string")
        return value

    def get(self, table, index):
        self.tick()
        if not isinstance(table, Table):
            raise Unsupported("Non-table data access")
        if table is self.globals and index not in table.values:
            raise Unsupported("Unknown environment access blocked")
        value = table.get(index)
        if value is None and table.meta:
            fallback = table.meta.get("__index")
            if isinstance(fallback, Table):
                return self.get(fallback, index)
            if fallback:
                return first(self.call(fallback, [table, index]))
        return value

    def set(self, table, index, value):
        self.tick()
        if not isinstance(table, Table):
            raise Unsupported("Non-table data write")
        if table.get(index) is None and table.meta and table.meta.get("__newindex"):
            setter = table.meta.get("__newindex")
            if isinstance(setter, Table):
                return self.set(setter, index, value)
            self.call(setter, [table, index, value])
        else:
            if index not in table.values and len(table.values) >= self.max_table_entries:
                raise Unsupported("Table entry limit exceeded")
            table.set(index, value)

    def binary(self, operator, left, right):
        self.tick()
        methods = {
            "+": "__add",
            "-": "__sub",
            "*": "__mul",
            "/": "__div",
            "//": "__idiv",
            "%": "__mod",
            "^": "__pow",
            "..": "__concat",
            "<": "__lt",
            "<=": "__le",
            "==": "__eq",
        }
        for table in (left, right):
            if (
                isinstance(table, Table)
                and table.meta
                and operator in methods
                and table.meta.get(methods[operator])
            ):
                return first(self.call(table.meta.get(methods[operator]), [left, right]))
        try:
            if operator == "==":
                return (
                    type(left) is type(right) and left == right
                    if isinstance(left, bool) or isinstance(right, bool)
                    else left == right
                )
            if operator == "~=":
                return not self.binary("==", left, right)
            if operator == "<":
                return left < right
            if operator == "<=":
                return left <= right
            if operator == ">":
                return self.binary("<", right, left)
            if operator == ">=":
                return self.binary("<=", right, left)
            if operator == "..":
                return self.string(self.to_string(left) + self.to_string(right))
            if (
                isinstance(left, bool)
                or isinstance(right, bool)
                or not isinstance(left, (int, float))
                or not isinstance(right, (int, float))
            ):
                raise Unsupported("Non-numeric data arithmetic")
            left, right = float(left), float(right)
            if operator == "+":
                return left + right
            if operator == "-":
                return left - right
            if operator == "*":
                return left * right
            if operator == "/":
                return left / right
            if operator == "//":
                return math.floor(left / right)
            if operator == "%":
                return left - math.floor(left / right) * right
            if operator == "^" and abs(right) <= 1024:
                return left**right
        except (ArithmeticError, TypeError, ValueError) as error:
            raise Unsupported("Invalid data arithmetic") from error
        raise Unsupported("Unsupported data operator " + operator)

    def arguments(self, nodes, scope):
        result = []
        for index, node in enumerate(nodes):
            value = self.expression(node, scope)
            result.extend(
                value if index == len(nodes) - 1 and isinstance(value, Multi) else [first(value)]
            )
        return result

    def expression(self, node, scope=None):
        self.tick()
        scope = scope or self.global_scope
        kind = node["type"]
        if kind.endswith("Literal"):
            return scope.varargs if kind == "VarargLiteral" else node.get("value")
        if kind == "Identifier":
            if "_binding" in node:
                return scope.get(key(node))
            if node["name"] not in self.globals.values:
                raise Unsupported("Unknown application global blocked: " + node["name"])
            return self.globals.get(node["name"])
        if kind == "ParenthesizedExpression":
            return first(self.expression(node["expression"], scope))
        if kind == "FunctionDeclaration":
            return Closure(node, scope)
        if kind == "MemberExpression":
            return self.get(first(self.expression(node["base"], scope)), node["identifier"]["name"])
        if kind == "IndexExpression":
            return self.get(
                first(self.expression(node["base"], scope)),
                first(self.expression(node["index"], scope)),
            )
        if kind == "TableConstructorExpression":
            table, index = Table(), 1
            for position, field in enumerate(node["fields"]):
                value = self.expression(field["value"], scope)
                if field["type"] == "TableValue":
                    items = (
                        value
                        if position == len(node["fields"]) - 1 and isinstance(value, Multi)
                        else [first(value)]
                    )
                    for item in items:
                        self.set(table, index, item)
                        index += 1
                else:
                    name = (
                        field["key"]["name"]
                        if field["type"] == "TableKeyString"
                        else first(self.expression(field["key"], scope))
                    )
                    self.set(table, name, first(value))
            return table
        if kind in {"BinaryExpression", "LogicalExpression"}:
            left = first(self.expression(node["left"], scope))
            op = node["operator"]
            if op == "and":
                return first(self.expression(node["right"], scope)) if truth(left) else left
            if op == "or":
                return left if truth(left) else first(self.expression(node["right"], scope))
            return self.binary(op, left, first(self.expression(node["right"], scope)))
        if kind == "UnaryExpression":
            value = first(self.expression(node["argument"], scope))
            if node["operator"] == "not":
                return not truth(value)
            if node["operator"] == "#":
                return value.length() if isinstance(value, Table) else len(self.string(value))
            if node["operator"] == "-":
                return self.binary("-", 0, value)
        if kind == "CallExpression":
            base = node["base"]
            if base["type"] == "MemberExpression" and base["indexer"] == ":":
                receiver = first(self.expression(base["base"], scope))
                fn = self.get(receiver, base["identifier"]["name"])
            else:
                fn = first(self.expression(base, scope))
                receiver = None
            args = self.arguments(node["arguments"], scope)
            if base["type"] == "MemberExpression" and base["indexer"] == ":":
                args.insert(0, receiver)
            return self.call(fn, args)
        raise Unsupported("Unsupported data expression " + kind)

    def call(self, function, args):
        self.tick()
        if isinstance(function, Native):
            value = function.function(*args)
            return value if isinstance(value, Multi) else Multi([value])
        if isinstance(function, Table) and function.meta and function.meta.get("__call"):
            return self.call(function.meta.get("__call"), [function] + args)
        if not isinstance(function, Closure):
            raise Unsupported("Unknown application call blocked")
        scope = Scope(function.scope)
        position = 0
        for parameter in function.node["parameters"]:
            if parameter["type"] == "VarargLiteral":
                scope.varargs = Multi(args[position:])
            else:
                scope.values[key(parameter)] = args[position] if position < len(args) else None
                position += 1
        try:
            self.block(function.node["body"], scope)
        except Flow as result:
            if result.kind == "return":
                return Multi(result.values)
            raise
        return Multi()

    def target(self, node, scope):
        if node["type"] == "ParenthesizedExpression":
            return self.target(node["expression"], scope)
        if node["type"] == "Identifier":
            return (
                (lambda value: scope.set(key(node), value))
                if "_binding" in node
                else (lambda value: self.globals.set(node["name"], value))
            )
        table = first(self.expression(node["base"], scope))
        index = (
            node["identifier"]["name"]
            if node["type"] == "MemberExpression"
            else first(self.expression(node["index"], scope))
        )
        return lambda value: self.set(table, index, value)

    def block(self, nodes, scope=None):
        scope = scope or self.global_scope
        for node in nodes:
            self.statement(node, scope)

    def statement(self, node, scope):
        self.tick()
        kind = node["type"]
        if kind == "LocalStatement":
            values = self.arguments(node["init"], scope)
            for index, variable in enumerate(node["variables"]):
                scope.values[key(variable)] = values[index] if index < len(values) else None
        elif kind == "AssignmentStatement":
            targets = [self.target(variable, scope) for variable in node["variables"]]
            values = self.arguments(node["init"], scope)
            for index, setter in enumerate(targets):
                setter(values[index] if index < len(values) else None)
        elif kind == "CompoundAssignmentStatement":
            variable = node["variable"]
            if variable["type"] == "Identifier":
                old = first(self.expression(variable, scope))
                setter = self.target(variable, scope)
            else:
                table = first(self.expression(variable["base"], scope))
                index = (
                    variable["identifier"]["name"]
                    if variable["type"] == "MemberExpression"
                    else first(self.expression(variable["index"], scope))
                )
                old = self.get(table, index)

                def setter(value):
                    return self.set(table, index, value)

            setter(self.binary(node["operator"], old, first(self.expression(node["value"], scope))))
        elif kind == "FunctionDeclaration":
            if node.get("isLocal"):
                scope.values[key(node["identifier"])] = Closure(node, scope)
            else:
                self.target(node["identifier"], scope)(Closure(node, scope))
        elif kind == "CallStatement":
            self.expression(node["expression"], scope)
        elif kind == "ReturnStatement":
            raise Flow("return", self.arguments(node["arguments"], scope))
        elif kind in {"BreakStatement", "ContinueStatement"}:
            raise Flow("break" if kind == "BreakStatement" else "continue")
        elif kind == "DoStatement":
            self.block(node["body"], Scope(scope))
        elif kind == "IfStatement":
            for clause in node["clauses"]:
                if "condition" not in clause or truth(
                    first(self.expression(clause["condition"], scope))
                ):
                    self.block(clause["body"], Scope(scope))
                    break
        elif kind in {"WhileStatement", "RepeatStatement"}:
            while kind == "RepeatStatement" or truth(
                first(self.expression(node["condition"], scope))
            ):
                inner = Scope(scope)
                try:
                    self.block(node["body"], inner)
                except Flow as result:
                    if result.kind == "break":
                        break
                    if result.kind != "continue":
                        raise
                if kind == "RepeatStatement" and truth(
                    first(self.expression(node["condition"], inner))
                ):
                    break
                self.tick()
        elif kind == "ForNumericStatement":
            start = first(self.expression(node["start"], scope))
            end = first(self.expression(node["end"], scope))
            step = first(self.expression(node["step"], scope)) if node.get("step") else 1
            if (
                not all(
                    isinstance(v, (int, float)) and math.isfinite(v) for v in [start, end, step]
                )
                or step == 0
            ):
                raise Unsupported("Invalid data loop")
            value = start
            while value <= end if step > 0 else value >= end:
                inner = Scope(scope)
                inner.values[key(node["variable"])] = value
                try:
                    self.block(node["body"], inner)
                except Flow as result:
                    if result.kind == "break":
                        break
                    if result.kind != "continue":
                        raise
                value += step
                self.tick()
        elif kind == "ForGenericStatement":
            values = self.arguments(node["iterators"], scope)
            if len(values) == 1 and isinstance(values[0], Table):
                entries = list(values[0].values.items())
                for item in entries:
                    inner = Scope(scope)
                    for index, variable in enumerate(node["variables"]):
                        inner.values[key(variable)] = item[index] if index < 2 else None
                    try:
                        self.block(node["body"], inner)
                    except Flow as result:
                        if result.kind == "break":
                            break
                        if result.kind != "continue":
                            raise
                return
            if not values:
                raise Unsupported("Empty data iterator")
            iterator, state, current = (values + [None, None])[:3]
            while True:
                items = self.call(iterator, [state, current])
                current = items[0] if items else None
                if current is None:
                    break
                inner = Scope(scope)
                for index, variable in enumerate(node["variables"]):
                    inner.values[key(variable)] = items[index] if index < len(items) else None
                try:
                    self.block(node["body"], inner)
                except Flow as result:
                    if result.kind == "break":
                        break
                    if result.kind != "continue":
                        raise
        else:
            raise Unsupported("Unsupported data statement " + kind)

    @staticmethod
    def to_string(value):
        if value is None:
            return "nil"
        if value is True:
            return "true"
        if value is False:
            return "false"
        if isinstance(value, str):
            return value
        if isinstance(value, (int, float)):
            return str(int(value)) if float(value).is_integer() else format(value, ".14g")
        raise Unsupported("Unsupported data conversion")

    def stdlib(self):
        def native(name, fn):
            return Native(name, fn)

        def module(name, methods):
            return Table({key: native(name + "." + key, fn) for key, fn in methods.items()})

        def sub(value, start, end=None):
            value = self.string(value)
            n = len(value)
            start = int(start)
            end = n if end is None else int(end)
            start = start + n + 1 if start < 0 else start
            end = end + n + 1 if end < 0 else end
            return value[max(0, start - 1) : max(0, end)]

        def byte(value, start=1, end=None):
            return Multi(ord(ch) for ch in sub(value, start, start if end is None else end))

        def char(*values):
            if any(
                not isinstance(v, (int, float)) or int(v) != v or not 0 <= v <= 255 for v in values
            ):
                raise Unsupported("Invalid data character")
            return self.string("".join(chr(int(v)) for v in values))

        def insert(table, *args):
            position, value = (table.length() + 1, args[0]) if len(args) == 1 else args
            for index in range(table.length(), int(position) - 1, -1):
                self.set(table, index + 1, table.get(index))
            self.set(table, position, value)
            return Multi()

        def remove(table, position=None):
            position = table.length() if position is None else int(position)
            value = table.get(position)
            for index in range(position, table.length()):
                self.set(table, index, table.get(index + 1))
            self.set(table, table.length(), None)
            return value

        def concat(table, separator="", start=1, end=None):
            end = table.length() if end is None else int(end)
            separator = self.string(separator)
            values, size = [], 0
            for i in range(int(start), end + 1):
                self.tick()
                value = table.get(i)
                if not isinstance(value, (str, int, float)) or isinstance(value, bool):
                    raise Unsupported("Invalid data concat value")
                value = self.to_string(value)
                size += len(value) + (len(separator) if values else 0)
                if size > self.max_string_bytes:
                    raise Unsupported("Data string limit exceeded")
                values.append(value)
            return separator.join(values)

        def unpack(table, start=1, end=None):
            end = table.length() if end is None else int(end)
            if end - int(start) + 1 > self.max_table_entries:
                raise Unsupported("Data tuple limit exceeded")
            values = []
            for i in range(int(start), end + 1):
                self.tick()
                values.append(table.get(i))
            return Multi(values)

        def rep(value, count):
            value = self.string(value)
            count = max(0, int(count))
            if len(value) * count > self.max_string_bytes:
                raise Unsupported("Data string limit exceeded")
            return value * count

        def create(count=0, value=None):
            count = int(count)
            if not 0 <= count <= self.max_table_entries:
                raise Unsupported("Data table limit exceeded")
            result = Table()
            if value is not None:
                for index in range(1, count + 1):
                    self.tick()
                    result.set(index, value)
            return result

        def select(index, *values):
            return (
                len(values)
                if index == "#"
                else Multi(values[int(index) - 1 if index > 0 else int(index) :])
            )

        def iterator(table, current):
            keys = list(table.values)
            position = 0 if current is None else keys.index(current) + 1
            return (
                Multi()
                if position >= len(keys)
                else Multi([keys[position], table.get(keys[position])])
            )

        next_fn = native("next", iterator)

        def ipairs(table, current):
            index = int(current or 0) + 1
            value = table.get(index)
            return Multi() if value is None else Multi([index, value])

        def metatable(table, meta):
            if table.meta and table.meta.get("__metatable") is not None:
                raise Unsupported("Locked metatable")
            table.meta = meta
            return table

        def pcall(function, *args):
            try:
                return Multi([True, *self.call(function, list(args))])
            except (Unsupported, ArithmeticError, TypeError, ValueError) as error:
                return Multi([False, str(error)])

        self.globals = Table(
            {
                "math": module(
                    "math",
                    {
                        "floor": math.floor,
                        "ceil": math.ceil,
                        "abs": abs,
                        "max": max,
                        "min": min,
                        "fmod": math.fmod,
                        "sqrt": math.sqrt,
                    },
                ),
                "string": module(
                    "string",
                    {
                        "byte": byte,
                        "char": char,
                        "sub": sub,
                        "len": len,
                        "reverse": lambda s: s[::-1],
                        "rep": rep,
                    },
                ),
                "table": module(
                    "table",
                    {
                        "concat": concat,
                        "insert": insert,
                        "remove": remove,
                        "unpack": unpack,
                        "create": create,
                        "pack": lambda *v: Table(
                            {**{i + 1: x for i, x in enumerate(v)}, "n": len(v)}
                        ),
                    },
                ),
                "unpack": native("unpack", unpack),
                "select": native("select", select),
                "next": next_fn,
                "pairs": native("pairs", lambda table: Multi([next_fn, table, None])),
                "ipairs": native(
                    "ipairs", lambda table: Multi([native("ipairs.next", ipairs), table, 0])
                ),
                "type": native(
                    "type",
                    lambda v: (
                        "nil"
                        if v is None
                        else "boolean"
                        if isinstance(v, bool)
                        else "number"
                        if isinstance(v, (int, float))
                        else "string"
                        if isinstance(v, str)
                        else "userdata"
                        if isinstance(v, Table) and v.userdata
                        else "table"
                        if isinstance(v, Table)
                        else "function"
                    ),
                ),
                "tonumber": native(
                    "tonumber", lambda v, base=None: float(v) if base is None else int(v, int(base))
                ),
                "tostring": native("tostring", self.to_string),
                "setmetatable": native("setmetatable", metatable),
                "getmetatable": native(
                    "getmetatable",
                    lambda t: (
                        t.meta.get("__metatable")
                        if t.meta and t.meta.get("__metatable") is not None
                        else t.meta
                    ),
                ),
                "rawget": native("rawget", lambda t, k: t.get(k)),
                "rawset": native("rawset", lambda t, k, v: (t.set(k, v), t)[1]),
                "rawequal": native("rawequal", lambda a, b: a == b),
                "pcall": native("pcall", pcall),
                "newproxy": native("newproxy", lambda *args: Table(meta=Table(), userdata=True)),
            }
        )
        self.globals.set("getfenv", native("getfenv", lambda *args: self.globals))
