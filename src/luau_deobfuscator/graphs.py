from __future__ import annotations


def analyze(blocks, entry):
    reachable = []
    pending = [entry]
    while pending:
        key = pending.pop()
        if key in reachable:
            continue
        if key not in blocks:
            raise ValueError("Invalid control-flow target")
        reachable.append(key)
        pending.extend(blocks[key]["successors"])
    successors = {key: blocks[key]["successors"] or ["EXIT"] for key in reachable}
    successors["EXIT"] = []
    nodes = reachable + ["EXIT"]
    predecessors = {key: [] for key in nodes}
    for key, targets in successors.items():
        for target in targets:
            predecessors[target].append(key)

    def intersections(values):
        return set.intersection(*values) if values else set()

    dominators = {key: {entry} if key == entry else set(nodes) for key in nodes}
    postdominators = {key: {"EXIT"} if key == "EXIT" else set(nodes) for key in nodes}
    for relation, neighbors, root in [
        (dominators, predecessors, entry),
        (postdominators, successors, "EXIT"),
    ]:
        for _ in range(len(nodes) + 2):
            changed = False
            for key in nodes:
                if key == root:
                    continue
                result = {key} | intersections([relation[value] for value in neighbors[key]])
                if result != relation[key]:
                    relation[key] = result
                    changed = True
            if not changed:
                break
        else:
            raise ValueError("Control-flow convergence limit")

    def immediate(relation, key):
        strict = relation[key] - {key}
        return next(
            (
                value
                for value in strict
                if all(other == value or other in relation[value] for other in strict)
            ),
            None,
        )

    loops = {}
    for source in reachable:
        for target in successors[source]:
            if target not in dominators[source]:
                continue
            members = {source, target}
            pending = [] if source == target else [source]
            while pending:
                current = pending.pop()
                for value in predecessors[current]:
                    if value not in members:
                        members.add(value)
                        pending.append(value)
            loop = loops.setdefault(target, {"header": target, "members": set(), "exits": set()})
            loop["members"] |= members
            loop["exits"].update(
                value for node in members for value in successors[node] if value not in members
            )
    return {
        "entry": entry,
        "reachable": reachable,
        "immediatePostdominators": {key: immediate(postdominators, key) for key in nodes},
        "loops": loops,
    }


def structure(blocks, function):
    post = function["immediatePostdominators"]
    loops = function["loops"]

    def ancestors(key):
        result = []
        while key and key not in result:
            result.append(key)
            key = post[key]
        return result

    for loop in loops.values():
        paths = [ancestors(key) for key in loop["exits"]]
        loop["join"] = (
            next((key for key in paths[0] if all(key in path for path in paths)), "EXIT")
            if paths
            else "EXIT"
        )

    def abrupt(name):
        return {"type": name}

    def region(start, stop, context=None, allow_header=False, path=None):
        output = []
        key = start
        path = set(path or ())
        while key not in {stop, "EXIT"}:
            if context and key == context["header"] and not allow_header:
                output.append(abrupt("ContinueStatement"))
                return output
            if context and key not in context["members"]:
                output.extend(region(key, context["join"], context.get("parent"), False, path))
                output.append(abrupt("BreakStatement"))
                return output
            if key in path:
                raise ValueError("Unsupported irreducible control flow")
            path.add(key)
            if key in loops and (not context or context["header"] != key):
                loop = {**loops[key], "parent": context}
                body = region(key, loop["join"], loop, True, path - {key})
                if body and body[-1]["type"] == "ContinueStatement":
                    body.pop()
                output.append(
                    {
                        "type": "WhileStatement",
                        "condition": {"type": "BooleanLiteral", "value": True},
                        "body": body,
                    }
                )
                key = loop["join"]
                continue
            allow_header = False
            block = blocks[key]
            output.extend(block["body"])
            end = block["terminator"]
            if end["kind"] == "return":
                output.append({"type": "ReturnStatement", "arguments": end.get("arguments", [])})
                return output
            if end["kind"] == "jump":
                key = end["target"]
                continue
            yes, no = end["yes"], end["no"]
            if yes == no:
                key = yes
                continue
            join = post.get(key) or "EXIT"
            if context and join != context["header"] and join not in context["members"]:
                join = context["join"]
            first = region(yes, join, context, False, path)
            second = region(no, join, context, False, path)
            clauses = []
            if first:
                clauses.append({"type": "IfClause", "condition": end["condition"], "body": first})
            elif second:
                clauses.append(
                    {
                        "type": "IfClause",
                        "condition": {
                            "type": "UnaryExpression",
                            "operator": "not",
                            "argument": end["condition"],
                        },
                        "body": second,
                    }
                )
                second = []
            if second:
                clauses.append({"type": "ElseClause", "body": second})
            if clauses:
                output.append({"type": "IfStatement", "clauses": clauses})
            key = join
        if context and key == context["join"]:
            output.append(abrupt("BreakStatement"))
        return output

    def prune(nodes):
        output = []
        for node in nodes:
            node = dict(node)
            if "body" in node:
                node["body"] = prune(node["body"])
            if "clauses" in node:
                node["clauses"] = [
                    {**clause, "body": prune(clause["body"])} for clause in node["clauses"]
                ]
            output.append(node)
            if node["type"] in {"BreakStatement", "ContinueStatement", "ReturnStatement"}:
                break
        return output

    return prune(region(function["entry"], "EXIT"))
