import ast
import io
import tokenize
from pathlib import Path

from check_comments import files


def main():
    root = Path(__file__).resolve().parents[1]
    for path in files(root):
        source = path.read_text(encoding="utf-8")
        lines = source.splitlines(keepends=True)
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line.encode("utf-8")))
        edits = []
        for node in ast.walk(ast.parse(source)):
            if not isinstance(
                node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                continue
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                item = node.body[0]
                replacement = (
                    b"pass" if len(node.body) == 1 and not isinstance(node, ast.Module) else b""
                )
                edits.append(
                    (
                        offsets[item.lineno - 1] + item.col_offset,
                        offsets[item.end_lineno - 1] + item.end_col_offset,
                        replacement,
                    )
                )
        data = source.encode("utf-8")
        for start, end, replacement in sorted(edits, reverse=True):
            data = data[:start] + replacement + data[end:]
        source = data.decode("utf-8")
        lines = source.splitlines(keepends=True)
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line))
        edits = [
            (
                offsets[token.start[0] - 1] + token.start[1],
                offsets[token.end[0] - 1] + token.end[1],
            )
            for token in tokenize.generate_tokens(io.StringIO(source).readline)
            if token.type == tokenize.COMMENT
        ]
        for start, end in reversed(edits):
            source = source[:start] + source[end:]
        ast.parse(source)
        path.write_text(source, encoding="utf-8")


if __name__ == "__main__":
    main()
