import ast
import io
import tokenize
from pathlib import Path


def files(root):
    return [path for path in [root / "dist" / "deobfuscator.py"] if path.is_file()] + [
        path
        for directory in ("src", "tests")
        for path in (root / directory).rglob("*.py")
        if "__pycache__" not in path.parts
    ]


def main():
    root = Path(__file__).resolve().parents[1]
    checked = files(root)
    for path in checked:
        source = path.read_text(encoding="utf-8")
        if any(
            token.type == tokenize.COMMENT
            for token in tokenize.generate_tokens(io.StringIO(source).readline)
        ):
            raise SystemExit(f"Comments remain: {path}")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(
                node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            ) and ast.get_docstring(node):
                raise SystemExit(
                    f"Docstrings remain: {path}:{node.lineno if hasattr(node, 'lineno') else 1}"
                )
    print(f"Validated {len(checked)} Python files")


if __name__ == "__main__":
    main()
