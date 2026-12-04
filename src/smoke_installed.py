import json
import subprocess
import sys
import tempfile
from importlib.resources import files
from pathlib import Path


def main():
    package = files("luau_deobfuscator")
    for name in ("worker.py", "syntax.py", "dispatch.py", "lifting.py", "luraph.py"):
        if not package.joinpath(name).is_file():
            raise RuntimeError(f"Missing Python module: {name}")
    with tempfile.TemporaryDirectory(prefix="installed deobfuscator ") as temporary:
        directory = Path(temporary)
        source = directory / "input.luau"
        output = directory / "output.luau"
        source.write_text(r'return "\072\101\108\108\111"', encoding="utf-8")
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "luau_deobfuscator",
                str(source),
                "-o",
                str(output),
                "--no-check",
            ],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(result.stderr)
        report = json.loads(output.with_suffix(".report.json").read_text(encoding="utf-8"))
        if report["status"] != "simplified" or "Hello" not in output.read_text(encoding="utf-8"):
            raise RuntimeError("Installed CLI smoke test failed")
        if any("unavailable" in warning.lower() for warning in report["warnings"]):
            raise RuntimeError("Installed backend unavailable")
    print("Installed wheel and bundled backend passed")


if __name__ == "__main__":
    main()
