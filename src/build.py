from __future__ import annotations

import base64
import io
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path


def build(root=None):
    root = Path(root).resolve() if root else Path(__file__).resolve().parent.parent
    if sys.version_info < (3, 10):
        raise SystemExit("Python 3.10 or newer is required")
    source = root / "src" / "luau_deobfuscator"
    for name in ("__init__.py", "__main__.py", "cli.py", "worker.py"):
        if not (source / name).is_file():
            raise FileNotFoundError(f"Required source module is missing: {name}")
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_STORED) as archive:
        for path in sorted(source.glob("*.py"), key=lambda path: path.name):
            text = path.read_text(encoding="utf-8-sig")
            compile(text, str(path), "exec")
            entry = zipfile.ZipInfo("luau_deobfuscator/" + path.name, (1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_STORED
            entry.create_system = 3
            entry.create_version = 20
            entry.extract_version = 20
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, text.encode("utf-8"))
    encoded = base64.b85encode(payload.getvalue()).decode("ascii")
    template = (root / "src" / "launcher.py").read_text(encoding="utf-8-sig")
    output = template.replace(
        "PAYLOAD = None",
        "PAYLOAD = (\n"
        + "\n".join("    " + json.dumps(encoded[i : i + 90]) for i in range(0, len(encoded), 90))
        + "\n)",
    )
    compile(output, "deobfuscator.py", "exec")
    target = root / "dist" / "deobfuscator.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=target.parent, suffix=".tmp", delete=False
        ) as stream:
            name = stream.name
            stream.write(output)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, target)
    finally:
        if name:
            Path(name).unlink(missing_ok=True)
    print(f"Built {target.relative_to(root)}: {target.stat().st_size:,} bytes")
    return target


if __name__ == "__main__":
    build()
