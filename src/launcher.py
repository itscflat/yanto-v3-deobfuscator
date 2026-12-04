from __future__ import annotations

import base64
import io
import os
import sys
import tempfile
import zipfile
from pathlib import Path

PAYLOAD = None


def main():
    if sys.version_info < (3, 10):
        raise SystemExit("Python 3.10 or newer is required")
    os.environ.setdefault("LUAU_DEOBFUSCATOR_ROOT", str(Path(__file__).resolve().parent))
    with tempfile.TemporaryDirectory(prefix="luau-deobfuscator-") as temporary:
        with zipfile.ZipFile(io.BytesIO(base64.b85decode(PAYLOAD))) as archive:
            archive.extractall(temporary)
        sys.path.insert(0, temporary)
        from luau_deobfuscator.cli import main as cli

        return cli()


if __name__ == "__main__":
    raise SystemExit(main())
