import zipfile
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    files = {
        root / name
        for name in (
            "deobfuscate.py",
            "README.md",
            "THIRD_PARTY_NOTICES.txt",
            "pyproject.toml",
            "MANIFEST.in",
            ".gitignore",
            ".gitattributes",
            "build.bat",
            "build.sh",
            "requirements-dev.txt",
        )
    }
    for directory in ("src", "tests", ".github"):
        files.update(
            path
            for path in (root / directory).rglob("*")
            if path.is_file()
            and "__pycache__" not in path.parts
            and not any(part.endswith(".egg-info") for part in path.parts)
            and path.suffix in {".py", ".js", ".cjs", ".json", ".txt", ".LICENSE", ".yml"}
        )
    target = root / "dist" / "luau_deobfuscator-source.zip"
    target.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(files):
            entry = zipfile.ZipInfo(
                path.relative_to(root).as_posix(), date_time=(1980, 1, 1, 0, 0, 0)
            )
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (0o100755 if path.suffix == ".sh" else 0o100644) << 16
            archive.writestr(entry, path.read_bytes())
    print(f"{target}: {len(files)} files, {target.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
