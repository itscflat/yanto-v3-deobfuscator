# Yanto Deobfuscator

A Python utility for recognizing obfuscation patterns and reconstructing readable Lua and Luau. Python 3.10 or newer is required. The standalone script uses the Python standard library and does not require Node.js or pip packages.

## Build

All application modules live in `src/luau_deobfuscator`. Edit these modules, then rebuild the generated `dist/deobfuscator.py`. The `dist` directory is ignored by Git.

Windows:

```bat
build.bat
```

Linux, macOS, or Git Bash:

```sh
sh build.sh
```

You can also run the builder directly:

```sh
python src/build.py
```

The build is deterministic across supported Python versions and operating systems and requires no downloads. The embedded archive uses fixed metadata and uncompressed entries to avoid platform and compression-library differences. Both wrappers resolve paths relative to their own location, so they work from another directory. Set `PYTHON` to the path of a specific Python executable when needed.

The generated file embeds the Python modules. Copy `dist/deobfuscator.py` by itself to another directory or computer to run it. At startup, it unpacks its bundled modules into a temporary directory that is cleaned up when the command exits. Do not edit the generated file directly.

## Usage

```sh
python dist/deobfuscator.py input.luau -o output.luau
python dist/deobfuscator.py input.luau --scan
python dist/deobfuscator.py input.luau -o output.luau --no-rename
python dist/deobfuscator.py input.luau -o output.luau --no-backend
python dist/deobfuscator.py --help
```

Outputs include readable source, a JSON recovery report, and decoded artifacts when available. The input is preserved by default. Use `--in-place` to request replacement. Replacing an input with partial recovery additionally requires `--allow-partial`.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Simplification or reconstruction succeeded |
| 1 | Invalid arguments, input, output, or required validation |
| 2 | Partial recovery with unresolved obfuscation |

`--allow-partial` permits exit code 0 for a partial result. The report still records the partial status.

## Recovery support

The Python implementation includes tokenization, literal decoding, constant folding, lexical scope analysis, an AST parser and emitter, bounded data interpretation, proxy normalization, constant pool decoding, structured reconstruction of recognized Prometheus and Yanto dispatchers, conservative closed string decoder recovery, local naming, and helper pooling to reduce register pressure.

Luraph support currently extracts recognized encoded payloads, typed constants, and prototype graphs. Luraph source lifting is not implemented in the Python backend. Unsupported VM variants, unresolved runtime decoders, typed syntax outside the parser's supported subset, and unknown bytecode are reported as partial. Reconstructed dispatcher output can still contain runtime string decoding. Original variable names and comments generally cannot be recovered.

The tool does not fetch linked scripts or execute input scripts in Roblox or a Lua runtime. Its bounded interpreter evaluates data decoding operations against an internal whitelist. Reports describe which passes ran and what remains unresolved. Inspect the report before relying on the output.

## Optional compiler validation

Install `luau-compile` separately and put it on `PATH`, place it in a `tools` directory beside the standalone script, or pass its path:

```sh
python dist/deobfuscator.py input.luau --luau-compile /path/to/luau-compile --require-check
```

Validation compiles the output at `-O0` and `-O1`. It does not execute the source. Use `--no-check` to skip compiler checks. Compilation validates syntax and compiler constraints; it does not prove behavioral equivalence.

## Development

```sh
python -m venv .venv
python -m pip install -r requirements-dev.txt
python -m pip install -e . --no-build-isolation
python src/build.py
python -m unittest discover -s tests -v
python -m ruff check src tests
python -m ruff format --check src tests
python src/check_comments.py
```

Use the Python executable from the virtual environment. Development dependencies are only needed for linting and packaging. Building and running the standalone artifact need only Python.

| Location | Contents |
| --- | --- |
| `src/luau_deobfuscator/` | Python application modules |
| `src/build.py` | Standalone artifact builder |
| `src/launcher.py` | Standalone launcher template |
| `build.bat`, `build.sh` | Platform build wrappers |
| `dist/deobfuscator.py` | Generated standalone artifact, ignored by Git |
| `tests/` | Regression and safety tests |
| `src/check_comments.py`, `src/package_deobfuscator.py` | Development checks and release tooling |

Source comments and docstrings are omitted. Comment markers inside lexer fixtures or source strings are test data. Required third-party notices are retained in `THIRD_PARTY_NOTICES.txt`.

## Purpose and Legal Disclaimer

This repository provides an independently developed deobfuscation utility targeting scripts processed by the Yanto obfuscator.

The project is intended to support defensive security research, static code analysis, and anti-cheat development within the Roblox ecosystem. Its primary objective is to enable game developers and authorized security researchers to examine obfuscated scripts, identify unauthorized exploit behavior, and develop appropriate defensive countermeasures.

### Intellectual Property

This repository does not distribute the original Yanto obfuscator source code or third-party deobfuscated exploit scripts.

All third-party intellectual property remains the property of its respective rights holders. References to Yanto and Roblox are made solely for identification and research purposes.

This project is independent and is not affiliated with, endorsed by, or sponsored by Yanto or Roblox Corporation.

### Lawful Use

Users are responsible for ensuring that their use of this utility complies with applicable laws, intellectual property rights, contractual obligations, and platform terms of service.

This project does not authorize or encourage cheating, exploitation, unauthorized access, copyright infringement, or unlawful circumvention of technological protection measures.

### Disclaimer of Liability

This software is provided "AS IS", without warranty of any kind, to the extent permitted by applicable law. The maintainers disclaim liability arising from the use or misuse of this software to the extent permitted by applicable law.
