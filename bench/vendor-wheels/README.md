# bench/vendor-wheels

Vendored, hash-pinned wheels for the AST verifiers (`bench/verify_ast`, B22, chela#1060).
The bench host has no network, so the wheels are committed. `verify_ast/_deps.py` checks
the sha256 of every wheel against `bench/ast-wheels.sha256` before it opens the file.

| Package | Version | Wheel tag | sha256 |
|---|---|---|---|
| tree-sitter | 0.27.0 | cp312 aarch64 manylinux | `61a7637786ca2efead67e9861746a2876b3e5ef5fa2542ed278f4dbe5976bfa7` |
| tree-sitter-typescript | 0.23.2 | cp39-abi3 aarch64 manylinux | `4b1eed5b0b3a8134e86126b00b743d667ec27c63fc9de1b7bb23168803879e31` |
| tree-sitter-bash | 0.25.1 | cp310-abi3 aarch64 manylinux | `e76c4cfb20b076552406782b7f8c2a3946835993df0a44df006de54b7030c7dc` |
| PyYAML | 6.0.4 | cp312 aarch64 manylinux | `45e37dd647db9d67b757444c74060c064ace5fdaa08f42bf4fda3812275d423e` |

Provenance: downloaded from `files.pythonhosted.org` (URLs in the pin file) and compared with
the digests in the PyPI JSON API (`https://pypi.org/pypi/<package>/<version>/json`) on 2026-11-25.

## Adding a platform (for example x86_64 Linux)

1. Download the wheel for that platform from PyPI; never from a mirror.
2. Compare `shasum -a 256 <wheel>` with the digest in the PyPI JSON; stop on a mismatch.
3. Put the file here and add a line to `bench/ast-wheels.sha256`
   (`sha256  filename  version  url`) for each of the four packages (PyYAML included: `check_f1` loads it from here, never from the system).
4. Run `python3 -m pytest bench/test_ast_deps.py` on that platform.

Any platform or Python version without a pinned wheel makes the loader raise `DepsError` that names the host (platform, machine, CPython) and the pinned one;
it never falls back to another parser.
