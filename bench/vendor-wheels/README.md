# bench/vendor-wheels

Vendored, hash-pinned wheels for the AST verifiers (`bench/verify_ast`, B22, chela#1060).
The wheels are committed (8 wheels: 4 packages on 2 platforms), so a bench run needs no network and no pip for them. The Colima VM bench host has no network; the CI runner does, but the loader never uses it. `verify_ast/_deps.py` checks
the sha256 of every wheel against `bench/ast-wheels.sha256` before it opens the file.

| Package | Version | Wheel tag | sha256 |
|---|---|---|---|
| tree-sitter | 0.27.0 | cp312 aarch64 manylinux | `61a7637786ca2efead67e9861746a2876b3e5ef5fa2542ed278f4dbe5976bfa7` |
| tree-sitter-typescript | 0.23.2 | cp39-abi3 aarch64 manylinux | `4b1eed5b0b3a8134e86126b00b743d667ec27c63fc9de1b7bb23168803879e31` |
| tree-sitter-bash | 0.25.1 | cp310-abi3 aarch64 manylinux | `e76c4cfb20b076552406782b7f8c2a3946835993df0a44df006de54b7030c7dc` |
| PyYAML | 6.0.4 | cp312 aarch64 manylinux | `45e37dd647db9d67b757444c74060c064ace5fdaa08f42bf4fda3812275d423e` |
| tree-sitter | 0.27.0 | cp312 x86_64 manylinux | `646e716cc256497e76a86b7651e2aa32c01c15b8e2ff703fa19d2fb952f0a368` |
| tree-sitter-typescript | 0.23.2 | cp39-abi3 x86_64 manylinux | `e96d36b85bcacdeb8ff5c2618d75593ef12ebaf1b4eace3477e2bdb2abb1752c` |
| tree-sitter-bash | 0.25.1 | cp310-abi3 x86_64 manylinux | `3f484c4bb8796cde7a87ca351e6116f09653edac0eb3c6d238566359dd28b117` |
| PyYAML | 6.0.4 | cp312 x86_64 manylinux | `93bfb2459195406a518e2f487a9bbf01df240175f31e06f5a252ac6734c7bbf0` |

Provenance: downloaded from `files.pythonhosted.org` (URLs in the pin file) and compared with
the digests in the PyPI JSON API (`https://pypi.org/pypi/<package>/<version>/json`) on 2026-11-25 (aarch64) and 2026-11-26 (x86_64, B44).

The loader (`verify_ast/_deps.py`) picks one wheel per package by the host's machine and CPython, so both platforms live side by side. Linux x86_64 is the CI runner (`[self-hosted, goko]`, Ubuntu 24.04, CPython 3.12.3); linux aarch64 is the Colima VM. CI runs the bench tests on every bench PR (`.github/workflows/bench.yml`, B44).

## Adding a platform (for example macOS or another CPython)

1. Download the wheel for that platform from PyPI; never from a mirror.
2. Compare `shasum -a 256 <wheel>` with the digest in the PyPI JSON; stop on a mismatch.
3. Put the file here and add a line to `bench/ast-wheels.sha256`
   (`sha256  filename  version  url`) for each of the four packages (PyYAML included: `check_f1` loads it from here, never from the system).
4. Run `python3 -m pytest bench/test_ast_deps.py` on that platform.

Any platform or Python version without a pinned wheel makes the loader raise `DepsError` that names the host (platform, machine, CPython) and the pinned one;
it never falls back to another parser.
