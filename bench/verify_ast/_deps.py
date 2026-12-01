"""Hash-verified, stdlib-only loader for the vendored tree-sitter wheels (B22, chela#1060).

The bench host has no network and no pip, so the wheels (4 packages, tree-sitter x3 and PyYAML, on 2
platforms: linux aarch64 and linux x86_64, 8 files) are committed under bench/vendor-wheels/ and pinned by
sha256 in bench/ast-wheels.sha256. One wheel per package is chosen by the host's machine and CPython. The CI
runner has network, but the loader never fetches anything.

`load()` fails closed. Every wheel is read as bytes, its sha256 is compared with the
pin BEFORE the bytes are opened as a zip, every member name is checked (no absolute
path, no `..`, no symlink), and only then are the files written into a private temp
directory (mode 0700, removed at exit) that is put on sys.path. The `.so` inside a
wheel cannot be imported from a zip, hence the extraction.

`DepsError` is the only exception type raised here. There is no fallback parser:
a missing wheel, a bad hash, an unpinned platform or an unsupported Python all raise.
"""
import atexit
import hashlib
import importlib
import io
import os
import platform
import re
import shutil
import stat
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

BENCH = Path(__file__).resolve().parent.parent
PIN_FILE = BENCH / "ast-wheels.sha256"
WHEEL_DIR = BENCH / "vendor-wheels"

# distribution name (as in the wheel file name) -> importable module
REQUIRED = {
    "tree_sitter": "tree_sitter",
    "tree_sitter_typescript": "tree_sitter_typescript",
    "tree_sitter_bash": "tree_sitter_bash",
    "pyyaml": "yaml",  # B31, chela#1096: check_f1 parses action.yml with it, never a system copy
}
PIN_URL_PREFIX = "https://files.pythonhosted.org/"

_LOADED = {}  # pin digest -> module tuple (verification still runs on every call)


EXTRACT_ERRORS = (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError,
                  NotImplementedError, RuntimeError)  # RuntimeError: an encrypted member


def _is_ts(name):
    return name == "tree_sitter" or name.startswith("tree_sitter.") or name.startswith("tree_sitter_")


def _is_yaml(name):
    return name in ("yaml", "_yaml") or name.startswith("yaml.")


def _host(machine=None, pyver=None):
    m, v = machine or _machine(), pyver or _pyver()
    return f"{sys.platform}/{m} CPython {v[0]}.{v[1]}"


PINNED_HOST = "linux/aarch64 or linux/x86_64, CPython 3.12 (cp312)"


def _rmtree(path):
    def warn(func, p, exc_info):
        if not issubclass(exc_info[0], FileNotFoundError):
            print(f"warning: could not remove {p}: {exc_info[1]}", file=sys.stderr)
    shutil.rmtree(path, onerror=warn)


def _cleanup_at_exit(dest):
    if os.path.exists(dest):
        _rmtree(dest)


def _discard(dest, known):
    """A failed load leaves nothing behind: the directory is removed now (not at exit), it is off
    sys.path, and every tree_sitter* module imported by this attempt is dropped."""
    while dest in sys.path:
        sys.path.remove(dest)
    for n in [n for n in sys.modules if _is_ts(n) and n not in known]:
        del sys.modules[n]
    importlib.invalidate_caches()
    _rmtree(dest)


class DepsError(Exception):
    """The AST dependencies cannot be loaded safely; the caller must not fall back."""


class Pin:
    __slots__ = ("sha256", "filename", "version", "url")

    def __init__(self, sha256, filename, version, url):
        self.sha256, self.filename, self.version, self.url = sha256, filename, version, url

    @property
    def dist(self):
        return self.filename.split("-", 1)[0]


def read_pins(pin_file=None):
    """Parse the pin file; any malformed line raises (a tampered pin is rejected)."""
    pin_file = Path(pin_file or PIN_FILE)
    try:
        raw = pin_file.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise DepsError(f"cannot read pin file {pin_file}: {e}") from e
    pins, seen = [], set()
    for n, line in enumerate(raw.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        where = f"{pin_file.name}:{n}"
        if len(parts) != 4:
            raise DepsError(f"{where}: expected 'sha256 filename version url', got {len(parts)} fields")
        sha, fn, ver, url = parts
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise DepsError(f"{where}: sha256 is not 64 lowercase hex digits")
        if not re.fullmatch(r"[A-Za-z0-9_.]+-[A-Za-z0-9_.!+]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+\.whl", fn):
            raise DepsError(f"{where}: filename {fn!r} is not a plain wheel file name")
        if not re.fullmatch(r"[0-9][A-Za-z0-9.!+_-]*", ver) or fn.split("-")[1] != ver:
            raise DepsError(f"{where}: version {ver!r} does not match the wheel file name")
        if not url.startswith(PIN_URL_PREFIX) or not url.endswith("/" + fn):
            raise DepsError(f"{where}: url must be a {PIN_URL_PREFIX} link ending in the file name")
        if fn in seen:
            raise DepsError(f"{where}: duplicate pin for {fn}")
        seen.add(fn)
        pins.append(Pin(sha, fn, ver, url))
    return pins


def _pyver():
    return sys.version_info[:2]


def _machine():
    m = platform.machine().lower()
    return {"arm64": "aarch64", "amd64": "x86_64"}.get(m, m)


def _wheel_applies(pin, machine, pyver):
    """Does this wheel run on (linux, machine, CPython pyver)? Tags per PEP 425."""
    try:
        _, _, pytag, abitag, plat = pin.filename[:-4].split("-", 4)
    except ValueError:
        return False
    m = re.fullmatch(r"cp(\d)(\d+)", pytag)
    if not m:
        return False
    want = (int(m.group(1)), int(m.group(2)))
    if abitag == "abi3":
        py_ok = pyver >= want
    else:
        py_ok = pyver == want and abitag.startswith("cp")
    plat_ok = any(re.fullmatch(r"manylinux\w*_" + re.escape(machine), t) for t in plat.split("."))
    return py_ok and plat_ok


def _member_ok(name):
    if not name or name.startswith(("/", "\\")) or "\\" in name or re.match(r"^[A-Za-z]:", name):
        return False
    return ".." not in name.split("/") and "\x00" not in name


def _extract(data, dest, filename, written=None):
    """Unpack one wheel. `written` maps every path already written into `dest` (by this wheel or an
    earlier one) to True for a file and False for a directory: a member that would overwrite a file,
    or sit under one, or turn one into a directory, is rejected (B31, chela#1096)."""
    written = {} if written is None else written
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
        for info in infos:  # check every name before writing any file
            if not _member_ok(info.filename):
                raise DepsError(f"{filename}: unsafe member path {info.filename!r} (zip-slip)")
            mode = info.external_attr >> 16
            if mode and stat.S_ISLNK(mode):
                raise DepsError(f"{filename}: symlink member {info.filename!r}")
        root = Path(dest).resolve()
        for info in infos:
            target = (root / info.filename).resolve()
            if root != target and root not in target.parents:
                raise DepsError(f"{filename}: member {info.filename!r} escapes the target directory")
            rel = target.relative_to(root).as_posix()
            is_dir = info.is_dir()
            parents = [p.as_posix() for p in Path(rel).parents if p.as_posix() != "."]
            if rel in written and (written[rel] or not is_dir) or any(written.get(p) for p in parents):
                raise DepsError(f"{filename}: member {info.filename!r} would overwrite a path that was "
                                "already written, or clash as a file and a directory (written more than once)")
            written[rel] = not is_dir
            for p in parents:
                written.setdefault(p, False)
            if is_dir:
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(info))


def _import_yaml(dest):
    """Import PyYAML from `dest`, whatever copy sys.modules already holds: the importer's own yaml is
    set aside while the verified one loads and put back after, so neither sees the other."""
    saved = {n: sys.modules.pop(n) for n in [n for n in sys.modules if _is_yaml(n)]}
    try:
        mod = importlib.import_module("yaml")
    finally:
        for n in [n for n in sys.modules if _is_yaml(n)]:
            del sys.modules[n]
        sys.modules.update(saved)
    return mod


def load_yaml():
    """The hash-verified PyYAML module (loads the wheels if need be). Raises DepsError, only."""
    return load()[3]


def load(wheel_dir=None, pin_file=None):
    """Verify, unpack and import the pinned wheels. Returns
    (tree_sitter, tree_sitter_typescript, tree_sitter_bash, yaml). Raises DepsError, only."""
    wheel_dir = Path(wheel_dir or WHEEL_DIR)
    if not sys.platform.startswith("linux"):
        raise DepsError(f"no pinned wheel for platform {_host()}: wheels are pinned for {PINNED_HOST} only")
    machine, pyver = _machine(), _pyver()
    pins = read_pins(pin_file)
    chosen = {}
    for p in pins:
        if p.dist in REQUIRED and _wheel_applies(p, machine, pyver):
            if p.dist in chosen:
                raise DepsError(f"two pinned wheels for {p.dist} on linux/{machine} cp{pyver[0]}{pyver[1]}")
            chosen[p.dist] = p
    missing = sorted(set(REQUIRED) - set(chosen))
    if missing:
        raise DepsError(f"no pinned wheel for {', '.join(missing)} on host {_host(machine, pyver)}: "
                        f"wheels are pinned for {PINNED_HOST} only")
    if not wheel_dir.is_dir():
        raise DepsError(f"wheel directory missing: {wheel_dir}")
    pinned_names = {p.filename for p in pins}
    stray = sorted(f.name for f in wheel_dir.glob("*.whl") if f.name not in pinned_names)
    if stray:
        raise DepsError(f"wheel(s) not in the pin file: {', '.join(stray)}")

    blobs = {}
    for p in chosen.values():  # hash first, zip later
        path = wheel_dir / p.filename
        try:
            data = path.read_bytes()
        except OSError as e:
            raise DepsError(f"pinned wheel missing or unreadable: {path} ({e})") from e
        got = hashlib.sha256(data).hexdigest()
        if got != p.sha256:
            raise DepsError(f"sha256 mismatch for {p.filename}: pinned {p.sha256}, got {got}")
        blobs[p.dist] = data

    key = hashlib.sha256("".join(sorted(p.sha256 for p in chosen.values())).encode()).hexdigest()
    if key in _LOADED:
        return _LOADED[key]
    try:
        dest = tempfile.mkdtemp(prefix="chela-bench-ast-")  # 0700, private to this process
    except OSError as e:
        raise DepsError(f"cannot create the private extraction directory: {e}") from e
    atexit.register(_cleanup_at_exit, dest)
    known = {n for n in sys.modules if _is_ts(n)}
    written = {}
    try:
        for dist, data in blobs.items():
            _extract(data, dest, chosen[dist].filename, written)
    except DepsError:
        _discard(dest, known)
        raise
    except EXTRACT_ERRORS as e:  # a corrupt or hostile archive, a full disk, a bad compression stream
        _discard(dest, known)
        raise DepsError(f"cannot unpack a pinned wheel: {type(e).__name__}: {e}") from e
    sys.path.insert(0, dest)
    try:
        mods = tuple(_import_yaml(dest) if d == "pyyaml" else importlib.import_module(REQUIRED[d])
                     for d in REQUIRED)
    except Exception as e:  # ImportError, OSError from the .so loader, ...
        _discard(dest, known)
        raise DepsError(f"import of the pinned wheels failed: {e!r}") from e
    for m in mods:
        f = os.path.realpath(getattr(m, "__file__", "") or "")
        if not f.startswith(os.path.realpath(dest) + os.sep):
            _discard(dest, known)
            raise DepsError(f"{m.__name__} was imported from {f}, not from the verified wheel")
    while dest in sys.path:  # everything is imported: nothing later may import from here by accident
        sys.path.remove(dest)
    _LOADED[key] = mods
    return mods
