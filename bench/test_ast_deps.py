"""Tests for the hash-verified wheel loader (B22, chela#1060). No network, no pip.

Tamper tests copy the vendored wheels and pin file into tmp_path first, so the repo files
are never touched. Run in the Colima VM: python3 -m pytest bench/test_ast_deps.py
"""
import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

from verify_ast import _deps  # noqa: E402
from verify_ast._deps import DepsError  # noqa: E402

BASH_WHEEL = "tree_sitter_bash-0.25.1-cp310-abi3-manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl"


@pytest.fixture
def staged(tmp_path):
    """A private copy of the pin file and the wheel directory."""
    wheels = tmp_path / "wheels"
    shutil.copytree(_deps.WHEEL_DIR, wheels)
    for readme in wheels.glob("*.md"):
        readme.unlink()
    pins = tmp_path / "ast-wheels.sha256"
    shutil.copy(_deps.PIN_FILE, pins)
    return wheels, pins


def pin_line(wheel: Path):
    sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    ver = wheel.name.split("-")[1]
    return f"{sha}  {wheel.name}  {ver}  https://files.pythonhosted.org/packages/xx/{wheel.name}\n"


def replace_bash_pin(pins, wheel):
    lines = [l for l in pins.read_text().splitlines(True) if "tree_sitter_bash" not in l]
    pins.write_text("".join(lines) + pin_line(wheel))


def test_good_wheels_load_and_parse():
    ts, ts_typescript, ts_bash, _yaml = _deps.load()
    assert [m.__name__ for m in (ts, ts_typescript, ts_bash)] == [
        "tree_sitter", "tree_sitter_typescript", "tree_sitter_bash"]
    parser = ts.Parser(ts.Language(ts_typescript.language_typescript()))
    assert not parser.parse(b"const a = 1;").root_node.has_error
    parser = ts.Parser(ts.Language(ts_bash.language()))
    assert not parser.parse(b"echo hi\n").root_node.has_error


def test_pinned_wheels_are_in_the_repo_and_match_the_pins():
    pins = _deps.read_pins()
    assert {p.dist for p in pins} == set(_deps.REQUIRED)
    for p in pins:
        assert hashlib.sha256((_deps.WHEEL_DIR / p.filename).read_bytes()).hexdigest() == p.sha256


def test_good_copy_loads(staged):
    wheels, pins = staged
    assert len(_deps.load(wheels, pins)) == 4


def test_flipped_byte_raises_with_both_hashes(staged):
    wheels, pins = staged
    w = wheels / BASH_WHEEL
    data = bytearray(w.read_bytes())
    data[len(data) // 2] ^= 0xFF
    w.write_bytes(bytes(data))
    with pytest.raises(DepsError) as e:
        _deps.load(wheels, pins)
    msg = str(e.value)
    assert BASH_WHEEL in msg
    assert "e76c4cfb20b076552406782b7f8c2a3946835993df0a44df006de54b7030c7dc" in msg
    assert hashlib.sha256(bytes(data)).hexdigest() in msg


def test_wheel_absent_from_pin_file_raises(staged):
    wheels, pins = staged
    pins.write_text("".join(l for l in pins.read_text().splitlines(True) if "tree_sitter_bash" not in l))
    with pytest.raises(DepsError, match="no pinned wheel for tree_sitter_bash"):
        _deps.load(wheels, pins)


def test_unpinned_extra_wheel_in_directory_raises(staged):
    wheels, pins = staged
    (wheels / "evil-1.0-cp312-cp312-manylinux2014_aarch64.whl").write_bytes(b"x")
    with pytest.raises(DepsError, match="not in the pin file"):
        _deps.load(wheels, pins)


def test_missing_wheel_raises(staged):
    wheels, pins = staged
    (wheels / BASH_WHEEL).unlink()
    with pytest.raises(DepsError, match="tree_sitter_bash"):
        _deps.load(wheels, pins)


def test_missing_wheel_directory_raises(tmp_path):
    with pytest.raises(DepsError, match="wheel directory missing"):
        _deps.load(tmp_path / "nope")


def test_unsupported_machine_raises_never_falls_back(monkeypatch):
    monkeypatch.setattr(_deps.platform, "machine", lambda: "x86_64")
    with pytest.raises(DepsError, match="no pinned wheel for"):
        _deps.load()


def test_unsupported_python_raises(monkeypatch):
    monkeypatch.setattr(_deps, "_pyver", lambda: (3, 11))
    with pytest.raises(DepsError, match="no pinned wheel for .*tree_sitter"):
        _deps.load()


def test_non_linux_raises(monkeypatch):
    monkeypatch.setattr(_deps.sys, "platform", "darwin")
    with pytest.raises(DepsError, match="no pinned wheel for platform"):
        _deps.load()


@pytest.mark.parametrize("member", ["../escape.py", "/abs/escape.py", "pkg/../../escape.py", "a\\b.py"])
def test_zip_slip_member_raises(staged, tmp_path, member):
    wheels, pins = staged
    evil = wheels / BASH_WHEEL
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr(member, "boom")
    replace_bash_pin(pins, evil)
    with pytest.raises(DepsError, match="unsafe member path|escapes"):
        _deps.load(wheels, pins)
    assert not (tmp_path / "escape.py").exists() and not Path("/abs/escape.py").exists()


def test_symlink_member_raises(staged):
    wheels, pins = staged
    evil = wheels / BASH_WHEEL
    with zipfile.ZipFile(evil, "w") as z:
        info = zipfile.ZipInfo("link")
        info.external_attr = 0o120777 << 16
        z.writestr(info, "/etc/passwd")
    replace_bash_pin(pins, evil)
    with pytest.raises(DepsError, match="symlink"):
        _deps.load(wheels, pins)


def test_hash_is_checked_before_the_zip_is_opened(staged, monkeypatch):
    wheels, pins = staged
    (wheels / BASH_WHEEL).write_bytes(b"not a zip at all")
    opened = []
    monkeypatch.setattr(_deps.zipfile, "ZipFile", lambda *a, **k: opened.append(a))
    with pytest.raises(DepsError, match="sha256 mismatch"):
        _deps.load(wheels, pins)
    assert not opened


GOOD = "a" * 64
URL = "https://files.pythonhosted.org/packages/xx/"
FN = "tree_sitter_bash-0.25.1-cp310-abi3-manylinux2014_aarch64.whl"
BAD_PIN_LINES = {
    "short-hash": f"{'a' * 63}  {FN}  0.25.1  {URL}{FN}",
    "upper-hash": f"{'A' * 64}  {FN}  0.25.1  {URL}{FN}",
    "three-fields": f"{GOOD}  {FN}  0.25.1",
    "path-in-filename": f"{GOOD}  ../{FN}  0.25.1  {URL}{FN}",
    "foreign-url": f"{GOOD}  {FN}  0.25.1  https://evil.example/{FN}",
    "version-mismatch": f"{GOOD}  {FN}  9.9.9  {URL}{FN}",
}


@pytest.mark.parametrize("name", sorted(BAD_PIN_LINES))
def test_tampered_pin_line_is_rejected(staged, name):
    wheels, pins = staged
    pins.write_text(pins.read_text() + BAD_PIN_LINES[name] + "\n")
    with pytest.raises(DepsError, match=r"ast-wheels\.sha256"):
        _deps.load(wheels, pins)


def test_duplicate_pin_is_rejected(staged):
    wheels, pins = staged
    line = next(l for l in pins.read_text().splitlines(True) if "tree_sitter_bash" in l)
    pins.write_text(pins.read_text() + line)
    with pytest.raises(DepsError, match="duplicate"):
        _deps.load(wheels, pins)


def test_wrong_hash_in_pin_file_is_a_mismatch(staged):
    wheels, pins = staged
    pins.write_text(pins.read_text().replace("e76c4cfb", "e76c4cfa"))
    with pytest.raises(DepsError, match="sha256 mismatch"):
        _deps.load(wheels, pins)


def test_importing_verify_ast_does_not_import_tree_sitter():
    code = ("import sys; sys.path.insert(0, %r); import verify_ast; "
            "assert 'tree_sitter' not in sys.modules, 'eager import'; print('lazy')" % str(BENCH))
    p = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0 and p.stdout.strip() == "lazy", p.stderr


# ---- review round 1: every load failure is a DepsError and leaves nothing behind ------------------

@pytest.fixture
def fresh(monkeypatch):
    """No cached load, and a record of every directory mkdtemp hands out."""
    monkeypatch.setattr(_deps, "_LOADED", {})
    made = []
    real = _deps.tempfile.mkdtemp

    def spy(*a, **k):
        made.append(real(*a, **k))
        return made[-1]
    monkeypatch.setattr(_deps.tempfile, "mkdtemp", spy)
    return made


def assert_left_nothing(made):
    for d in made:
        assert not Path(d).exists(), d
        assert d not in sys.path


def test_mkdtemp_oserror_is_a_deps_error(monkeypatch):
    monkeypatch.setattr(_deps, "_LOADED", {})

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(_deps.tempfile, "mkdtemp", boom)
    with pytest.raises(DepsError, match="extraction directory") as e:
        _deps.load()
    assert isinstance(e.value.__cause__, OSError)


def test_corrupt_zip_is_a_deps_error_and_is_cleaned_up(staged, fresh):
    wheels, pins = staged
    evil = wheels / BASH_WHEEL
    evil.write_bytes(b"this is not a zip file")
    replace_bash_pin(pins, evil)
    with pytest.raises(DepsError, match="BadZipFile") as e:
        _deps.load(wheels, pins)
    assert isinstance(e.value.__cause__, zipfile.BadZipFile)
    assert len(fresh) == 1
    assert_left_nothing(fresh)


@pytest.mark.parametrize("exc", [OSError("disk"), zipfile.LargeZipFile("big"), __import__("zlib").error("bad stream"),
                                 EOFError("short"), NotImplementedError("compression"), RuntimeError("encrypted")])
def test_extraction_errors_are_deps_errors(staged, fresh, monkeypatch, exc):
    wheels, pins = staged

    def boom(*a, **k):
        raise exc
    monkeypatch.setattr(_deps, "_extract", boom)
    with pytest.raises(DepsError, match=type(exc).__name__) as e:
        _deps.load(wheels, pins)
    assert e.value.__cause__ is exc
    assert_left_nothing(fresh)


def test_zip_slip_failure_removes_the_directory_now(staged, fresh):
    wheels, pins = staged
    evil = wheels / BASH_WHEEL
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("../escape.py", "boom")
    replace_bash_pin(pins, evil)
    with pytest.raises(DepsError):
        _deps.load(wheels, pins)
    assert_left_nothing(fresh)


def test_import_failure_cleans_up_path_modules_and_directory(staged, fresh, monkeypatch):
    wheels, pins = staged
    before = {n for n in sys.modules if n.startswith("tree_sitter")}
    real = _deps.importlib.import_module

    def flaky(name, *a, **k):
        real(name, *a, **k)  # really import it, then fail on the last module
        if name == "tree_sitter_bash":
            raise ImportError("simulated .so failure")
        return sys.modules[name]
    monkeypatch.setattr(_deps.importlib, "import_module", flaky)
    with pytest.raises(DepsError, match="import of the pinned wheels failed"):
        _deps.load(wheels, pins)
    assert_left_nothing(fresh)
    assert {n for n in sys.modules if n.startswith("tree_sitter")} == before


def test_wrong_import_location_cleans_up(staged, fresh, monkeypatch):
    wheels, pins = staged
    import types
    monkeypatch.setattr(_deps.importlib, "import_module",
                        lambda name, *a, **k: types.SimpleNamespace(__name__=name, __file__="/somewhere/else/mod.py"))
    with pytest.raises(DepsError, match="not from the verified wheel"):
        _deps.load(wheels, pins)
    assert_left_nothing(fresh)


def test_cleanup_failure_prints_a_warning_with_the_path(tmp_path, monkeypatch, capsys):
    d = tmp_path / "x"
    d.mkdir()

    def fake_rmtree(path, onerror=None):
        onerror(None, str(path), (PermissionError, PermissionError("denied"), None))
    monkeypatch.setattr(_deps.shutil, "rmtree", fake_rmtree)
    _deps._cleanup_at_exit(str(d))
    assert str(d) in capsys.readouterr().err
