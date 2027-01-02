"""check_b5.py (Refs #24): the onSuccess body may be a block or an expression, and it is always
this property's own body.

Fake sources only, no model, no network.
"""
import subprocess
import sys
from pathlib import Path

import pytest

CHECKER = Path(__file__).resolve().parent / "verify" / "check_b5.py"
HOOK = "packages/web/src/hooks/queries/use-privacy-settings.ts"
# the sibling has a block, and (for the negative cases) a toast.success to borrow
SIBLING = "onError: () => { toast.success('sibling') }"


def grade(tmp_path, options, before=""):
    path = tmp_path / HOOK
    path.parent.mkdir(parents=True)
    path.write_text("import { toast } from 'sonner'\n"
                    "export function useRequestDataExport() {\n"
                    f"{before}  return useMutation({{ mutationFn: send, {options} }})\n}}\n")
    return subprocess.run([sys.executable, str(CHECKER)], cwd=tmp_path).returncode


PASS = [
    "() => toast.success(t('done'))",
    "() => toast.success('done'),\n",
    "async () => await toast.success('done')",
    "() => void toast.success('done')",
    "data => toast.success(data.message)",
    "(data): void => toast.success(data)",
    "() => (toast.success('done'))",
    "() => (client.invalidateQueries({ queryKey: k }), toast.success('done'))",
    "() => { toast.success('done') }",
    "function () { toast.success('done') }",
    "(r) => { r.count === 0 && toast.success('done') }",
    "() => { setOpen(false)\n ready && toast.success('done') }",
]


@pytest.mark.parametrize("value", PASS)
def test_live_toast_passes(tmp_path, value):
    assert grade(tmp_path, f"onSuccess: {value}, onError: () => {{ toast.error('x') }}") == 0


def test_expression_body_as_the_last_property(tmp_path):
    assert grade(tmp_path, f"{SIBLING}, onSuccess: () => toast.success('done')") == 0


def test_method_shorthand_passes(tmp_path):
    assert grade(tmp_path, "onSuccess() { toast.success('done') }") == 0


FAIL = [
    # an expression body that does not toast: the sibling's block must not count
    "() => refetch()",
    "() => toast.error('x')",
    # not an arrow of its own: a later arrow must not count
    "handleSuccess",
    "function () { refetch() }",
    # dead or not run
    "() => false && toast.success('x')",
    "() => (false && toast.success('x'))",
    "() => true || toast.success('x')",
    "() => false ? toast.success('x') : null",
    "() => { false && toast.success('x') }",
    "() => { return false && ready && toast.success('x') }",
    "() => { true || toast.success('x') }",
    "() => { if (false) { toast.success('x') } }",
    "() => () => toast.success('x')",
    "() => ({ later: () => toast.success('x') })",
    # comment and string
    "() => /* toast.success('x') */ refetch()",
    "() => log('toast.success()')",
    # shadowed
    "toast => toast.success('x')",
    "(toast) => toast.success('x')",
    "async toast => { toast.success('x') }",
    "(a = f(), toast) => toast.success('x')",
    "function toast() { toast.success('x') }",
]


@pytest.mark.parametrize("value", FAIL)
def test_no_live_toast_fails(tmp_path, value):
    assert grade(tmp_path, f"onSuccess: {value}, {SIBLING}") == 1


def test_method_shorthand_does_not_take_a_later_arrow(tmp_path):
    assert grade(tmp_path, f"onSuccess() {{ refetch() }}, {SIBLING}") == 1


def test_expression_body_inside_a_dead_if_fails(tmp_path):
    before = "  if (false) { use({ onSuccess: () => toast.success('x') }) }\n"
    assert grade(tmp_path, "onError: fail", before=before) == 1


def test_shadowing_const_fails(tmp_path):
    before = "  const toast = { success: () => {} }\n"
    assert grade(tmp_path, "onSuccess: () => toast.success('x')", before=before) == 1
