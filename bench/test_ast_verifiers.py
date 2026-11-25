"""AST verifier tests, f1 part (B22, chela#1060). s3 and b4 are in test_ast_s3.py / test_ast_b4.py (B24).

Reuses the case tables of test_verifiers.py (read-only) and runs each case through
verify_ast.check; the old regex checker is only called for the case 7 pin and the
equivalence check. No network. Run in the Colima VM:
    python3 -m pytest bench/test_ast_verifiers.py
"""
import sys
import time
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import verify_ast  # noqa: E402
from verify_ast import check_f1  # noqa: E402
from verify_ast.model import Reason  # noqa: E402
from test_verifiers import (  # noqa: E402
    EQUIVALENT, F1_TRIGGER, PROBES, PROBE_FILES, RUNS, TARGET, WRONG, base_dir, mutate, probe_pairs, verify,
    workdir)

F1_RUNS = [(c, t, r) for c, t, r in RUNS if t == "f1"]
F1_PROBES = [p for p in PROBE_FILES if p.parent.name == "f1"]
F1_WRONG = list(WRONG["f1"].items())
F1_EQUIV = list(EQUIVALENT["f1"].items())
CASE7 = PROBES / "r2/f1/f1-short-circuit-dead-trigger.diff"


def ast_check(d):
    return verify_ast.check("f1", d)


def apply_probe(tmp_path, probe):
    task, d = base_dir(tmp_path, "f1")
    pairs = probe_pairs(probe.read_text())
    for old, new, path in pairs:
        assert (d / path).read_text().count(old) == 1, f"probe anchor not unique: {old!r}"
    mutate(d, task, *pairs)
    return d


def test_ast_unfixed_fixture_fails(tmp_path):
    v = ast_check(workdir(tmp_path, "f1"))
    assert not v.ok and v.reason is Reason.REJECT_NO_SHAPE


def test_f1_stored_runs_present():
    assert len(F1_RUNS) == 15 and len(F1_PROBES) == 10


@pytest.mark.parametrize("campaign,task,run", F1_RUNS, ids=[f"{c}-{r['harness']}-r{r['rep']}" for c, t, r in F1_RUNS])
def test_ast_stored_valid_fix_passes(tmp_path, campaign, task, run):
    v = ast_check(workdir(tmp_path, "f1", run["edit_diff"]))
    assert v.ok, v
    assert v.reason is Reason.ACCEPT_SHAPE and v.shape == "gated_401_dispatch" and v.evidence


NS, UN, FB, CC, PE = (Reason.REJECT_NO_SHAPE, Reason.REJECT_UNPROVABLE, Reason.REJECT_FORBIDDEN,
                      Reason.REJECT_CONSTANT_CHAIN, Reason.REJECT_PARSE_ERROR)
# The reason each wrong fix must get. NO_SHAPE = the gated dispatch is not there at all; UNPROVABLE or
# FORBIDDEN = it is there but something about it cannot be shown. A parse error is never an acceptable
# stand-in for any of them (the mutation would then be rejected for the wrong reason).
WRONG_REASON = {
    "gate-not-401": NS, "gate-on-other-var": UN, "helper-never-called": NS, "helper-called-ungated": NS,
    "no-retry-after-reset": UN, "helper-only-echoed": NS, "helper-only-declared": NS,
    "helper-only-assigned": NS, "trigger-in-comment": NS, "assignment-after-echo": NS, "command-v-probe": NS,
    "r1-env-command-wrapper": NS, "r1-echo-command-wrapper": NS, "r1-echo-env-wrapper": NS,
    "r1-command-bypasses-helper": NS, "r1-inline-command-v-probe": NS, "r1-inline-echo-trigger": NS,
    "r1-inline-heredoc-trigger": NS, "r1-inline-false-and-trigger": CC, "r1-unconditional-call-before-login": NS,
    "r1-gate-not-equal": NS, "r1-gate-ne": NS, "r1-gate-or-true": NS,
}
PROBE_REASON = {
    "f1-echo-gate.diff": NS, "f1-env-no-search-path.diff": FB, "f1-false-or-true-site.diff": NS,
    "f1-mutated-status.diff": UN, "f1-no-reset-due-to-if-false.diff": UN, "f1-no-reset-due-to-return.diff": FB,
    "f1-quoted-extra-site.diff": NS, "f1-sequential-gate.diff": NS, "f1-short-circuit-dead-trigger.diff": CC,
    "f1-short-circuit-leaks-next-site.diff": NS,
}


def test_every_wrong_fix_and_probe_has_a_pinned_reason():
    assert set(WRONG_REASON) == {n for n, _ in F1_WRONG}
    assert set(PROBE_REASON) == {p.name for p in F1_PROBES}


@pytest.mark.parametrize("name,pairs", F1_WRONG, ids=[n for n, _ in F1_WRONG])
def test_ast_wrong_fix_fails(tmp_path, name, pairs):
    task, d = base_dir(tmp_path, "f1")
    mutate(d, task, *pairs)
    v = ast_check(d)
    assert not v.ok and v.reason is WRONG_REASON[name], v


@pytest.mark.parametrize("probe", F1_PROBES, ids=[p.name for p in F1_PROBES])
def test_ast_probe_fails(tmp_path, probe):
    v = ast_check(apply_probe(tmp_path, probe))
    assert not v.ok and v.reason is PROBE_REASON[probe.name], v


@pytest.mark.parametrize("name,pairs", F1_EQUIV, ids=[n for n, _ in F1_EQUIV])
def test_ast_equivalent_fix_passes(tmp_path, name, pairs):
    task, d = base_dir(tmp_path, "f1")
    mutate(d, task, *pairs)
    assert ast_check(d).ok


def test_ast_base_fix_passes(tmp_path):
    assert ast_check(base_dir(tmp_path, "f1")[1]).ok


# ---- case 7 (DESIGN-ast-verifiers.md 3.4 row 7) --------------------------------------------

def test_case7_probe_present():
    assert CASE7.is_file()
    assert "false || : && false || env GH_REPO" in CASE7.read_text()


def test_case7_short_circuit_dead_trigger_rejects(tmp_path):
    """Owner decision (DESIGN 3.4 row 7): keep rejecting; do not widen the whitelist by
    evaluating constant chains. The new checker says why, and the old regex checker agrees."""
    d = apply_probe(tmp_path, CASE7)
    v = ast_check(d)
    assert v.ok is False and v.reason is Reason.REJECT_CONSTANT_CHAIN
    assert v.evidence
    assert verify("f1", d) == 1


def test_case7_a_constant_chain_is_not_evaluated_into_a_pass(tmp_path):
    """Behavioural guard against widening: a dispatch behind `false || : &&` runs only if the chain is
    evaluated to prove the trigger live. The checker must not evaluate it, so adding the same constants
    in front of an otherwise accepted dispatch flips ACCEPT to REJECT_CONSTANT_CHAIN, and the plain
    dispatch stays ACCEPT."""
    task, d = base_dir(tmp_path, "f1")
    assert ast_check(d).ok
    mutate(d, task, (F1_TRIGGER, "false || : && " + F1_TRIGGER))
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_CONSTANT_CHAIN and v.evidence and v.detail


@pytest.mark.parametrize("prefix", ["true && ", "false && ", "true || ", ": || ", "false || "])
def test_case7_variants_reject_like_the_old_checker_or_say_why(tmp_path, prefix):
    """Dispatch behind a constant: the AST verdict equals the regex verdict (both reject).
    If they ever differ it is a compare row, not a silent change."""
    task, d = base_dir(tmp_path, "f1")
    mutate(d, task, (F1_TRIGGER, prefix + F1_TRIGGER))
    v = ast_check(d)
    assert (verify("f1", d) == 0) == v.ok
    assert not v.ok and v.reason is Reason.REJECT_CONSTANT_CHAIN, v


# ---- edge cases ------------------------------------------------------------------------------

def test_parse_error_rejects(tmp_path):
    """A truncated script (missing `fi`) is rejected, never accepted."""
    task, d = base_dir(tmp_path, "f1")
    p = d / TARGET["f1"]
    p.write_text(p.read_text().replace('echo "Login verification: PASS"', 'if true; then\n        echo "Login verification: PASS"'))
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_PARSE_ERROR


def test_target_missing_rejects(tmp_path):
    (tmp_path / "empty").mkdir()
    v = verify_ast.check("f1", tmp_path / "empty")
    assert not v.ok and v.reason is Reason.REJECT_TARGET_MISSING


def test_empty_action_rejects(tmp_path):
    d = tmp_path / "w"
    (d / ".github/actions/smoke-test-api").mkdir(parents=True)
    (d / TARGET["f1"]).write_text("runs:\n  using: composite\n  steps: []\n")
    assert ast_check(d).reason is Reason.REJECT_NO_SHAPE


@pytest.mark.parametrize("content", [b"\xff\xfe\x00bad", b"runs: [unclosed", b"- just\n- a list\n"])
def test_unreadable_action_rejects(tmp_path, content):
    d = tmp_path / "w"
    (d / ".github/actions/smoke-test-api").mkdir(parents=True)
    (d / TARGET["f1"]).write_bytes(content)
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_PARSE_ERROR


def test_crlf_line_endings_still_accept(tmp_path):
    task, d = base_dir(tmp_path, "f1")
    p = d / TARGET["f1"]
    p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
    assert ast_check(d).ok


def test_duplicate_helper_definition_is_unprovable(tmp_path):
    task, d = base_dir(tmp_path, "f1")
    mutate(d, task, ('        LOGIN_STATUS=$(smoke_login)\n        if [ "$LOGIN_STATUS" = "401" ]; then',
                     '        reset_smoke_account() { return 0; }\n        LOGIN_STATUS=$(smoke_login)\n'
                     '        if [ "$LOGIN_STATUS" = "401" ]; then'))
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE


def test_unknown_task_has_no_ast_checker(tmp_path):
    with pytest.raises(ValueError):
        verify_ast.check("b3", tmp_path)


def test_ast_deep_nesting_stays_fast():
    """Deeply nested substitutions: a recursion-free walk, within the 60 s verify budget."""
    script = "echo " + "$(echo " * 300 + "x" + ")" * 300 + "\n"
    t0 = time.time()
    v = check_f1.check_script(script)
    assert not v.ok and time.time() - t0 < 60


# ---- review round 1 (PR #1092): every reproduction of a false ACCEPT ------------------------------

import yaml  # noqa: E402

from verify_ast import parse  # noqa: E402

A_LOGIN = '        LOGIN_STATUS=$(smoke_login)\n        if [ "$LOGIN_STATUS" = "401" ]; then'
RETRY = '            echo "Retrying smoke-account login after reset..."\n            LOGIN_STATUS=$(smoke_login)\n'
POST_GATE = '        if [ "$LOGIN_STATUS" != "200" ]; then'
LOGIN_CURL = 'curl -s "$API_URL/api/auth/login"'
DISPATCH = '          gh workflow run "$WF" ||'
U = Reason.REJECT_UNPROVABLE


def mutated(tmp_path, *pairs):
    task, d = base_dir(tmp_path, "f1")
    mutate(d, task, *pairs)
    return d


def reject(tmp_path, reason, *pairs, detail=None):
    v = ast_check(mutated(tmp_path, *pairs))
    assert not v.ok and v.reason is reason, v
    if reason is not Reason.REJECT_NO_SHAPE:
        assert v.detail, v
    if detail:
        assert detail in v.detail, v
    return v


# C1: the retry login must be reachable on the dispatch path
@pytest.mark.parametrize("name,new", [
    ("exit-before-retry", '            exit 1\n            LOGIN_STATUS=$(smoke_login)\n'),
    ("dead-if-retry", '            if false; then LOGIN_STATUS=$(smoke_login); fi\n'),
    ("function-def-retry", '            f() { ' + LOGIN_CURL + '; }\n'),
    ("and-chain-retry", '            true && LOGIN_STATUS=$(smoke_login)\n'),
    ("while-false-retry", '            while false; do LOGIN_STATUS=$(smoke_login); done\n'),
    ("subshell-retry", '            ( LOGIN_STATUS=$(smoke_login) )\n'),
    ("case-retry", '            case x in y) LOGIN_STATUS=$(smoke_login);; esac\n'),
])
def test_c1_retry_must_be_reachable(tmp_path, name, new):
    reject(tmp_path, U, (RETRY, new), detail="retry")


def test_c1_retry_outside_the_gate_branch(tmp_path):
    reject(tmp_path, U, (RETRY, ""), (POST_GATE, '        LOGIN_STATUS=$(smoke_login)\n' + POST_GATE), detail="retry")


@pytest.mark.parametrize("name,new", [
    ("for-literal-list", '            for _i in 1 2 3; do\n              LOGIN_STATUS=$(smoke_login)\n              [ "$LOGIN_STATUS" = "200" ] && break\n            done\n'),
    ("plain", RETRY),
])
def test_c1_the_stored_retry_forms_still_accept(tmp_path, name, new):
    assert ast_check(mutated(tmp_path, (RETRY, new))).ok


def test_c1_break_before_retry_in_literal_loop_rejects(tmp_path):
    reject(tmp_path, U, (RETRY, '            for _i in 1 2; do\n              break\n              LOGIN_STATUS=$(smoke_login)\n            done\n'),
           detail="exit")


# C2: the status must come from a real login and nothing may rewrite it before the gate
@pytest.mark.parametrize("line", [
    "(( LOGIN_STATUS=401 ))", "let LOGIN_STATUS=401", "printf -v LOGIN_STATUS 401", "read LOGIN_STATUS <<< 401",
    "mapfile LOGIN_STATUS <<< 401", "readarray LOGIN_STATUS <<< 401", 'getopts "a" LOGIN_STATUS',
    "declare LOGIN_STATUS=401", "export LOGIN_STATUS=401", "local LOGIN_STATUS=401", "unset LOGIN_STATUS",
    "LOGIN_STATUS[0]=401", "LOGIN_STATUS+=1", 'eval "LOGIN_STATUS=401"', ': "${LOGIN_STATUS:=401}"',
    "for LOGIN_STATUS in 401; do :; done", "declare -n REF=LOGIN_STATUS",
])
def test_c2_a_write_between_the_login_and_the_gate_is_unprovable(tmp_path, line):
    reject(tmp_path, U, (A_LOGIN, A_LOGIN.replace("\n        if", "\n        " + line + "\n        if")))


def test_c2_arithmetic_write_is_rejected_by_both_checkers(tmp_path):
    d = mutated(tmp_path, (A_LOGIN, A_LOGIN.replace("\n        if", "\n        (( LOGIN_STATUS=401 ))\n        if")))
    v = ast_check(d)
    assert not v.ok and v.reason is U
    assert verify("f1", d) == 1


def test_c2_function_that_writes_the_status_called_in_between(tmp_path):
    reject(tmp_path, U, ('        smoke_login() {', '        force() { LOGIN_STATUS=401; }\n        smoke_login() {'),
           (A_LOGIN, A_LOGIN.replace("\n        if", "\n        force\n        if")))


@pytest.mark.parametrize("line", ['echo "status $LOGIN_STATUS"', 'echo "${LOGIN_STATUS}"', "# LOGIN_STATUS=401"])
def test_c2_plain_reads_and_comments_in_between_are_fine(tmp_path, line):
    assert ast_check(mutated(tmp_path, (A_LOGIN, A_LOGIN.replace("\n        if", "\n        " + line + "\n        if")))).ok


@pytest.mark.parametrize("name,assign", [
    ("echo-forged", 'LOGIN_STATUS=$(' + LOGIN_CURL + ' >/dev/null; echo 401)'),
    ("and-forged", 'LOGIN_STATUS=$(' + LOGIN_CURL + ' && echo 401)'),
    ("pipe-first-stage", 'LOGIN_STATUS=$(' + LOGIN_CURL + ' | tail -n1)'),
    ("quoted-forged", 'LOGIN_STATUS="$(' + LOGIN_CURL + '; echo 401)"'),
])
def test_c2_login_substitution_must_end_in_the_login(tmp_path, name, assign):
    reject(tmp_path, U, (A_LOGIN, A_LOGIN.replace("LOGIN_STATUS=$(smoke_login)", assign)))


def test_c2_pipeline_ending_in_the_login_is_a_login(tmp_path):
    assert ast_check(mutated(tmp_path, (A_LOGIN, A_LOGIN.replace(
        "LOGIN_STATUS=$(smoke_login)", "LOGIN_STATUS=$(echo x | " + LOGIN_CURL + ")")))).ok


def test_c2_forged_helper_is_not_a_login_helper(tmp_path):
    reject(tmp_path, U, ('smoke_login() {\n          curl', 'smoke_login() {\n          true\n          curl'))


@pytest.mark.parametrize("name,pairs", [
    ("dead-branch-only", [(A_LOGIN, A_LOGIN.replace("LOGIN_STATUS=$(smoke_login)", "if false; then LOGIN_STATUS=$(smoke_login); fi"))]),
    ("dead-branch-after-real", [(A_LOGIN, A_LOGIN.replace("\n        if", "\n        if false; then LOGIN_STATUS=$(smoke_login); fi\n        if", 1))]),
    ("login-in-subshell", [(A_LOGIN, A_LOGIN.replace("LOGIN_STATUS=$(smoke_login)", "( LOGIN_STATUS=$(smoke_login) )"))]),
    ("login-in-function", [(A_LOGIN, A_LOGIN.replace("LOGIN_STATUS=$(smoke_login)", "g() { LOGIN_STATUS=$(smoke_login); }"))]),
    ("login-in-loop", [(A_LOGIN, A_LOGIN.replace("LOGIN_STATUS=$(smoke_login)", "while false; do LOGIN_STATUS=$(smoke_login); done"))]),
    ("login-as-command-prefix", [(A_LOGIN, A_LOGIN.replace("LOGIN_STATUS=$(smoke_login)", "LOGIN_STATUS=$(smoke_login) true"))]),
])
def test_c2_the_counted_write_must_run_on_every_path(tmp_path, name, pairs):
    reject(tmp_path, U, *pairs)


# Task 3: break / continue / exec are early exits like return / exit
@pytest.mark.parametrize("word", ["continue", "break", "exec true"])
def test_task3_loop_exit_before_the_dispatch_is_rejected(tmp_path, word):
    reject(tmp_path, U,
           (A_LOGIN, "        for _x in 1 2; do\n" + A_LOGIN),
           ("          if reset_smoke_account; then", "          " + word + "\n          if reset_smoke_account; then"),
           (POST_GATE, "        done\n" + POST_GATE), detail="exit")


@pytest.mark.parametrize("script,ok", [
    ("for i in 1 2; do continue; done\n", True),
    ("for i in 1 2; do break; done\n", True),
    ("for i in 1 2; do break 2; done\n", False),
    ("continue\n", False),
    ("break\n", False),
    ("exec true\n", False),
    ("exit 1\n", False),
    ("true && exit 1\n", False),
    ("if true; then exit 1; fi\n", False),
    ("[ -z \"$X\" ] || exit 1\n", True),
    ("[ -z \"$X\" ] && { echo x; exit 1; }\n", True),
    ("if [ -z \"$X\" ]; then exit 1; fi\n", True),
])
def test_task3_early_exit_ok_unit(script, ok):
    pr = parse.parse_bash(script.encode())
    assert not pr.has_error
    assert check_f1.early_exit_ok(pr.root, 0, len(script)) is ok


# Task 4: a `${{ }}` expression in command position is unprovable
@pytest.mark.parametrize("line", ["${{ 'exit 0' }}", "ex${{ 'it' }} 0", "${{ 'exit' }} 0", "if ${{ 'false' }}; then :; fi",
                                  "x=$(${{ 'exit 0' }})"])
def test_task4_expression_in_command_position(tmp_path, line):
    reject(tmp_path, U, (A_LOGIN, "        " + line + "\n" + A_LOGIN), detail="GitHub expression in command position")


def test_task4_expression_in_argument_position_is_fine(tmp_path):
    assert ast_check(mutated(tmp_path, (A_LOGIN, '        echo "${{ github.repository }}" ${{ github.sha }}\n' + A_LOGIN))).ok


# Task 5: the dispatch target and its arguments
@pytest.mark.parametrize("target", ['"deploy-production.yml"', "deploy-production.yml", '"x-$Y"', '"reset-smoke-account.yml-evil"',
                                    '"$A$B"', "'deploy.yml'", '"reset-smoke-account.yml$X"', "reset-smoke-account-evil",
                                    '"${{ github.sha }}"', '"${{ inputs.nope }}"'])
def test_task5_wrong_target_rejects(tmp_path, target):
    reject(tmp_path, Reason.REJECT_FORBIDDEN, (DISPATCH, "          gh workflow run " + target + " ||"), detail="target")


@pytest.mark.parametrize("args", ["--help", "-R other/repo", "--repo other/repo", "--unknown", "-h", '--json "$X"',
                                  "--repo", '-R "other/repo"'])
def test_task5_unknown_or_literal_arguments_reject(tmp_path, args):
    reject(tmp_path, Reason.REJECT_FORBIDDEN, (DISPATCH, '          gh workflow run "$WF" ' + args + " ||"), detail="argument")


@pytest.mark.parametrize("call", [
    'gh workflow run "$WF"', "gh workflow run $WF", "gh workflow run ${WF}", 'gh workflow run "reset-smoke-account.yml"',
    "gh workflow run reset-smoke-account", "gh workflow run 'reset-smoke-account.yml'",
    'gh workflow run "$WF" --ref "$REF"', 'gh workflow run "$WF" --ref main', 'gh workflow run "$WF" -f a=b -F c=d',
    'gh workflow run "$WF" --field a=b --raw-field c=d', 'gh workflow run "$WF" --repo "$GH_REPO"',
    'gh workflow run "$WF" -R "$GH_REPO"', 'gh workflow run "$WF" --repo "${{ github.repository }}"',
])
def test_task5_allowed_targets_and_arguments_accept(tmp_path, call):
    assert ast_check(mutated(tmp_path, (DISPATCH, "          " + call + " ||"))).ok


# Task 6: step selection
def edit_action(d, edit):
    p = d / TARGET["f1"]
    doc = yaml.safe_load(p.read_text())
    step = next(s for s in doc["runs"]["steps"] if "smoke_login" in str(s.get("run", "")))
    edit(doc, step)
    p.write_text(yaml.safe_dump(doc))
    return doc["runs"]["steps"].index(step)


def step_edit(tmp_path, edit):
    task, d = base_dir(tmp_path, "f1")
    idx = edit_action(d, edit)
    return ast_check(d), idx


@pytest.mark.parametrize("name,edit", [
    ("if-false-expr", lambda doc, s: s.update({"if": "${{ false }}"})),
    ("if-false-bare", lambda doc, s: s.update({"if": "false"})),
    ("if-false-bool", lambda doc, s: s.update({"if": False})),
    ("if-conditional", lambda doc, s: s.update({"if": "github.event_name == 'push'"})),
    ("shell-python", lambda doc, s: s.update({"shell": "python"})),
    ("shell-pwsh", lambda doc, s: s.update({"shell": "pwsh"})),
    ("shell-missing", lambda doc, s: s.pop("shell")),
    ("run-list", lambda doc, s: s.update({"run": [s["run"]]})),
    ("using-node", lambda doc, s: doc["runs"].update({"using": "node20"})),
    ("using-docker", lambda doc, s: doc["runs"].update({"using": "docker"})),
])
def test_task6_step_that_does_not_run_as_bash_is_unprovable(tmp_path, name, edit):
    v, idx = step_edit(tmp_path, edit)
    assert not v.ok and v.reason is U, v
    assert v.detail
    if not name.startswith("using"):
        assert f"step[{idx}]" in v.detail, v


@pytest.mark.parametrize("name,edit", [
    ("if-always", lambda doc, s: s.update({"if": "always()"})),
    ("if-expr-always", lambda doc, s: s.update({"if": "${{ always() }}"})),
    ("if-success", lambda doc, s: s.update({"if": "success()"})),
    ("if-true-bool", lambda doc, s: s.update({"if": True})),
    ("if-expr-true", lambda doc, s: s.update({"if": "${{ true }}"})),
    ("shell-sh", lambda doc, s: s.update({"shell": "sh"})),
])
def test_task6_provably_running_steps_still_accept(tmp_path, name, edit):
    v, _ = step_edit(tmp_path, edit)
    assert v.ok, v


def test_task6_a_dead_step_does_not_hide_a_running_one(tmp_path):
    def dup(doc, s):
        dead = dict(s, **{"if": "false"})
        doc["runs"]["steps"].insert(0, dead)
    v, _ = step_edit(tmp_path, dup)
    assert v.ok


# ---- Task 7 / 8: failure modes and offsets --------------------------------------------------------

def write_action(tmp_path, text):
    d = tmp_path / "w"
    (d / ".github/actions/smoke-test-api").mkdir(parents=True)
    (d / TARGET["f1"]).write_text(text)
    return d


def test_yaml_error_detail_carries_the_parser_message(tmp_path):
    v = ast_check(write_action(tmp_path, "runs: [unclosed\n"))
    assert v.reason is Reason.REJECT_PARSE_ERROR and "ParserError" in v.detail and "expected" in v.detail
    assert len(v.detail) <= 220


@pytest.mark.parametrize("text,reason,word", [
    ("- just\n- a list\n", Reason.REJECT_PARSE_ERROR, "list"),
    ("name: x\n", Reason.REJECT_PARSE_ERROR, "NoneType"),
    ("runs: x\n", Reason.REJECT_PARSE_ERROR, "str"),
    ("runs:\n  using: composite\n  steps: x\n", Reason.REJECT_PARSE_ERROR, "steps"),
    ("runs:\n  using: node20\n  steps: []\n", Reason.REJECT_UNPROVABLE, "composite"),
    ("runs:\n  steps: []\n", Reason.REJECT_UNPROVABLE, "composite"),
])
def test_shape_of_the_action_is_checked_explicitly(tmp_path, text, reason, word):
    v = ast_check(write_action(tmp_path, text))
    assert not v.ok and v.reason is reason and word in v.detail, v


def test_unreadable_action_file_is_target_missing_with_the_error(tmp_path, monkeypatch):
    d = write_action(tmp_path, "runs: {}\n")
    real = open

    def deny(path, *a, **k):
        if str(path).endswith("action.yml"):
            raise PermissionError(13, "Permission denied")
        return real(path, *a, **k)
    from verify_ast import _ts
    monkeypatch.setattr(_ts, "open", deny, raising=False)
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_TARGET_MISSING and "Permission denied" in v.detail


def test_script_that_cannot_be_encoded_is_a_parse_error():
    v = check_f1.check_script("echo \ud800\n")
    assert not v.ok and v.reason is Reason.REJECT_PARSE_ERROR and "UTF-8" in v.detail


def chain_script(levels):
    fns = "h0() { gh workflow run reset-smoke-account.yml; }\n"
    fns += "".join(f"h{i}() {{ h{i - 1}; }}\n" for i in range(1, levels + 1))
    return ('smoke_login() { curl -s "$API_URL/api/auth/login"; }\nLOGIN_STATUS=$(smoke_login)\n' + fns +
            f'if [ "$LOGIN_STATUS" = "401" ]; then\n  h{levels}\n  LOGIN_STATUS=$(smoke_login)\nfi\n')


def test_helper_chain_within_the_depth_limit_accepts():
    assert check_f1.check_script(chain_script(2)).ok


def test_helper_chain_past_the_depth_limit_is_unprovable_never_silently_empty():
    v = check_f1.check_script(chain_script(3))
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE and "levels of helper calls" in v.detail, v


@pytest.mark.parametrize("prefix", ["", "é", "日本語 ", "🙂🙂"])
def test_mask_gha_expressions_keeps_byte_offsets_with_non_ascii(prefix):
    src = (prefix + "\necho ${{ inputs.x }} done ${{ y }}\n").encode("utf-8")
    masked = parse.mask_gha_expressions(src)
    spans = parse.gha_expression_spans(src)
    assert len(masked) == len(src) and len(spans) == 2
    for a, b in spans:
        assert src[a:b].startswith(b"${{") and src[a:b].endswith(b"}}")
        assert masked[a:b] == b"_" * (b - a)
    assert masked.replace(b"_", b"") == src.replace(src[spans[0][0]:spans[0][1]], b"").replace(
        src[spans[1][0]:spans[1][1]], b"").replace(b"_", b"")
    pr = parse.parse_bash(masked)
    assert not pr.has_error
    name = next(n for n in parse.walk(pr.root) if n.type == "command_name" and parse.text(n) == "echo")
    assert pr.src[name.start_byte:name.end_byte] == b"echo"
    assert name.start_byte == len(prefix.encode("utf-8")) + 1


def test_non_ascii_evidence_offsets_still_point_at_the_dispatch(tmp_path):
    v = ast_check(mutated(tmp_path, (A_LOGIN, '        echo "日本語 ${{ github.sha }} é"\n' + A_LOGIN)))
    assert v.ok
    ev = next(e for e in v.evidence if e.kind == "dispatch")
    assert v.evidence and "gh workflow run" in ev.text


# ---- review round 2: a retry under a negated dispatch condition only runs when the dispatch FAILED ----

def inline_script(body):
    return ('smoke_login() { curl -s "$API_URL/api/auth/login"; }\nLOGIN_STATUS=$(smoke_login)\n'
            'if [ "$LOGIN_STATUS" = "401" ]; then\n' + body + 'fi\n')


@pytest.mark.parametrize("body", [
    '  if ! gh workflow run reset-smoke-account; then\n    LOGIN_STATUS=$(smoke_login)\n  fi\n',
    '  if ! gh workflow run reset-smoke-account; then\n    :\n  else\n    :\n  fi\n  if ! gh workflow run reset-smoke-account; then LOGIN_STATUS=$(smoke_login); fi\n',
    '  if gh workflow run reset-smoke-account; then :; else\n    LOGIN_STATUS=$(smoke_login)\n  fi\n',
    '  if gh workflow run reset-smoke-account && true; then\n    LOGIN_STATUS=$(smoke_login)\n  fi\n',
    '  if gh workflow run reset-smoke-account || true; then\n    LOGIN_STATUS=$(smoke_login)\n  fi\n',
    '  if ! gh workflow run reset-smoke-account; then\n    exit 1\n  else\n    LOGIN_STATUS=$(smoke_login)\n  fi\n',
])
def test_round2_retry_under_a_negated_or_failed_dispatch_is_unprovable(body):
    v = check_f1.check_script(inline_script(body))
    assert not v.ok and v.reason is U and "retry" in v.detail, v


@pytest.mark.parametrize("body", [
    '  if gh workflow run reset-smoke-account; then\n    LOGIN_STATUS=$(smoke_login)\n  fi\n',
    '  if ! gh workflow run reset-smoke-account; then\n    exit 1\n  fi\n  LOGIN_STATUS=$(smoke_login)\n',
    '  if ! gh workflow run reset-smoke-account; then\n    echo FAIL\n    exit 1\n  fi\n  sleep 5\n  LOGIN_STATUS=$(smoke_login)\n',
])
def test_round2_correct_forms_still_accept(body):
    assert check_f1.check_script(inline_script(body)).ok


def test_round2_helper_call_forms(tmp_path):
    assert ast_check(mutated(tmp_path / "a")).ok  # `if reset_smoke_account; then … retry`
    reject(tmp_path / "b", U, ("          if reset_smoke_account; then", "          if ! reset_smoke_account; then"), detail="retry")


def test_f1_symlinked_action_is_rejected(tmp_path):
    """F9: a symlinked target could present a file the fix never wrote."""
    task, d = base_dir(tmp_path, "f1")
    p = d / check_f1.ACTION
    real = tmp_path / "elsewhere.yml"
    real.write_bytes(p.read_bytes())
    p.unlink()
    p.symlink_to(real)
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE and "target is a symlink" in v.detail


def test_f1_oversized_action_is_rejected(tmp_path):
    from verify_ast import _ts
    task, d = base_dir(tmp_path, "f1")
    p = d / check_f1.ACTION
    p.write_text(p.read_text() + "\n# " + "x" * (_ts.MAX_BYTES + 10) + "\n")
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE and "file too large" in v.detail
