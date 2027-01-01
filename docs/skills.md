# Skills on/off (`chela skills`, chela#45)

`chela skills list [--json]` lists the skills found from the current directory (`.claude/commands` and
`.claude/skills`, up to the repository root) with `enabled`, `source` (`project_commands` or
`project_skills`) and `location` (`cwd` or `parent`), the built-in skills, and `disabled_unknown`
(names on the list that no skill here carries). `chela skills disable NAME` and `enable NAME` switch
one skill off or on (`chela skills import` adds one, see below); `--json` prints exactly one JSON line, and a failure prints
`{"ok":false,"error":"<code>"}` plus one fixed stderr line, never a path or skill text.

The switch is the top-level `disabled_skills` array in `config.json` (at most 256 names). It is **global
by name**, not per project (JSON says `"scope":"global"`), and skill files are never edited. A disabled
name is refused by the `skill` tool (`skill disabled: NAME`) and does not fall back to a built-in skill
of the same name or alias (for example `prp-core:prp-plan`). A chela older than this key ignores it and
keeps every skill on. Built-in skills cannot be disabled; `enable` removes a stale built-in entry from a
hand-edited list. A skill whose name `list` hides (not a plain shape, or key-shaped) cannot be toggled.
Running sessions are unaffected.

## `chela skills import`

`chela skills import <dir|file.md> [--name NAME] [--replace] [--json]` copies one skill into the
current folder's project as `.claude/skills/NAME/SKILL.md` (skills are per project; there is no global
skills directory). A `file.md` becomes `SKILL.md`; a directory must hold a `SKILL.md`, and every regular
file under it is copied with its relative path, except `.DS_Store` (macOS Finder metadata): a regular file of
that exact name with no other hard link is skipped at any depth, and is neither counted in `files` nor in the
limits below. The name is `--name`, else the directory name or file
stem; it must be a plain skill name (`invalid_name` otherwise) and not one of the built-in skills
(`reserved`). Nothing is executed. A symlink anywhere in the source, or in `.claude` or
`.claude/skills` of the target, is refused (`symlink`), never followed; a directory or file swapped for a link while the copy runs is refused too (every file is opened without following links or blocking, and must still be the same file and directory it was when listed). A source file with more than one hard link is refused (`hardlink`). Limits: at most 4 path
components below the source directory, 64 entries (files and directories) and 1 MiB of file bytes
(`too_large`). A source that holds a file that is not a regular file or a directory, a name that is not
printable UTF-8, a `file.md` that does not end in `.md`, or a `SKILL.md` that is not UTF-8 is
`invalid_skill`; apart from `.DS_Store`, nothing is skipped silently. Copied files are mode 0644 and directories 0755.

If the name is taken (a package of that name, or a `.claude/commands` skill of that name at this
level, which would hide the package) the import is refused with `exists`. `--replace` swaps a package
in: the copy is built next to it, the old one is moved aside, the new one renamed in, and only then the
old one removed; where the system can swap two directories in one step it does, so an interrupted run leaves the old skill or the new one. Otherwise a failure puts the old one back, and if it cannot (another import took the name at the same moment) the old copy is kept in `.claude/.chela-import-old-*` and never deleted; a Ctrl-C at the wrong moment on that fallback also leaves it there. Leftover `.chela-import-*` directories are never listed as skills. An import does not change `disabled_skills`: if the
name is currently disabled the result says `"enabled":false` (the text output says so too). `--json`
prints exactly one line, `{"name","location":"cwd","files":N,"replaced":bool,"enabled":bool}`.

## `chela skills create`

`chela skills create NAME [--json]` writes a starter `.claude/skills/NAME/SKILL.md` in the current
folder. Replace its description and fill in when to use it, the steps, and how to check the result.
Create uses the same name, link and file mode rules as import. An existing package or a command of
the same name in this folder is `exists`; a built-in name is `reserved`. There is no `--replace`.
Create does not change the global switch for a starter. `--json` prints exactly one line with
`name`, `location` (`"cwd"`), and `enabled` (true or false).

### Tools of the last task

`chela skills create NAME --from-last-task [--json]` writes the same starter and adds a list of the
tools that the newest stored session of this exact folder that used a tool called. It looks at the
newest 50 sessions of the folder that can be read; headless and helper runs count too if they saved a
session. If none of them used a tool, or no tool name can be shown, it exits 1 with `no_task` and
writes nothing. The list can miss tools: calls that compaction removed from the stored session, and
names after the first 32 of one `agent/` turn, are not stored.

Only tool names are copied: no prompt, answer, tool input or output, path or session ID. Write what
the task was in your own words. A tool name is shown only if it is 1 to 64 letters, digits, `_` or
`-`, and it is masked like other session text. JSON adds `"from_last_task":true`.

| Exit | Codes |
| --- | --- |
| 1 | `not_found` (disable of a name not found here; enable of a name neither found nor listed; an import source that does not exist), `not_toggleable`, `too_many` (the list already holds 256 names), `no_task` (no stored session of this folder used a tool), `exists`, `reserved`, `invalid_skill`, `symlink` (import or create), `too_large`, `hardlink` (import). |
| 2 | `usage`, `invalid_name`. |
| 3 | `invalid_config`, `config_locked`, `config_changed`, `io_error`, `home_unresolved`, `cwd_unresolved`. |

A refused `enable` takes no lock and creates nothing (no `CHELA_HOME`, no lock file).
