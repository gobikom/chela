# Read-only review pass (chela#747)

A one-shot run that can read the workspace (plus the trusted roots below) through its tools, with no write tools, no shell and no MCP. The model's prompt also carries project context chela loads itself (see the last bullet):

```sh
env -u CHELA_TRUSTED_PATHS chela -p "<review prompt>" --cwd <bundle> \
  --tools read_file,grep_search,glob_search --mcp none \
  --sandbox read-only --policy headless --result result.json
```

- `--tools` narrows the tool set (never widens; `agent` is always dropped); `bash`,
  `write_file`, `edit_file` and every MCP tool are refused as "not enabled". The `skill` tool
  may still be advertised to the model, but the executor refuses it the same way.
- `--mcp none` starts no MCP server, whatever `~/.chela/config.json` lists. Do not add
  `--recall`: it admits that one memory server even under `--mcp none`.
- File tools are confined to `--cwd` plus the trusted roots (default `~/.task-state`); chela's
  credential and config files under `$CHELA_HOME` are outside it unless `--cwd` contains
  `$CHELA_HOME`. `CHELA_TRUSTED_PATHS` in the environment adds more trusted roots, hence the
  `env -u` above. Never point `--cwd` at `$HOME` or at any directory that contains a credential or
  secrets store (`~/.config/chela`, `~/.codex`, `~/.claude`).
- `--sandbox read-only` also refuses `write_file`/`edit_file` if a tool list ever widens.
- The model's prompt also carries inputs chela loads itself, outside the file tools: instruction
  files from `--cwd` and every parent directory (`CLAUDE.md`, `AGENTS.md`, `CLAUDE.local.md`,
  `.claude/CLAUDE.md`, `.claude/AGENTS.md`, `.claude/instructions.md`), global instructions from
  `$CLAUDE_CONFIG_HOME/CLAUDE.md` (or `~/.claude/CLAUDE.md`), `$CODEX_HOME/AGENTS.md` (or
  `~/.codex/AGENTS.md`), and `$CHELA_HOME/instructions.md`, prompt overrides in
  `<cwd>/.chela/prompt/` and `$CHELA_HOME/prompt/`, the names of skills found under
  `.claude/commands` and `.claude/skills`, and the branch line and changed-file count of the
  enclosing repository's `git status`. Disable individual global files with
  `instructions.load_claude`, `instructions.load_codex`, or `instructions.load_chela` in
  `config.json`; `--no-user-instructions` skips the globals and parent instructions.
  Treat the bundle as untrusted input: stage it in a directory
  outside any git repository, with no `.chela/`, `.claude/`, `CLAUDE*.md` or `AGENTS.md` of the
  PR under review, and none of your own above it.
- The default trusted root is `.task-state` in the PARENT of `$CHELA_HOME` (`~/.task-state` for
  the default `~/.chela`) and is always readable by the review pass. To keep other sessions' state
  out of reach, set `CHELA_HOME=<fresh-dir>/.chela` where `<fresh-dir>` is created for this review
  alone and is not shared (not `/tmp` itself), so the root becomes `<fresh-dir>/.task-state`. This
  layout is described from the source and is not covered by the test.
- There is no `--output-schema`; validate the final message yourself (the review CLI fails closed).
- A clean run exits 0 with `status` `completed` or `stopped`; the answer is `summary` in the
  `--result` file.

`crates/chela/tests/review_pass_e2e.rs` covers the tool set, `--mcp none`, the refusals and the credential probes on the shipped binary. The prompt inputs and the `--sandbox read-only` layer above are described from the source, not covered by that test.
