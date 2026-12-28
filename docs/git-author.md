# Git commit author

chela runs every bash child with `HOME` pinned to `<workspace>/.sandbox-home`, which hides
your `~/.gitconfig`, so git would otherwise author commits as `<OS name> <user@hostname>`.
Set the author in `config.json`:

```json
{"git": {"author": "chela <371166334+chela-harness@users.noreply.github.com>"}}
```

The value must be `Name <email>`: a non-empty name without `<`, `>` or control characters, and
one `local@domain` email. Anything else fails at load. When set, every bash child (sandboxed
or not, supervised or not) and `monitor_start` gets `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL`.
Only the author is set. The committer stays the operator: it comes from the repo-local
`user.name`/`user.email` or from `GIT_COMMITTER_*`. chela also adds `user.useConfigOnly=true`
to the child's `GIT_CONFIG_*` block, so a missing committer identity makes `git commit`
fail rather than fall back to `user@hostname`. The same setting also makes `merge`, `rebase`,
`cherry-pick`, `stash` and `tag -a` fail when no committer identity is configured. The config
overrides a `GIT_AUTHOR_*` inherited from chela's own environment, but a `GIT_AUTHOR_*` value
in an operator-configured `extra_env` (the operator's secrets injection, not model-controlled)
overrides the config. An `extra_env` that sets `GIT_CONFIG_COUNT` or `GIT_CONFIG_KEY_n` can
also drop the no-fallback guard on unsupervised paths. With no `git.author`, the child environment is unchanged. This is
attribution, not a security boundary: a command can still set `GIT_AUTHOR_*` itself.
The author is applied by the `ChelaToolExecutor` tool path (`with_git_author`). The library entry
points `chela_tools::bash::execute_bash` and `chela_tools::monitor::Monitor::start` do not apply `git.author`: they pass no
author, so their children keep the unchanged environment. An inherited `GIT_CONFIG_COUNT` above
1024, or one that does not parse as a number, is not trusted: the block is rebuilt from index 0 with
only `user.useConfigOnly`, so inherited `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` entries are dropped
for that child.
The repo-configured verify commands (`verify_commands`, `test_after_edit`) run with the same author and `user.useConfigOnly` guard.
Commits are attributed to chela so the history shows which changes the harness made.
