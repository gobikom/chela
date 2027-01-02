# Terminal UI

`chela-tui` takes chela's own options directly (for example `chela-tui --model <name>`). Typing `/help` in it lists its keys and commands. Typing `/` there lists the commands and the skills of the session.

The draft box starts at one text row and grows to six, with fewer rows on short terminals. The status strip, draft box, and footer sit at the bottom of the inline viewport. Long lines wrap on screen without changing what Enter sends; `ctrl+j` inserts a real newline. In the draft, Tab inserts a tab unless a menu or panel takes the key. Tabs advance to the next four-column stop on screen, or fill the row if it is narrower than a stop; a tab that does not fit in the rest of a row moves to the next one. Prompts are trimmed at both ends, including spaces, newlines and tabs; tabs inside a prompt stay. If the draft is taller than the box, it scrolls to keep the cursor visible and shows the cursor row and total rows on the bottom border when there is room. With the slash list open, the box stays at one text row.

## Start

When no model is set (no `--model`, no `CHELA_MODEL`, no `model` in `config.json`, and the run resumes nothing), a start of the terminal UI looks for your sign-ins first (the plain prompt that `chela` opens without `chela-tui` does not):

- **One subscription sign-in** (Codex, Claude Code or Grok): chela starts on it and says so in one line. Change it with `/model`. If another provider's check did not finish (a slow `claude`, say), the same line names it; so does the paid-key line below.
- **Several, or none:** chela starts nothing and opens the model list ([Choosing a model](#choosing-a-model)). On a terminal too small to draw it, it prints the exact commands to use and exits with status 2.
- **A paid API key** is never picked for you. If your only keys are paid and one serves the built-in model, chela starts on the built-in model as before and says that it uses a paid key; otherwise you choose, as above.

A Codex or Grok sign-in whose access token has lapsed still counts when it holds a refresh token, since a start renews it; without one (an empty or missing field) it is listed as expired. A Codex CLI login counts without being imported, and the look changes no file. A Claude Code login counts as a subscription only when `claude auth status` reports a claude.ai login with Anthropic itself. Any other way of signing in (a token, a gateway, an API key) is listed as signed in and is never started for you. Claude Code's own settings, such as a custom base URL or headers, still apply to `agent/...` models. If the look itself fails, chela starts as before, on your set model or else the built-in one, and says that it may use a paid API key.

Short names pick a model as the only first word: `chela sol` (Codex), `chela grok`, `chela sonnet`, `chela opus`, `chela haiku`, `chela deepseek` (which goes through OpenCode with a paid API key). `chela-tui` answers a short name that is neither first nor the value of an option with a usage error. An alias of the same name in your model registry wins, and the list then shows `chela --model <id>` for the model it no longer names. `chela-tui sol` does the same.

**Resuming** (`--continue`, `--continue <id>`, `--resume`): when no model is set, the session opens on the model it was created with and says so (`resuming on chatgpt-codex/gpt-6.2-sol`), so a session that started on a sign-in resumes on it. The record does not say how the session was paid for, so the line adds `This may use a paid API key.` for every model but `chatgpt-codex/...`, `grok-sub/...` and `agent/...`, and `may be billed` for an `agent/...` model unless `claude` reports a claude.ai sign-in. A later `/model` switch is not recorded. If the record cannot be used (no session, one another chela still holds, a model name that does not look like one), or with `--model-registry`, `--auth` or `--session-dir`, the resume starts as it did before. A held session includes the two minutes after a chela was killed; where the session would have resumed on its recorded model, chela says that the session is in use.

All of this happens only when stdin and stdout are a terminal: a piped or scripted run behaves as before. `chela models --choices` (`--json` for machines) prints what a start would do and why. Typed by hand it checks the Claude Code sign-in too, whatever model is set.

Text typed or pasted in several lines while the sign-ins are being checked stays one unsent draft.

## Choosing a model

The model list opens in place of the input box:

- when you send `/model` with nothing after it (`/model <name>` and `/model --list` work as before);
- at a start with no model chosen, as described under [Start](#start);
- when chela ends because a sign-in or key was refused. The messages that got no reply, and your draft, are put back in the input box, unsent.

Type to filter, Up and Down to move, Enter to use the row in this chat, Tab to make it the default for new chats, Esc to close. The list marks the model in use and the default, and says `paid API key` on every row that may cost money. A list that opened by itself never selects a paid row for you.

Each sign-in is shown as ready, sign-in expired, needs a key, signed out or not checked. Claude Code shows `checking` until `claude` answers. Enter or Tab on a row that is not ready starts and saves nothing: it shows the command that fixes it.

Enter switches the chat in place where chela can. Moving to an `agent/...` model, or to one that needs it, restarts chela on the same saved session. During a reply nothing is switched; choose again when it ends.

Tab writes only `model` in `config.json` and keeps every other setting. It refuses, and leaves the file as it was, when the file is a link, is not a plain file or does not hold valid settings. `CHELA_MODEL`, when set, still wins over the saved default. `chela models --set-default <id>` does the same from a shell.

## Keys in the input box

The transcript is written above the live viewport. After a size change, if the kept transcript (up to 500 saved rows) has at least as many rows as the screen, every visible row belongs to the TUI: it clears the visible screen and writes the tail again with the box at the bottom, without asking the terminal for the cursor. Otherwise, when shell text may still be on screen, it redraws the box in place when no smaller size was sampled, no row is unconfirmed, and the cursor is in the column it was left in. In every other case it clears from the cursor row down (or nothing if the cursor may be elsewhere or the terminal does not answer), scrolls the rows above that point into the scrollback, and writes the kept transcript again from the top with the box behind it. Old pieces of the box can so end up in the scrollback, but those of this run do not stay visible. Scrollback is never erased, so it can still contain copies of rows after a resize. If the TUI cannot write pending transcript rows before quitting, it prints them to stderr. Quitting with an unsent draft leaves it on screen when the terminal can still be drawn to. On SIGTSTP it puts the terminal back as at exit, stops the chela processes it started (not the commands that those run) and itself; on SIGCONT it sets raw mode and the other modes again and draws the box again in place, with an open approval question disarmed until it is drawn. After `bg` it stops again until `fg` brings it back; a TERM, HUP or INT sent while it is stopped ends it once it is continued, without drawing. When chela skips a repeated prompt within five minutes, one notice row says that the prompt was not sent, and to change it; skipped agent mail adds no row, except in a replay or with a chela that reports no input events, where nothing tells whose text it was.

Keys typed before the first frame appear in the box, and an Enter sent then sends that line once chela is ready, exactly once; a bracketed paste with line breaks stays one prompt.

Left and Right move by one character cluster; Backspace and Delete remove one before or after the cursor. Home and End go to the ends of the row as shown. On a full row followed by a wrap or a typed newline, End stops before the last cluster because there is no cell after it. At the end of a full draft, End puts the cursor on a new display row without inserting a newline. Up and Down move through wrapped rows and typed newlines, keeping your starting column until you press another key or recall a history entry.

Up at the first row recalls older entries. Down at the last row recalls newer entries and brings back your draft after the newest one. Editing a recalled entry makes it your draft, in place of the one you had before. History includes sent prompts and commands, is kept only in memory for this session, and holds up to 100 entries or 1 MiB. A single entry over 1 MiB is not kept. Approval edits are not saved in history. Open menus and panels take their own navigation keys.

Without the approval channel, the `[proactive]` lines chela writes to its stderr are shown as notice rows, masked and cleaned like other text from chela; its `[proposals]` lines too. Use the `chela` of the same release: an older one answers `/proposals` on stderr only, where list and detail lines stay in the log, and an approval then keeps showing as working. Other stderr text stays in the log. With the approval channel on, if the session refuses `/proactive` or `/proposals` because it was started without the required flags, the draft box clears. Editing the command cannot enable it. With or without the channel, in a session started with `--unattended`, `/proposals approve` shows as working from the moment it is sent until its reply, so the first ctrl+c stops the run instead of quitting. If chela exits while an approval card is open, the card closes and the transcript says the request was not answered. Once the TUI receives `process_end`, late output cannot bring back the `working` indicator or open an approval card for that child.

## Tool rows

Successful file reads, searches, file listings and shell commands can share one dim summary row. Failed, unfinished or truncated calls keep their own rows, as do shell diffs and sandbox overrides. A repeated read or search answered from chela's tool cache stays in the group and counts like the others, and its line in the expanded view says it was answered from the cache. The shell summary counts commands that wrote to stderr. A successful command that otherwise qualifies is grouped whatever it does, including writing files; `--tool-rows all` shows each one. The summary appears before the next transcript entry, when the turn ends, or after 256 finished calls. The status strip shows the newest running tool and, when there is room, its command or path. The command or path gives way before the session cost, which is shown whole or left out. Below 80 columns, when there is no room for the command or path, the text of the queued line, the turn number, the agent count and the queue count give way to it, in this order. The allow-all mark always stays.

Press `ctrl+o` to open the most recent group, expandable tool output, or collapsed diff. For a group, it names every call in order, shares the remaining space among their outputs, and reports omitted rows at each call. A multi-file `read_files` call expands to one row for each file name, with the error of a file that could not be read, within the same row limit. A group keeps at most 1 MiB of output for expansion; after that it keeps only call rows and line counts. `--tool-rows grouped` is the default. Put this option before chela's options. It does not change `--plain` output.

## Work panel

ctrl+t opens a work panel in place of the input box. It has four tabs:

1. The sub-agents of the session, with the agent definitions.
2. The skills. Enter on a skill puts `/name ` in the draft. Esc closes the panel.
3. The tasks of the work folder.
4. The configured MCP servers.

The panel needs 10 terminal rows and closes when an approval request arrives.

### Reading tasks and servers

The last two tabs are read-only snapshots that `chela-tui` reads itself with `chela tasks list --json` and `chela mcp list --json` (at most 5 seconds and 1 MiB each). So they also work in a session where `/tasks` is off and after chela exited. Choosing the tab reads it, `r` reads it again, and the row above the list says how old it is. Up, Down, Home, End, PageUp and PageDown move the mark, which stays on its task or server when a read changes the rows.

## Actions on a task or server

In the tasks and MCP tabs a key asks for an action on the selected row:

| Tab | Keys |
| --- | --- |
| Tasks | `a` approves, `d` denies, `c` cancels |
| MCP servers | `e` enables, `x` disables, `t` tests |

### Confirming with `y`

The panel then shows the whole command (`run chela mcp enable docs --json?`), and only a plain `y` pressed after that row is on screen runs it. The question ends with nothing run on any of these:

- any other key, or a paste
- an approval request
- a read that no longer lists the row, or lists it changed in any column as shown (for a task also in its whole reason, which names the request it waits on, though the row shows only its first 64 characters)
- 30 seconds since the action key was pressed

A size change sampled before the key is handled disarms the question, even if the key has already been read. If the terminal is too narrow to show the whole command or the footer sentence that says where it runs (under 59 columns), the panel says so and `y` runs nothing. The 30 seconds go on meanwhile. Once the whole question is drawn again, `y` counts after 300 ms.

### Approving a task

`a` differs in one way: it first reads the request the task waits on, with `chela tasks show <id> --json` (the limits of the other reads, one such read at a time). Until the answer is there the row says `reading the request of #4` and `y` runs nothing.

The question then shows that request above the command: which point asks (dispatch, accept or irreversible), the gate that asked and the reason of its rule, and for an irreversible request the action and the command.

How the request is drawn:

- Each character of these texts is drawn or named (`⟨U+202E⟩`), and a long text goes on in the next row, set in by four cells. Nothing is cut, and no row begins with a text of the request (runs of blanks in who asked and the reason are shown as one blank).
- Only the first row, which begins with the panel's own `approve #4?`, and the rows of the command begin at the edge.
- Every other row of the request (what goes on from a row, and the row of the action and its command) is plain too, and only the command that `y` runs is bold.

The command under it names the request that was read: `--expect-request` with its dispatch id, then `--expect-sha` with the whole digest of its command for an irreversible request, or `--expect-point` with the asking point otherwise. So chela approves only the request that was on screen and refuses when the task waits on another one by then.

`y` counts only when every row of the request, every row of the command and the footer sentence are on screen whole. The panel has 6 rows, of which the question gets 5, also in a session that shows the red `⚠` row. A question that needs that row too is asked with the red text, whole, on the panel's top border in place of the tab names. A question that fits under the red row leaves it there, and so does a terminal too narrow to hold it whole on the border.

A request and its command that do not fit in those rows are not asked about (`too long to show here: read it with chela tasks show 4`). There is no question either, and one row says why, when:

- the request could not be read
- the task is not blocked on a gate request
- chela would not approve the request (`not approvable: <reason>`)
- it is a repeat (`repeat request: approve it from a shell with --repeat`): the panel never passes `--repeat` or `--all-cwd`

For `a` the 30 seconds count from the answer of that read, since the key started a read and not a question.

## What `y` runs

The command is one of:

- `chela tasks approve <id> --expect-request <dispatch id>` with `--expect-sha <digest>` or `--expect-point <point>`
- `chela tasks deny <id> --reason "denied from the terminal UI"`
- `chela tasks cancel <id> --reason "cancelled from the terminal UI"`
- `chela mcp enable|disable|test <name> --json`

`chela-tui` starts it itself, with the same chela program as the reads. **It runs as you, outside the session's sandbox and policy,** exactly as the same line typed in a shell would (`t` starts the server's configured command).

`t` alone runs in `/` and not in the work folder, so that a relative path in that command does not start a file the session wrote there. An entry that sets its own `cwd`, or names a file in the work folder by its full path, still can. A server that needs the work folder may therefore fail its test here.

One action runs at a time. `chela-tui` stops a chela that has not ended after 30 seconds, and after 45 seconds for `chela mcp test`, which gives a server up to 31 seconds itself. The limit is on chela: a server that `t` started can outlive a chela that was stopped at the limit or by quitting `chela-tui`.

## Results and failures

The action's first line of output, or why it failed, is written to the transcript, and the tab is read again. When you quit before it ended, a row names the command and says that its result is unknown.

A failure is followed by why, in chela's own words: the first line with text of what chela printed, else of its error output (of which the first 4 KiB are kept), cleaned like every other text of chela and cut to 200 characters. It is also on the row above a list that could not be read (`not read · r reads again · as of 3s ago · chela exit status: 1: …`, the reason last so a narrow terminal cuts it and not the way to read again). The transcript gets the whole reason, once for each new failure.

A failed approve still ends in `press a to read the request again`, because the task may wait on another request by then, or chela may have recorded the approval of a task that had already moved on (`chela tasks show <id>` says which).

A row whose id is not a plain word (letters, digits, `.`, `_`, `-`; at most 64; a letter or digit first) cannot be acted on from the panel. The two tabs run no chela, and say why in place of a result, when the chela program lives inside the work folder, has other hard links, is no longer where it was at start-up, or cannot be found (`could not start chela`).
