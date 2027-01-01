# MCP servers (`~/.chela/config.json`)

MCP servers are configured per name under `mcp_servers`, with a choice of two
transports — exactly one of `command` (stdio child process) or `url`
(MCP Streamable HTTP, chela#516) per entry:

```json
{
  "mcp_servers": {
    "oracle-v3": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://example.test/oracle"]
    },
    "soul-mcp": { "url": "https://example.test/mcp" }
  }
}
```

Both accept the shared optional fields (`args`, `env`, `cwd`, `timeout_secs`,
`autoload`). Set `autoload: false` to prevent a server from connecting unless
explicitly named via `--mcp`; defaults to `true` (backward compatible).
Prefer `url` when the backend already serves MCP over HTTP (e.g. behind
nginx): it connects natively instead of spawning a stdio bridge child per
session, which saves hundreds of MB of RAM across concurrent sessions.
Stdio servers inherit chela's environment except provider, search and Claude
CLI credentials (`OPENAI_API_KEY`, `TAVILY_API_KEY`, `ANTHROPIC_*`,
`CLAUDE_CODE_OAUTH_TOKEN`, …) and any upper-case `*_API_KEY`, `*_ACCESS_TOKEN`,
`*_AUTH_TOKEN` or `*_SECRET_KEY` variable (chela#1300). A server that needs a key must list it in
its own `env`, which is applied after the scrub.

**Children have no MCP servers unless you allowlist them (chela#157).** A supervised child
starts, and is offered tools from, only the servers whose entry sets `"allow_in_children": true`.
The key defaults to `false` for every server and must be a boolean. A child here means a
sub-agent, a ledger worker, the `chela orchestrate` decision process and a `chela supervise`
worker. The rule covers every way a server starts: `autoload`, `--mcp`, `memory_servers` and
`--recall`. The child is not granted the `mcp__<server>__*` tools of any other server. This is a
behaviour change: a child that used an MCP server before needs `allow_in_children: true` on it.
Your own top-level session is unchanged and still starts every server it selects. Allowlist only
servers you are willing to give to a process that reads untrusted text. A server that can start
an agent (for example `codex mcp-server`) gives a child that agent.

ภาษาไทย — **โพรเซสลูกไม่มี MCP server เลย เว้นแต่จะอนุญาตไว้ (chela#157)** โพรเซสลูกที่ถูกดูแลจะเริ่ม server
และได้รับเครื่องมือจาก server เฉพาะตัวที่ตั้ง `"allow_in_children": true` เท่านั้น ค่าเริ่มต้นคือ `false` ทุกตัว
และต้องเป็น boolean โพรเซสลูกในที่นี้คือซับเอเจนต์, worker ของ ledger, โพรเซสตัดสินใจของ `chela orchestrate` และ
worker ของ `chela supervise` กฎนี้ใช้กับทุกทางที่ server เริ่มได้ ได้แก่ `autoload`, `--mcp`, `memory_servers` และ
`--recall` และโพรเซสลูกไม่ได้รับเครื่องมือ `mcp__<server>__*` ของ server อื่น นี่คือการเปลี่ยนพฤติกรรม โพรเซสลูกที่เคย
ใช้ MCP server ต้องตั้ง `allow_in_children: true` ที่ server นั้น เซสชันระดับบนสุดของคุณเองไม่เปลี่ยนและยังเริ่มทุก
server ที่เลือกไว้ อนุญาตเฉพาะ server ที่ยอมให้โพรเซสที่อ่านข้อความไม่น่าเชื่อถือใช้ได้ server ที่เปิดเอเจนต์ได้
(เช่น `codex mcp-server`) จะทำให้โพรเซสลูกได้เอเจนต์นั้นไปด้วย

`chela mcp list` shows arguments, HTTP origins, token presence and environment key names.
`chela mcp list --json --show-paths` also adds each stdio server's configured `command` path (opt-in, JSON only; it can reveal local directories, so keep it out of shared logs).
`chela mcp add NAME` takes `--command COMMAND` (with repeatable `--arg`) or `--url URL`,
plus optional `--autoload true|false`, `--timeout-secs 1..86400`, and `--replace`.
`chela mcp remove NAME` deletes a definition. For HTTP servers, `add --url URL`
accepts `--auth-token-file PATH`: a regular UTF-8 file of at most 8 KiB, not a
symlink. Trailing newlines are stripped; the token is stored in `config.json`.
For a caller that has authorised one specific file, `--auth-token-file-id DEV:INO` and
`--env-file-id DEV:INO` (decimal `st_dev:st_ino`, each requires its file flag) open the path
component by component without following any symlink, then compare the same descriptor's
dev and inode and require a regular file. A symlink anywhere in the path (pass a canonical
path; parent components are opened directory-only), a path ending in `/` or `/.`, a `..`
component, a non-regular file (a socket included) or a different file is refused with exit 2
and a message naming the cause (`symlink in path (not followed)`, `not a regular file`,
`file identity mismatch`, ...); with the id flags an unreadable or missing file also exits 2
(for `--env-file` too). Without the flags behaviour is unchanged. A symlink anywhere in the
path is refused, including system links such as macOS `/tmp`, `/var` and `$TMPDIR`
(`/var/folders/...`), so the caller must pass a canonical (realpath) path. The check binds
the inode, not the content: a hardlink to the same file is accepted, and an in-place edit
of that file after it was authorised is read as is.
`chela mcp check` checks executable paths and HTTP(S) URL syntax in name order.
It does not launch servers, use the network, or support `--probe`.

```sh
chela mcp add playwright --command npx --arg @playwright/mcp@0.0.84 --arg --headless --arg --isolated --arg --browser --arg chromium --autoload false
```

Keep secrets in `env`, not arguments, and keep config and backups private. Edits preserve unrelated JSON values, not formatting; running sessions are unaffected. Other writers can race between final comparison and rename.

| Exit | Errors |
| --- | --- |
| 1 | `check` found an invalid server definition (E0); an `add --env-file` read failure (without `--env-file-id`) or parse failure. |
| 2 | Invalid flags or configuration; the edit was refused, including a file-identity refusal. Token-file errors identify the path and cause (E11); values starting with `-` are invalid for `--command`, `--url`, and `--auth-token-file` (E13). |
| 3 | Config path, lock, concurrent edit, or I/O failure. If directory sync fails after rename, the edit is committed but not confirmed durable: stderr says `config.json updated, but directory sync failed`. |

## Images from MCP tools (chela#10)

An MCP tool result may hold `image` content (a screenshot from a browser server, for example).
chela keeps an image only when its `mimeType` is `image/png`, `image/jpeg`, `image/gif` or
`image/webp`, its `data` is standard padded base64, it is at most 5 MB decoded, and its first
bytes carry the declared type's header (PNG signature and IHDR chunk, JPEG start-of-image and
a marker, GIF header and screen descriptor, WebP RIFF header whose size matches). One result
keeps at most 20 images; later ones become a note unread. The result text the model, the event log, the transcript and the
display see holds `[image: png, 48213 bytes]` where the image stood; an image that fails a check
is `[image omitted: <reason>]` and is dropped. A stdio or SSE MCP response is also bounded by the
4 MiB line limit of the transport, so in practice an image over about 3 MB does not arrive.

The image itself goes only to a model that takes image input, named exactly (a dated
snapshot such as `gpt-4o-2024-08-06` counts as its model): Claude models (`claude-*` except
`claude-1`, `claude-2` and `claude-instant`), OpenAI `gpt-4o`, `gpt-4o-mini`, `gpt-4.1`,
`gpt-4.1-mini`, `gpt-4.1-nano`, `gpt-5`, `gpt-5-mini`, `gpt-5-nano`, `gpt-5.N`, `o3`, `o3-pro`
and `o4-mini`, and `chatgpt-codex/` `gpt-5`, `gpt-5-codex`, `gpt-5.N`, `gpt-6.2-sol` and
`gpt-6.1-terra`. The two `gpt-6` IDs are Codex-only and exact. Every other model
(text-only ones such as `o3-mini`, GLM, DeepSeek, OpenCode, Grok, and all `agent/` models)
reads `[image not shown: this model does not take images]` in place of a tool image. Anthropic
gets tool images inside their tool result; the OpenAI and Responses formats put them in one
user message after the tool results. Framed [prompt files](interactive.md#prompt-files), by
contrast, put pictures after the text in the prompt's own user message. A picture on a new
prompt is refused before the provider call if the active model does not take images. One
request or session holds at most 20 images and 15 MiB, newest first.

**Image bytes are not redacted.** The secret redactor runs over the result text, not over the
image: text drawn inside a screenshot (a token on a page, for example) reaches a vision model as
it is. Images are kept in memory for the session only: the session file and the session store
keep the placeholder, so a resumed session has no images. Errored results keep no images.

Old images are replaced by a note (tool results) or a size-and-format placeholder (prompts).

When a provider refuses a request because of its images, chela sends the request once more
without them and warns with the provider's text. After the retry succeeds, those images are not
sent to that model again in this session. A request without images, or one whose answer had
already started to show, is not retried.
