# Subagents

A subagent is never launched with `--mcp` or `--recall`, and a caller cannot add them: each
starts servers (operator-configured commands), and `--mcp NAME` would start even an
`autoload: false` server the parent never started. The child's MCP tools are bounded by the
`--tools` list it is given, which holds only the parent's. The child itself starts only the
servers marked `allow_in_children: true` (see [MCP servers below](mcp.md#mcp-servers-chelaconfigjson)). An `agent` tool `model` (per call or
from a definition's `model:`) must run on the parent's provider and credential set: the `agent/`
bridge, `anthropic`, `codex`, `openai`, `zai`, `grok`, `deepseek` and `opencode` are separate.
A model registry alias is resolved first, through the registry the child would read
(`CHELA_MODEL_REGISTRY`, else `soul-orchestra/models.lastgood.yaml` under the config directory),
and the child is given the resolved id. A model other than the parent's must name its provider
(`claude-…`, `gpt-…`, `glm-…`, `chatgpt-codex/…` and so on); an unprefixed name is refused.
A refused model starts no child, and the error names the model and the providers but no
credential (chela#157).

ภาษาไทย — ซับเอเจนต์ไม่ได้รับ `--mcp` หรือ `--recall` และผู้เรียกใส่เพิ่มเองไม่ได้ เพราะทั้งสองสั่งให้เริ่ม
server (คำสั่งที่ operator ตั้งไว้) และ `--mcp NAME` จะเริ่มได้แม้ server ที่ตั้ง `autoload: false` ซึ่งพาเรนต์ไม่ได้เริ่ม
เครื่องมือ MCP ของซับเอเจนต์ถูกจำกัดด้วยรายการ `--tools` ที่ได้รับ ซึ่งมีเฉพาะของพาเรนต์ และซับเอเจนต์เริ่มเองเฉพาะ server
ที่ตั้ง `allow_in_children: true` (ดูหัวข้อ [MCP servers](mcp.md#mcp-servers-chelaconfigjson)) ส่วน `model` ของเครื่องมือ
`agent` (ต่อการเรียก หรือจาก `model:` ใน definition) ต้องใช้ provider และชุด credential เดียวกับพาเรนต์ โดย bridge
`agent/`, `anthropic`, `codex`, `openai`, `zai`, `grok`, `deepseek` และ `opencode` นับเป็นคนละชุด alias ใน model registry
จะถูกแปลงก่อนด้วย registry เดียวกับที่ซับเอเจนต์จะอ่าน (`CHELA_MODEL_REGISTRY` หรือ `soul-orchestra/models.lastgood.yaml`
ใต้ config directory) แล้วส่ง id ที่แปลงแล้วให้ซับเอเจนต์ model ที่ไม่ใช่ของพาเรนต์ต้องระบุ provider ในชื่อ (`claude-…`,
`gpt-…`, `glm-…`, `chatgpt-codex/…` เป็นต้น) ชื่อที่ไม่มี prefix จะถูกปฏิเสธ
model ที่ถูกปฏิเสธจะไม่เริ่มซับเอเจนต์ ข้อความ error ระบุชื่อ model และ provider แต่ไม่ระบุ credential ใดๆ (chela#157)
