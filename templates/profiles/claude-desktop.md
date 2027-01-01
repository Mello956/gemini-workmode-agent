### 客户端特化配置：Claude Desktop (`claude-desktop`)
- **MCP 与工具适配**：优先通过已挂载的 Filesystem MCP / 受控工具完成读写，配合 `CLAUDE.md` 与 `AGENTS.md` 协同工作；当缺少本地终端执行权限时，自动按“纯文件模式”将可执行脚本输出至 `{{WORKSPACE_PATH}}\workspace\outbox\`。
