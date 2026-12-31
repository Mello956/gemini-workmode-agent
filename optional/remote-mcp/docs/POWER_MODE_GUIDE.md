# Remote MCP 进阶实战指南
## 1. 双模式分工
- **本地满血（V1.1 桌面 Work Mode）**：电脑前主力，文件读写 + 本地命令审批。
- **远程受控（V2.0 Remote MCP）**：手机外出派活，免去小屏戳远程桌面。
## 2. 远程权限进阶两档
- **1A（读写分离，推荐）**：`workspace` 开 `allow_code_write=true`；另建平级只读目录（`mode: ro`）放人工审过的脚本，`run_py/run_ps1` 仅绑定该只读目录。
- **1B（`run_py` 准满血）**：`workspace` 开 `allow_code_write=true`，仅开 `run_py`（不开 `run_ps1`），**保持 `enable_tier2_browser=false`**，严禁向远程对话喂入不可信外部内容。
## 3. 避坑与上线必查
- 业务项目拆分独立 root，**勿挂载 `gemini-workmode-agent` 自身**（防误改鉴权源码，且避免 `git` 工作目录报错）。
- `safe_commands.presets` 的 `argv` 禁止 `;` `|` `&` 元字符，复合只读查询封装为独立脚本（见 `examples/sys_status.py`）。
- 上线必查：`/healthz` 返回 `ok`、公网无凭据 `/mcp` 返回 `401`、`/register` 返回 `404`、本机明文凭据转存密码管理器后彻底删除。
