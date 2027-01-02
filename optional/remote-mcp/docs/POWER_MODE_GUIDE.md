# Remote MCP 进阶实战指南
## 1. 双模式分工
- **本地满血（V1.1 桌面 Work Mode）**：电脑前主力，文件读写 + 本地命令审批。
- **远程受控（V2.0 Remote MCP）**：手机外出派活，免去小屏戳远程桌面。
## 2. 远程权限进阶两档
- **安全标准版（默认推荐）**：仅文件/文档受控读写，`allow_code_write=false`、`enable_tier2_browser=false`、`enable_tier3_safe_cmd=false`。
- **1A（读写与执行分离，进阶推荐）**：`workspace` 开 `allow_code_write=true`；另建平级只读目录（`mode: ro`）放人工审过的脚本，`run_py/run_ps1` 仅绑定该只读目录。
- **1B（`run_py` 准满血，高危需显式确认）**：**高危警告：等同于远程无弹窗本机代码执行！** `workspace` 开 `allow_code_write=true` 并允许 `run_py` 接受相对路径参数时，必须在配置中显式设置 `safe_commands.dangerously_allow_writable_script_exec=true` 才会放行（否则启动配置校验直接拒绝）。仅开 `run_py`（不开 `run_ps1`），**保持 `enable_tier2_browser=false`**，且严禁在会话中接触不可信外部文件或网页内容。
## 3. 避坑与上线必查
- 业务项目拆分独立 root，**勿挂载 `gemini-workmode-agent` 自身**（防误改鉴权源码，且避免 `git` 工作目录报错）。
- `safe_commands.presets` 的 `argv` 禁止 `;` `|` `&` 元字符，复合只读查询封装为独立脚本（见 `examples/sys_status.py`）。
- 上线必查：`/healthz` 返回 `ok`、公网无凭据 `/mcp` 返回 `401`、`/register` 返回 `404`、本机明文凭据转存密码管理器后彻底删除。
