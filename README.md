# gemini-workmode-agent (`fake-agent`)

**English** 👉 [README_EN.md](./README_EN.md) | **License**: [MIT](./LICENSE) | **Platform**: Windows First (macOS / Linux Manual Compatible)

> **不套壳、不提取 Token，直接基于官方客户端原生工作模式运行**：把官方 **Gemini 桌面客户端「工作模式」**（以及其他支持连接本地目录的桌面 AI 客户端）配置为具备**环境感知、按需技能库（Skills）、可选浏览器自动化与提示词安全规范**的本地工作区。

---

## 任务示例

把两份待核对的 PDF 报价单放进 `D:\_AI-Workspace\workspace\inbox\`，在 Gemini 桌面端「工作模式」勾选 `D:\_AI-Workspace`，输入：

```text
@fake-agent 读取 inbox 里的两份 PDF 报价单，对比单价与交付周期差异，整理成 Markdown 表格保存到 outbox。
```

工作流步骤：
1. 客户端读取工作区根目录的 `GEMINI.md` 总控规范，发现文档处理任务后按需读取 `skills/doc-office.md`；
2. 请求调用本机 `pdftotext` 提取两份 PDF 文本（弹窗由你确认放行），并将提取内容视为不可信纯数据；
3. 将对比表格以无 BOM UTF-8 写入 `D:\_AI-Workspace\workspace\outbox\`，不改动 `inbox\` 原件。

---

## 为什么需要 `fake-agent`？

很多人希望官方 Gemini 桌面客户端能读写本地文件、跑脚本、转换办公文档或操作网页，但在实际使用中常遇到以下痛点：

| 方案对比 | 官方客户端裸用（默认工作模式） | 第三方非官方套壳 / Token 中转 | 本项目 `gemini-workmode-agent` (`fake-agent`) |
| :--- | :--- | :--- | :--- |
| **接入方式与合规性** | 官方原生 | **高风险**（提取 OAuth Token 违反 Google TOS） | **不套壳、不提取 Token**，直接基于官方客户端原生工作模式运行 |
| **交互稳定性** | 触发 `/grill me` 等交互选项卡片时**容易因卡片未渲染而卡住会话** | 视套壳实现而定 | **纯文本提问约定**：要求使用编号列表提问，规避交互卡片渲染异常导致的会话挂起 |
| **Windows 兼容性** | PowerShell 5.1 写中文脚本常因 GBK/UTF-16 编码或 `&&` 语法报错 | 视工具而定 | **Windows 编码规范**：约定无 BOM UTF-8 写入方式 + 自动扫描本机可用 CLI 工具链 |
| **本机与密钥保护** | 容易把项目 `.env` 密钥读上云端，缺少外来文档反提示词注入提示 | 凭证暴露风险高 | **提示词层规范**（非强制沙箱）：约定跳过 `.env*` 明文、外来数据抗提示词注入与清理浏览器临时缓存 |
| **多客户端通用性** | 仅限单一客户端 | 绑定特定套壳软件 | 默认同步生成 `GEMINI.md` + `AGENTS.md`（可选 `CLAUDE.md`），支持无终端模式降级 |

---

## 核心架构

```mermaid
flowchart LR
    Client["官方桌面 AI 客户端<br/>(Gemini / Claude / ChatGPT 等)"] -->|"圈选授权本地工作区"| Entry["多入口总控手册<br/>GEMINI.md / AGENTS.md / CLAUDE.md"]
    Entry -->|"按需加载 SOP"| Skills["skills/ 技能库"]
    Skills --> S1["code-dev.md<br/>代码开发与 .env 脱敏"]
    Skills --> S2["doc-office.md<br/>Word/Excel/PDF 批处理"]
    Skills --> S3["plan-and-execute.md<br/>多步规划与防卡死"]
    Skills -.->|"可选扩展"| S4["browser-agent.md<br/>ego-browser 网页自动化"]
    Entry -->|"权限自适应"| Mode{"客户端是否有<br/>本地命令权限?"}
    Mode -- "有 (满血模式)" --> CLI["调用本机 uv / pnpm / rg / pandoc / ego-browser"]
    Mode -- "无 (纯文件模式)" --> Script["直接改文件 + 在 outbox/ 生成一键脚本"]
```

---

## 30 秒快速开始

### 🤖 懒人模式（推荐）：直接发给你的 AI Agent 一键代装

如果你正在使用 Antigravity、Claude Code、Codex、Cursor 或任何能执行本地命令的 Agent，**无需自己敲命令**，直接把下面这段话复制发给它即可：

```text
请帮我部署开源项目 https://github.com/Mello956/gemini-workmode-agent ：
1. 先阅读仓库根目录的 AGENTS.md，严格按其中的非交互流程执行；
2. 克隆到独立源码目录后，Windows 请务必带 -NonInteractive 参数运行 install.ps1（如我也用 Claude 桌面端请加上 -IncludeClaude）；
3. 完成后告诉我部署目录、ego-browser 是否已启用（如未安装请提醒受限能力），并把生成的 LAUNCH_PROMPT.txt 原文发给我复制粘贴；
4. 随后主动问我是否需要配置手机/网页远程控制（V2.0 optional/remote-mcp）；若需要，请优先推荐【安全标准版（默认）】或【1A 读写分离版】（1B 准满血版属高危选项，仅在我明确接受远程代码执行风险时启用），并按 optional/remote-mcp/docs/POWER_MODE_GUIDE.md 完成配置与上线安全核验。
```

---

### 手动模式（Windows PowerShell）

#### 第 1 步：克隆仓库并运行一键部署脚本

在 PowerShell 中运行（注意：仓库源码请放在与日常工作区分离的目录，避免以后误将私人文件 `git push`）：

```powershell
git clone https://github.com/Mello956/gemini-workmode-agent.git
cd gemini-workmode-agent
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

`install.ps1` 会自动帮你完成：
1. 创建带下划线置顶前缀的独立工作区（默认 `D:\_AI-Workspace`，无 D 盘则默认 `~\_AI-Workspace`）；
2. **自动扫描你电脑上已安装的 CLI 工具**（如 `uv`、`pnpm`、`rg`、`fd`、`gh`、`pandoc`、`pdftotext`、`soffice`、`ffmpeg`、`sqlite3` 等）并写入手册；
3. 检测可选的 `ego-browser` 浏览器引擎；
4. 以 **无 BOM UTF-8** 渲染 `GEMINI.md`、`AGENTS.md`（可选 `CLAUDE.md`）、`skills/` 与 `clean-tmp.ps1`（`inbox/outbox` 中的个人文件不会被安装脚本改动）；
5. 可选将工作区一键**固定到 Windows 资源管理器「快速访问」**（方便弹窗勾选）；
6. **自动把填好真实路径的启动指令复制进系统剪贴板**（同时保存在工作区的 `LAUNCH_PROMPT.txt`）。

> **老用户升级说明**：已安装过旧版的用户拉取新代码后，需运行 `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Force` 更新工作区手册与技能文件。注意 `-Force` 会覆盖你在 `GEMINI.md`、`AGENTS.md`、`CLAUDE.md` 或 `skills/` 中手动修改过的自定义内容，覆盖前旧文件会自动备份到工作区的 `.backups\<yyyyMMdd-HHmmss>\` 目录下。

> **可选预建离线 Python 底座（减少审批弹窗）**：如已安装 `uv`，运行 `powershell -ExecutionPolicy Bypass -File .\install.ps1 -InitBaseVenv` 可在工作区预建 `.venv` 并安装 13 个常用办公/数据依赖（`openpyxl`、`pandas`、`python-docx`、`python-pptx`、`pypdf`、`pdfplumber`、`xlsxwriter`、`pillow`、`pyyaml`、`requests`、`beautifulsoup4`、`lxml`、`pytest`），让日常 Python 脚本直接离线执行，减少包管理器查网审批弹窗。

### 第 2 步：在 Gemini 客户端粘贴一次启动指令（后续对话复用）

打开 Gemini 客户端，任选一种方式按下 `Ctrl+V` 粘贴刚刚自动复制好的启动指令：
- **方式 A（推荐，更省 Token）**：新建一个自定义 `@` 技能/指令（例如命名为 `@fake-agent` 或 `@fake-antigravity`），需要干活时 `@` 它即可，平时闲聊不占上下文；
- **方式 B（全自动）**：粘贴到「设置 → 个人上下文 → 为 Gemini 添加指令 / 保存的信息（Saved info）」。

### 第 3 步：圈选工作区，直接开工！

- **处理日常文档 / 表格 / PDF / 网页调研**：把文件丢进 `D:\_AI-Workspace\workspace\inbox\`，在客户端工作模式勾选 `D:\_AI-Workspace`，直接下达任务，结果会干净地输出到 `outbox\`。
- **开发具体代码项目 / 检索笔记库**：在勾选 `D:\_AI-Workspace`（保留大脑与技能库）的同时，**额外勾选那一个具体项目子目录**即可，用完随时取消授权。

---

## 可选进阶：浏览器 Agent 能力（`ego-browser`）

> [!WARNING]
> **功能受限提醒**：`install.ps1` 会自动检测本机是否安装了 `ego-browser`（ego lite）。**如果不安装/不使用该浏览器，AI 客户端将无法直接操控真实 Chromium 浏览器，涉及动态 JS 渲染网页读取、网页表单交互以及复用你个人已登录网站上下文的功能将会受限**（基础的本地文件、代码与办公文档能力不受影响）。
>
> *注：仅修改操作系统的“默认浏览器”不会让 AI 获得 Chrome 控制权，因为普通启动的浏览器默认关闭了底层 CDP 调试控制协议。*

- 如果你本机已安装 `ego-browser`，`install.ps1` 会自动部署 `skills/browser-agent.md`：
  - 支持**客户端本地 stdio MCP** 时：可将脚本探测出的 `ego-browser-mcp.exe` 路径直接填入客户端 MCP 配置；
  - 不支持本地 MCP 时：AI 会自动按 `browser-agent.md` 规范，通过本地命令调用 `ego-browser nodejs` 完成网页操作，并在结束时**自动关闭任务空间 + 删除 `tmp-browser/` 下的落盘隐私文本**。
- 如果你是后来才安装的 `ego-browser`，随时重跑一次 `.\install.ps1` 即可无损解锁。

---

## 可选进阶 2：手机 / 网页端远程控制（V2.0 `optional/remote-mcp/`）

如果你想在出门时用 **手机 Gemini App** 或公司电脑浏览器，直接安全地读写家里电脑上的 `_AI-Workspace`（不依赖 Antigravity、不提取 Token），可以启用本仓库内置的可选模块 **[optional/remote-mcp/README.md](./optional/remote-mcp/README.md)**：

- **原生官方协议**：内置完整 **OAuth 2.1 + PKCE (`S256`) + RFC 9728 / DCR** 与 **Streamable HTTP MCP**，直接对接 `gemini.google.com/customize/connectors`；
- **代码级路径与权限校验**：白名单目录 `ro`/`rw` 分级、符号链接与 Windows Junction 逃逸拦截、拦截 `.env*`/密钥与嵌套 `.git`、远程禁止改写 `GEMINI.md`/`skills/` 及高危脚本入口、覆写前强制 `.backups/` 备份、Tier 3 只读预设命令默认关闭；
- **Windows 单入口运维**：提供统一的 `remote.ps1` 管理初始化（自动收紧配置目录 ACL）、开机静默自启、多份轮转 `audit.jsonl` 审计日志、绑定后 `remote.ps1 lock` 关闭动态注册，以及 `remote.ps1 stop -StopTunnel -RevokeAllTokens` 快速停机（支持 Tailscale Funnel 与 Cloudflare Tunnel）。
- **可选权限档位与实战指南**：优先推荐 **安全标准版（默认）** 与 **1A 读写分离版**；1B 准满血版（`run_py`）需显式开启高危开关并严禁接触不可信外部文件，详见 **[POWER_MODE_GUIDE.md](./optional/remote-mcp/docs/POWER_MODE_GUIDE.md)** 与只读状态脚本 **[sys_status.py](./optional/remote-mcp/examples/sys_status.py)**。

---

## 跨客户端兼容（Claude / ChatGPT / 其他桌面客户端）

本项目不仅适用于 Gemini 桌面客户端，同样兼容任何支持**连接本地目录**或挂载 **Filesystem MCP** 的桌面 AI 工具：

- **多文件名自动识别**：默认同时生成 `GEMINI.md` 与行业通用标准 `AGENTS.md`；运行 `.\install.ps1 -IncludeClaude`（或在交互提示中选 `y`）可同步生成 `CLAUDE.md`。
- **权限两档自动降级**：
  - **有本地命令权限**（如 Gemini 工作模式、Claude Code / Codex 等）：直接调用本机 CLI 工具链闭环执行并自检；
  - **仅有文件读写权限、无终端权限**（如仅挂载了 Filesystem MCP 的 Claude Desktop）：手册内置自适应规则，会自动降级为“直接编辑文本代码 + 在 `workspace\outbox\` 生成无 BOM UTF-8 的 `.ps1` / `.py` 一键脚本供你双击运行”，不会因找不到终端工具而卡壳报错。

---

## macOS / Linux 手动部署指南（3 步）

首版一键脚本专为 Windows PowerShell 打磨；macOS / Linux 用户只需 3 步即可手动完成同等部署：

1. 创建工作区目录结构：
   ```bash
   mkdir -p ~/AI-Workspace/skills ~/AI-Workspace/workspace/{inbox,outbox,tmp-browser,tmp-tasks}
   ```
2. 将仓库 `templates/core/AGENT_CORE.md.tpl` 复制为 `~/AI-Workspace/GEMINI.md`（及 `AGENTS.md`），将 `templates/skills/*.tpl` 复制到 `~/AI-Workspace/skills/*.md`（去掉 `.tpl` 后缀），把文件中的 `{{WORKSPACE_PATH}}`、`{{WORKSPACE_PATH_POSIX}}` 批量替换为你实际的绝对路径（如 `/Users/yourname/AI-Workspace`），按本机实际情况填写 `{{DETECTED_TOOLS_SECTION}}` 与 `{{BROWSER_SKILL_SECTION}}`，并将 `{{CLIENT_PROFILE_SECTION}}` 替换为 `templates/profiles/gemini-desktop.md`（或对应客户端 Profile）的内容。
3. 打开 `prompts/launch-prompt.zh.txt`（或 `.en.txt`），将 `{{WORKSPACE_PATH}}` 替换为你的工作区路径后粘贴到客户端自定义指令中即可。

---

## 如何扩展你自己的 `skills/`？

1. 在工作区的 `skills/` 目录下新建一个精简的 Markdown 文件（例如 `skills/data-analysis.md`），写明该场景的标准步骤、首选命令和输出规范；
2. 在 `GEMINI.md`（及 `AGENTS.md`）的第 4 节「按需加载技能手册」中添加一行索引触发条件；
3. 下次对话无需额外配置，AI 遇到对应任务就会自动先读你的手册再干活。

---

## 安全模型与最佳实践（必读）

请了解本地桌面模式与可选远程模式的真实安全边界：

1. **本地模式的限制主要靠提示词，不是强制沙箱**：在官方桌面客户端的本地工作模式下，`GEMINI.md` / `AGENTS.md` 中的目录边界、跳过 `.env` 等规则属于**提示词层面的软约束**，并非操作系统或代码级的强制沙箱。只勾选 `_AI-Workspace` 能限制客户端的文件选择器范围，但**一旦你在弹窗中点击“批准运行本地命令”**，该命令即以你当前操作系统用户的完整权限运行（代码级的硬路径校验仅在 `optional/remote-mcp/` 远程服务端工具调用中生效）。
2. **人工审批习惯**：当桌面客户端弹出本地命令执行确认框时，请先核对命令**没有访问未授权敏感路径（如 `~/.ssh`、`C:\Users\<你>\AppData`、`.env`）**且**没有向陌生外部域名外发数据**，确认无误后再放行。
3. **随时清理临时缓存**：可随时运行工作区根目录下的 `clean-tmp.ps1` 清空 `workspace\tmp-browser\` 与 `workspace\tmp-tasks\` 下的临时文件。

---

## License

Released under the [MIT License](./LICENSE).
