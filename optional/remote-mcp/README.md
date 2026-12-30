# gemini-workmode-agent V2.0 — 远程控制模块（`optional/remote-mcp`）

> **不依赖 Antigravity、不套壳、不提取 Token**：通过 Google 官方 **Gemini Custom Connectors**，让你在 **Gemini 网页端** 与 **手机 Gemini App** 中安全地远程读写家里电脑文件、检索代码、转换办公文档，以及执行白名单内的受控任务。

---

## 整体架构

```mermaid
flowchart LR
    U["手机 Gemini App / 任意网页端"] --> G["Google Gemini 云端"]
    G -->|"HTTPS + OAuth 2.1 Bearer Token"| T["公网加密隧道<br/>Tailscale Funnel / Cloudflare Tunnel"]
    T -->|"转发至 127.0.0.1:8787"| A["OAuth 2.1 + PKCE 鉴权网关<br/>(SQLite 持久化 / Refresh 轮换 / 防爆破)"]
    A --> M["Streamable HTTP MCP<br/>(PathGuard 硬沙箱 + 强制备份 + 审计日志)"]
    M --> W["D:\_AI-Workspace<br/>+ 白名单目录 + 本机原子工具"]
```

---

## 安全设计亮点（代码级硬护栏，AI 无法绕过）

1. **完整 OAuth 2.1 + PKCE (`S256`) + RFC 9728 / RFC 7591**：
   - 自动发现元数据：`/.well-known/oauth-protected-resource`、`/.well-known/oauth-authorization-server`、`/register`、`/authorize`、`/token`、`/revoke`；
   - **严格 `redirect_uri` 白名单**：默认仅放行 `https://oauth-redirect.googleusercontent.com/r/*`（Gemini 网页端）与 `https://vertexaisearch.cloud.google.com/oauth-redirect`；
   - **主密码 `scrypt` 哈希 + CSRF + 防爆破锁定**（可选开启 6 位 TOTP 动态验证码）；
   - SQLite 仅存 Token 的 SHA-256 摘要，Refresh Token 自动轮换且重启电脑不掉登；
   - 运行态配置、数据库与日志全部存在 `%LOCALAPPDATA%\gemini-workmode-remote\`，与 Git 仓库完全隔离。
2. **三档权限分级控制**：
   - **Tier 1 只读检索（默认开）**：`bootstrap_workspace`（1 次调用自动挂载 `GEMINI.md` + `skills/` 清单 + `inbox/` 文件列表）、`list_roots`、`list_files`、`read_file`（行号分页）、`search_text`（优先 `rg`）。硬封死 `..` 路径穿越、符号链接逃逸、NTFS 备用数据流、Windows 保留名以及 `.env*`、`*.pem`、`*.key`、`*secret*`、`*credential*`、`.git/config`、`.ssh` 等敏感路径。
   - **Tier 2 可控写入与原子工具（默认开）**：`write_file`、`edit_file`（仅允许 `rw` 根目录，**覆盖旧文件前强制备份到 `.backups\<timestamp>\`**，备份失败硬阻断，原子写无 BOM UTF-8）；`convert_doc`（固定参数封装 `pdftotext`/`pandoc`/`soffice`，绝不覆盖原件，默认输出 `outbox/`）；可选 `fetch_web`（封装 `ego-browser`，带 SSRF 内网拦截与阅后即焚清理，默认关）。
   - **Tier 3 受控命令（默认关闭）**：`list_safe_commands`、`run_safe_command`。绝不暴露任意 Shell，仅能跑你在 `config.json` 中人工写死的 `argv` 预设（`shell=False`、60 秒超时、剥离敏感环境变量）。
3. **1 秒物理急停与全量审计**：
   - 每次登录、工具调用、越界拦截都会写入 `audit.jsonl`（自动脱敏，不记密码与 Token）；
   - 随时运行 `stop-remote.ps1 -StopTunnel` 一键关停本地服务并切断公网隧道。

---

## 3 分钟快速上手（Windows）

### 第 1 步：初始化环境与本机主密码

在 `optional/remote-mcp` 目录下运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-remote.ps1
```

向导会帮你完成：
1. 用 `uv sync` 创建独立 `.venv` 虚拟环境；
2. 填写白名单工作区（默认 `D:\_AI-Workspace`）与你的公网 HTTPS 域名；
3. 无回显设置本机主密码（只存 `scrypt` 哈希），可选生成 6 位 TOTP 动态验证码；
4. 在 `%LOCALAPPDATA%\gemini-workmode-remote\config.json` 生成配置并自动校验。

---

### 第 2 步：启动本地 MCP 服务

```powershell
# 后台静默启动（推荐，不弹黑框）
powershell -ExecutionPolicy Bypass -File .\scripts\start-remote.ps1

# 或前台运行方便调试看实时日志
powershell -ExecutionPolicy Bypass -File .\scripts\start-remote.ps1 -Foreground
```

验证本机存活（应返回 `{"status":"ok","version":"2.0.0"}`）：

```powershell
Invoke-RestMethod http://127.0.0.1:8787/healthz
```

---

### 第 3 步：开启公网 HTTPS 隧道（二选一）

> 本地服务仅监听 `127.0.0.1:8787`，必须通过加密 HTTPS 隧道暴露给 Google 云端。

#### 路线 A：Tailscale Funnel（免费、免买域名，最省心）

1. 安装并登录 [Tailscale](https://tailscale.com/)，在 Tailscale 控制台开启 **MagicDNS** 与 **HTTPS Certificates / Funnel**；
2. 执行一条命令把本机 `8787` 映射到永久 HTTPS 域名：
   ```powershell
   tailscale funnel --bg 8787
   ```
3. 运行 `tailscale funnel status` 记下你的公网地址（例如 `https://my-pc.tail1234.ts.net`），确认已在 `config.json` 的 `server.public_base_url` 中填好该地址并重启服务。

#### 路线 B：Cloudflare Named Tunnel（适合已有自己域名）

1. 安装 `cloudflared` 并登录：`cloudflared tunnel login`；
2. 创建固定隧道并绑定子域名：
   ```powershell
   cloudflared tunnel create gemini-remote-mcp
   cloudflared tunnel route dns gemini-remote-mcp mcp.yourdomain.com
   ```
3. 在 `~/.cloudflared/config.yml` 中配置转发：
   ```yaml
   tunnel: <你的-tunnel-uuid>
   credentials-file: C:\Users\<你>\.cloudflared\<你的-tunnel-uuid>.json
   ingress:
     - hostname: mcp.yourdomain.com
       service: http://127.0.0.1:8787
     - service: http_status:404
   ```
4. 启动隧道：`cloudflared tunnel run gemini-remote-mcp`。

---

### 第 4 步：在 Gemini 网页端绑定连接器（同步至手机 App）

1. 浏览器打开 `https://gemini.google.com/customize/connectors`；
2. 点击 **`+ Custom`**，填入你的远程 MCP 地址：
   ```text
   https://<你的公网域名>/mcp
   ```
3. 选择 OAuth 认证方式并点击连接，浏览器会跳转到你家里电脑提供的授权页 `/login`；
4. 输入你在第 1 步设置的**本机主密码**（若开了 TOTP 再填 6 位验证码），点击**批准授权**；
5. **配置一句话版 `@fake-antigravity`（可选但强烈推荐，永久免选文件夹、免打长提示词）**：
   - 在 Gemini 中新建自定义技能 `@fake-antigravity`，一次性粘贴 [prompts/remote-launch-prompt.zh.txt](./prompts/remote-launch-prompt.zh.txt) 中的一句话：
     ```text
     先调用远程工作区连接器的 bootstrap_workspace，再严格按返回的 GEMINI.md 总控规范按需加载 skills/ 并调用所需工具直接完成我的任务。
     ```
6. 绑定完成后会自动同步到同一 Google 账号下的**手机 Gemini App**——以后只需发一句 `@fake-antigravity 帮我整理一下收件箱里的报价单`，Gemini 会自动调用 `bootstrap_workspace` 并按需加载 `skills/` 和所需工具完成闭环。

---

## 日常运维命令速查

| 场景 | 命令 |
| :--- | :--- |
| **开机登录静默自启**（无黑框、无需管理员） | `powershell -ExecutionPolicy Bypass -File .\scripts\install-autostart.ps1` |
| **卸载开机自启** | `powershell -ExecutionPolicy Bypass -File .\scripts\install-autostart.ps1 -Uninstall` |
| **1 秒物理急停**（停服务 + 关隧道） | `powershell -ExecutionPolicy Bypass -File .\scripts\stop-remote.ps1 -StopTunnel` |
| **查看最近 30 条远程操作审计日志** | `powershell -ExecutionPolicy Bypass -File .\scripts\view-audit.ps1` |
| **只看被拦截的安全事件** | `powershell -ExecutionPolicy Bypass -File .\scripts\view-audit.ps1 -BlockedOnly` |
| **校验配置与本机 CLI 工具** | `.\.venv\Scripts\python.exe -m remote_mcp.cli check-config` |

---

## 扩展白名单目录或开启 Tier 3 预设命令

编辑 `%LOCALAPPDATA%\gemini-workmode-remote\config.json`（修改后重跑 `stop-remote.ps1` 和 `start-remote.ps1` 生效）：

- **新增只读项目目录**：在 `roots` 数组增加一项，设置 `"mode": "ro"`；
- **开启 Tier 3 白名单命令**：将 `features.enable_tier3_safe_cmd` 设为 `true`，并在 `safe_commands.presets` 中仅保留你信任的固定 `argv` 命令。

---

## 运行自动化测试

```powershell
# Python 安全、备份、OAuth 2.1 与 MCP 端到端测试（42 项）
.\.venv\Scripts\python.exe -m pytest -v

# Windows 运维脚本与 1 秒急停实测
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\test_scripts.ps1
```
