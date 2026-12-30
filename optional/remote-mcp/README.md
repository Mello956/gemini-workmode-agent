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

## 安全设计（代码级纵深防御）

> 本模块通过多层代码级安全边界大幅缩小远程攻击面（具体已知边界与上线必做项见下方「安全注意事项」）。

1. **完整 OAuth 2.1 + PKCE (`S256`) + RFC 9728 / RFC 7591**：
   - 自动发现元数据：`/.well-known/oauth-protected-resource`、`/.well-known/oauth-authorization-server`、`/register`、`/authorize`、`/token`、`/revoke`；
   - **严格 `redirect_uri` 白名单**：默认仅放行 `https://oauth-redirect.googleusercontent.com/r/*`（Gemini 网页端）与 `https://vertexaisearch.cloud.google.com/oauth-redirect`；授权页展示**完整 `redirect_uri` 与 `client_id`** 供核对；
   - **强主密码（≥12 位，`scrypt N=2^17`）+ CSRF + 按来源 IP 限流 + 可选 TOTP 6 位动态验证码（防重放）**；
   - **防 DCR 占满与一键关门**：闲置动态客户端自动过期并限速，绑定 Gemini 后可运行 `remote-mcp lock-registration` 一键关闭动态注册；
   - SQLite 仅存 Token 的 SHA-256 摘要，Refresh Token 自动轮换且**检测到重放时自动吊销整个令牌族**；随时可用 `remote-mcp revoke-all` 吊销全部设备；
   - 运行态配置、数据库与日志存在 `%LOCALAPPDATA%\gemini-workmode-remote\`（并收紧 NTFS ACL 仅当前用户可读），与 Git 仓库完全隔离。
2. **三档权限分级控制**：
   - **Tier 1 只读检索（默认开）**：`bootstrap_workspace`（1 次调用自动挂载 `GEMINI.md` 含完整性哈希 + `skills/` 清单 + `inbox/` 文件列表）、`list_roots`、`list_files`、`read_file`、`search_text`。硬封死 `..` 路径穿越、符号链接与 Windows Junction 逃逸、NTFS 备用数据流、任意深度嵌套 `.git/config` 与 `.git/hooks`、以及 `.env*`/`*.env`/`*.pem`/`*.key`/`*secret*`/`*password*`/`*token*`/`service-account*.json`/`terraform.tfstate*`/`*.db` 等敏感文件。
   - **Tier 2 可控写入与原子工具（默认开）**：`write_file`、`edit_file`（保留 CRLF/LF、捕获非 UTF-8 编码、与 `read_file` 的 `sha256` 构成乐观锁闭环、共享写限流；按目录 `allow_code_write` 分级，默认 `workspace` 为 `false` 禁写代码/脚本，独立代码库可按需设为 `true`；全局始终禁写 `GEMINI.md`/`AGENTS.md`/`CLAUDE.md`/`skills/`/`.git/`/IDE 目录、零点击 NTLM 文件如 `*.scf`/`*.library-ms`/`*.url`/`desktop.ini` 及 `sitecustomize.py`/`*.pth`/`conftest.py`；覆写前强制备份到 `.backups/` 并自动保留最近 50 份）；`convert_doc`（输出严格限定在 `outbox/` 且固定后缀、原子二进制写、清洗子进程环境变量、`pandoc --sandbox`、`soffice` 独立临时 profile、返回带不可信数据标记）；可选 `fetch_web`（开启时强制要求配置 `browser_tools.allowed_domains` 域名白名单，封死 Tailscale `100.64.0.0/10`、NAT64 `64:ff9b::/96`、IPv4 兼容 `::/96` 等全部非公网地址 + 跳转后二次校验 + 阅后即焚，默认关）。
   - **Tier 3 受控命令（默认关闭）**：`list_safe_commands`、`run_safe_command`。绝不暴露任意 Shell，默认仅提供只读 `git_status` / `git_diff_stat` 预设（**不内置 `pytest` 等任意代码执行器**），启动前解析绝对可执行路径（`shell=False`、60 秒超时、剥离敏感环境变量）。
3. **1 秒物理急停与多份轮转审计**：
   - 每次登录、工具调用、越界拦截都会写入 `audit.jsonl`（保留最近 5 份轮转、自动脱敏密码/Token/URL query 参数）；
   - 随时运行 `stop-remote.ps1 -StopTunnel -RevokeAllTokens` 一键关停服务、吊销全部令牌并切断公网隧道。

### 上线前安全必做项
- 公网暴露时**强烈建议开启 6 位 TOTP 动态验证码**；
- 在 Gemini 网页端完成绑定后，立即执行 `.\remote.ps1 lock` 一键关闭动态客户端注册（若服务在运行会自动平滑重启生效；重绑时运行 `.\remote.ps1 unlock`）；
- 若开启 `fetch_web`（`enable_tier2_browser: true`），配置校验**强制要求**在 `browser_tools.allowed_domains` 填入至少一个允许域名；
- 若开启 Tier 3 预设命令，切勿在可写（`rw`）目录上配置 `pytest`、`npm test` 等会执行仓库代码的预设。

---

## 3 分钟快速上手（Windows，单入口 `remote.ps1`）

### 第 1 步：初始化环境与本机主密码

在 `optional/remote-mcp` 目录下运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\remote.ps1 setup
```

向导会帮你完成：
1. 用 `uv sync` 创建独立 `.venv` 虚拟环境；
2. 填写白名单工作区（默认 `D:\_AI-Workspace`）与你的公网 HTTPS 域名；
3. 无回显设置本机主密码（只存 `scrypt` 哈希），可选生成 6 位 TOTP 动态验证码；
4. 在 `%LOCALAPPDATA%\gemini-workmode-remote\config.json` 生成极简配置（所有底层限流/TTL 安全默认值由代码自动托管）并校验。

---

### 第 2 步：启动本地 MCP 服务

```powershell
# 后台静默启动（推荐，不弹黑框）
powershell -ExecutionPolicy Bypass -File .\remote.ps1 start

# 或前台运行方便调试看实时日志
powershell -ExecutionPolicy Bypass -File .\remote.ps1 start -Foreground
```

验证本机存活（应返回 `{"status":"ok"}`）：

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

## 日常运维命令速查（统一单脚本 `remote.ps1`）

| 场景 | 命令 |
| :--- | :--- |
| **绑定完成后关闭公网动态注册（自动热重启生效）** | `powershell -ExecutionPolicy Bypass -File .\remote.ps1 lock` |
| **重新打开动态注册（换设备重绑时用）** | `powershell -ExecutionPolicy Bypass -File .\remote.ps1 unlock` |
| **查看服务存活状态与配置摘要** | `powershell -ExecutionPolicy Bypass -File .\remote.ps1 status` |
| **查看最近 30 条远程操作审计日志** | `powershell -ExecutionPolicy Bypass -File .\remote.ps1 logs` |
| **只看被拦截的安全事件** | `powershell -ExecutionPolicy Bypass -File .\remote.ps1 logs -BlockedOnly` |
| **紧急吊销全部已授权设备令牌** | `powershell -ExecutionPolicy Bypass -File .\remote.ps1 revoke` |
| **1 秒物理急停**（停服务 + 吊销令牌 + 关隧道） | `powershell -ExecutionPolicy Bypass -File .\remote.ps1 stop -StopTunnel -RevokeAllTokens` |
| **开机登录静默自启 / 卸载自启** | `powershell -ExecutionPolicy Bypass -File .\remote.ps1 autostart`（卸载加 `-Uninstall`） |

> 原 `scripts\*.ps1` 子脚本仍完整保留向后兼容，`remote.ps1` 是对它们的统一轻量封装。

---

## 扩展白名单目录或开启 Tier 3 预设命令

编辑 `%LOCALAPPDATA%\gemini-workmode-remote\config.json`（修改后重跑 `stop-remote.ps1` 和 `start-remote.ps1` 生效）：

- **新增只读项目目录**：在 `roots` 数组增加一项，设置 `"mode": "ro"`；
- **开启 Tier 3 白名单命令**：将 `features.enable_tier3_safe_cmd` 设为 `true`，并在 `safe_commands.presets` 中仅保留你信任的固定 `argv` 命令。

---

## 运行自动化测试

```powershell
# Python 安全、备份、OAuth 2.1 与 MCP 端到端测试（122 项）
.\.venv\Scripts\python.exe -m pytest -v

# Windows 运维脚本与 1 秒急停实测
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\test_scripts.ps1
```
