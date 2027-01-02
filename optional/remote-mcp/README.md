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

## 3 分钟快速上手（推荐路径：Windows）

> 第一次使用不需要理解 OAuth / RFC / JSON 配置：只需记住**“只把要开放的文件夹授权出去”**，剩下的交给 `quickstart`、`pair` 和 `doctor`。

### 第 1 步：一键启动引导向导（只问 2 个问题）

在 `optional/remote-mcp` 目录下运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\remote.ps1 quickstart
```

向导只问你 **2 个问题**：
1. **用途**：`1) 仅读写文件 / 处理文档（默认最安全）` 或 `2) 读写文件 + 运行我审核过的脚本（自动建平级 _AI-Scripts 只读目录）`；
2. **网络**：`1) 没有域名，使用 Tailscale Funnel（默认，免费永久 HTTPS 域名）` 或 `2) 已有自己的 Cloudflare 域名`。

向导会自动完成：
- 检测 `tailscale` / `cloudflared`（缺失时给出精确 `winget install` 命令与 [Tailscale DNS 控制台](https://login.tailscale.com/admin/dns) 直达链接）；
- 回车自动生成 **20 位高强度本机主密码**（并提示强度，建议保存到 Bitwarden / 1Password 等密码管理器）；
- 直接在终端打印可扫的 **TOTP 动态验证码二维码**（基于零依赖 `segno`），并自动将密钥迁入系统凭据库（不在 `config.json` 留明文）；
- 按 **`本地配置 → 开启隧道 → 自动解析回填公网地址 → doctor 自检`** 顺序闭环，并引导注册开机静默自启计划任务（关窗口不掉线）。

> **Tailscale 控制台只需打开 2 个开关**：登录 [https://login.tailscale.com/admin/dns](https://login.tailscale.com/admin/dns)，确认开启 **MagicDNS** 与 **HTTPS Certificates**（并在 Access Controls 中允许 Funnel）。

---

### 第 2 步：一键绑定 Gemini 连接器（自动锁门）

```powershell
powershell -ExecutionPolicy Bypass -File .\remote.ps1 pair
```

它会自动帮你完成：
1. 确保本地服务已运行，并临时开放动态注册；
2. 把你的 `https://<公网域名>/mcp` **复制进剪贴板**；
3. 自动打开 [https://gemini.google.com/customize/connectors](https://gemini.google.com/customize/connectors)；
4. 你点击 **`+ Custom`** 粘贴地址，在弹出的**家里电脑 MCP 授权页（不是 Google 登录页）**输入本机主密码与 6 位验证码；
5. 检测到新令牌签发后，**自动执行 `lock` 关闭 `/register` 并重启生效**。

> **手机端免重复配置**：绑定成功后，同一 Google 账号下的**手机 Gemini App 会自动同步**，无需在手机上扫码重复配连接器！

> 推荐顺手在 Gemini 里建一个 `@fake-antigravity` 自定义指令，粘贴 [prompts/remote-launch-prompt.zh.txt](./prompts/remote-launch-prompt.zh.txt) 中的一句话：
> ```text
> 先调用远程工作区连接器的 bootstrap_workspace，再严格按返回的 GEMINI.md 总控规范按需加载 skills/ 并调用所需工具直接完成我的任务。
> ```

---

### 第 3 步：随时自检（出问题先跑这条）

```powershell
powershell -ExecutionPolicy Bypass -File .\remote.ps1 doctor
```

它会逐项检查配置、密码、TOTP、DCR 锁定、本地端口与 `/healthz`、Tailscale 域名一致性、公网可达性、`/mcp` 401 与 `/register` 404，并直接给出中文“修复：...”建议。

---

## 日常运维命令速查（统一单脚本 `remote.ps1`）

| 场景 | 命令 |
| :--- | :--- |
| **首次 2 问快速上手** | `.\remote.ps1 quickstart` |
| **绑定连接器（自动复制/开网页/绑完自动 lock）** | `.\remote.ps1 pair` |
| **全链路自检 + 一行修复提示** | `.\remote.ps1 doctor`（仅查本机加 `-NoPublic`） |
| **打开按需本地控制台**（仅 `127.0.0.1:8788`，关窗口即退） | `.\remote.ps1 ui` |
| **命令行增删白名单目录** | `.\remote.ps1 root list` / `root add D:\Projects\app -Mode ro` / `root remove app` |
| **备份 / 恢复配置** | `.\remote.ps1 backup` / `.\remote.ps1 restore` |
| **查看服务存活状态与配置摘要** | `.\remote.ps1 status` |
| **查看审计日志 / 仅看安全拦截** | `.\remote.ps1 logs` / `.\remote.ps1 logs -BlockedOnly` |
| **手动开关动态注册 / 吊销令牌** | `.\remote.ps1 lock` / `unlock` / `revoke` |
| **1 秒物理急停**（停服务 + 吊销令牌 + 关隧道） | `.\remote.ps1 stop -StopTunnel -RevokeAllTokens` |
| **一键停用 / 卸载（自动保留配置备份）** | `.\remote.ps1 disable` / `.\remote.ps1 uninstall` |
| **开机登录静默自启 / 卸载自启** | `.\remote.ps1 autostart`（卸载加 `-Uninstall`） |

---

## 进阶配置与手动路线（高级用户 / 安全模型）

> 如不想用 `quickstart`，仍可通过 `.\remote.ps1 setup -Profile file|script` 完成配置；`python-advanced`（1B）属于高危模式，仅在显式输入 `ENABLE-1B` 或传 `-ConfirmAdvanced` 时启用（详见 [docs/POWER_MODE_GUIDE.md](./docs/POWER_MODE_GUIDE.md)）。

### Cloudflare Named Tunnel（适合已有自己域名）
1. 安装 `cloudflared` 并登录：`cloudflared tunnel login`；
2. 创建固定隧道并绑定子域名：
   ```powershell
   cloudflared tunnel create gemini-remote-mcp
   cloudflared tunnel route dns gemini-remote-mcp mcp.yourdomain.com
   ```
3. 在 `~/.cloudflared/config.yml` 配置转发至 `http://127.0.0.1:8787`，然后运行 `cloudflared tunnel run gemini-remote-mcp`；
4. 运行 `.\remote.ps1 doctor` 确认公网 `/healthz`、`/mcp` 401、`/register` 404 全绿。

### 扩展白名单目录或切换权限
- **推荐直接用命令行**（自动备份、校验并热重启）：
  - `.\remote.ps1 root add D:\Projects\myapp -Mode ro`
  - `.\remote.ps1 root remove myapp`
- 如需手动编辑 `%LOCALAPPDATA%\gemini-workmode-remote\config.json`，改完运行 `.\remote.ps1 restart` 生效。

---

## 运行自动化测试

```powershell
# Python 安全、备份、OAuth 2.1、向导与 MCP 端到端测试（235 项）
.\.venv\Scripts\python.exe -m pytest -v

# 静态代码检查
.\.venv\Scripts\ruff.exe check src tests

# Windows 运维脚本与 1 秒急停实测
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\test_scripts.ps1
```
