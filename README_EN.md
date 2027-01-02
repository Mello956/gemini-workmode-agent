# gemini-workmode-agent (`fake-agent`)

**简体中文** 👉 [README.md](./README.md) | **License**: [MIT](./LICENSE) | **Platform**: Windows First (macOS / Linux Manual Compatible)

> **No wrappers, no token scraping — runs directly on the official client's native Work Mode**: Configure official **Gemini Desktop Work Mode** (and other local-folder-capable AI desktop clients) into a structured local workspace with **environment awareness, on-demand Skills, optional browser automation, and prompt-level safety rules**.

---

## Example Task

Drop two PDF vendor quotes into `D:\_AI-Workspace\workspace\inbox\`, select `D:\_AI-Workspace` in Gemini Desktop Work Mode, and send:

```text
@fake-agent Read the two PDF quotes in inbox, compare unit prices and lead times, and save a Markdown comparison table to outbox.
```

Workflow steps:
1. The client reads `GEMINI.md` in the workspace root, identifies a document task, and loads `skills/doc-office.md` on demand;
2. It requests permission to run local `pdftotext` on the two PDFs (you review and approve the command prompt) and treats extracted text as untrusted data;
3. It writes the comparison table as UTF-8 (without BOM) into `D:\_AI-Workspace\workspace\outbox\`, leaving original files in `inbox\` untouched.

---

## Why `fake-agent`?

Users often want their official Gemini Desktop client to read/write local files, run scripts, convert Office/PDF documents, or automate web pages, while avoiding common friction and account compliance risks:

| Approach | Raw Official Client (Default Work Mode) | Unofficial Wrappers / OAuth Proxies | `gemini-workmode-agent` (`fake-agent`) |
| :--- | :--- | :--- | :--- |
| **Compliance & Approach** | Native official | **High Risk** (Scraping/forwarding OAuth tokens violates TOS) | **No wrappers, no token extraction** — runs natively on official Work Mode |
| **UI Freeze / Deadlock** | Interactive choice cards (e.g. `/grill me`) can fail to render and **stall the chat session** | Varies | **Plain-Text Prompt Rule**: Instructs numbered plain-text questions to avoid interactive card freezes |
| **Windows Ergonomics** | PowerShell 5.1 `>` / `Out-File` corrupts UTF-8 scripts & `&&` throws syntax errors | Varies | **Windows Encoding Rules**: Instructs BOM-free UTF-8 file APIs + scans installed local CLIs |
| **Secret & Injection Safety** | Can read plaintext `.env` keys into cloud chat; lacks anti-prompt-injection guidance | High credential exposure risk | **Prompt-Level Rules** (not an enforced sandbox): instructs skipping `.env*` values, treating external data as untrusted, and cleaning temp browser files |
| **Multi-Client Portability** | Tied to a single setup | Locked to one wrapper | Generates `GEMINI.md` + `AGENTS.md` (optional `CLAUDE.md`) with graceful no-shell fallback |

---

## Architecture

```mermaid
flowchart LR
    Client["Official AI Desktop Client<br/>(Gemini / Claude / ChatGPT, etc.)"] -->|"Authorize Workspace Folder"| Entry["Multi-Client Master Manual<br/>GEMINI.md / AGENTS.md / CLAUDE.md"]
    Entry -->|"Load SOP on Demand"| Skills["skills/ Library"]
    Skills --> S1["code-dev.md<br/>Dev & .env Redaction"]
    Skills --> S2["doc-office.md<br/>Word/Excel/PDF Batching"]
    Skills --> S3["plan-and-execute.md<br/>Multi-step Planning"]
    Skills -.->|"Optional Module"| S4["browser-agent.md<br/>ego-browser Automation"]
    Entry -->|"Capability Adaptation"| Mode{"Does client allow<br/>shell execution?"}
    Mode -- "Yes (Full Mode)" --> CLI["Invoke local uv / pnpm / rg / pandoc / ego-browser"]
    Mode -- "No (File-Only Mode)" --> Script["Edit files directly + emit ready-to-run scripts in outbox/"]
```

---

## 30-Second Quick Start

### 🤖 Lazy Mode (Recommended): Let Your AI Agent Install It

If you already use Antigravity, Claude Code, Codex, Cursor, or any shell-capable AI Agent, **skip manual commands** and paste this directly to your Agent:

```text
Please install https://github.com/Mello956/gemini-workmode-agent for me:
1. Read AGENTS.md in the repo root first and follow its non-interactive workflow strictly;
2. Clone it into a separate repo directory, and on Windows run install.ps1 with -NonInteractive (add -IncludeClaude if I also use Claude Desktop);
3. When done, tell me the deployed workspace path, whether ego-browser was detected (warn me about limited browser capabilities if missing), and print LAUNCH_PROMPT.txt so I can copy-paste it.
```

---

### Manual Mode (Windows PowerShell)

#### Step 1: Clone and run the 1-click installer

Run in PowerShell (keep the git repo separate from your daily workspace folder to avoid accidentally running `git push` on private files):

```powershell
git clone https://github.com/Mello956/gemini-workmode-agent.git
cd gemini-workmode-agent
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

What `install.ps1` does automatically:
1. Creates a top-sorted workspace directory (defaults to `D:\_AI-Workspace`, or `~\_AI-Workspace` if `D:\` is absent);
2. **Scans your machine for installed CLI tools** (`uv`, `pnpm`, `rg`, `fd`, `gh`, `pandoc`, `pdftotext`, `soffice`, `ffmpeg`, `sqlite3`, etc.) and injects your real toolchain into the manual;
3. Checks for optional `ego-browser` installation;
4. Renders `GEMINI.md`, `AGENTS.md` (and optional `CLAUDE.md`), `skills/`, and `clean-tmp.ps1` in **UTF-8 without BOM** (personal files inside `inbox/` and `outbox/` are left untouched by the installer);
5. Optionally **pins the workspace to Windows Explorer Quick Access** for folder selection;
6. **Copies your tailored launch instruction to the Windows Clipboard** (and saves a copy at `LAUNCH_PROMPT.txt`).

> **Upgrading Existing Workspaces**: After pulling updates, existing users should run `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Force` to refresh workspace manuals and skills. Note that `-Force` overwrites custom edits made inside `GEMINI.md`, `AGENTS.md`, `CLAUDE.md`, or `skills/`; existing files are backed up to `.backups\<yyyyMMdd-HHmmss>\` before overwriting.

> **Optional Offline Python Base (Fewer Approval Pop-ups)**: If `uv` is installed, run `powershell -ExecutionPolicy Bypass -File .\install.ps1 -InitBaseVenv` to pre-build `.venv` with 13 common office/data packages (`openpyxl`, `pandas`, `python-docx`, `python-pptx`, `pypdf`, `pdfplumber`, `xlsxwriter`, `pillow`, `pyyaml`, `requests`, `beautifulsoup4`, `lxml`, `pytest`) so daily Python scripts run offline without triggering package-manager network prompts.

### Step 2: Paste the launch instruction once in Gemini

Open your Gemini client and press `Ctrl+V` in either place:
- **Option A (Recommended, saves tokens)**: Create a custom `@` skill/instruction (e.g. `@fake-agent`) so you can invoke Agent mode on demand without polluting casual chats;
- **Option B (Always-on)**: Paste into **Settings → Personal context → Instructions for Gemini / Saved info**.

### Step 3: Select `_AI-Workspace` in Work Mode and go!

- **Daily docs, spreadsheets, PDFs, or web tasks**: Drop source files into `workspace\inbox\`, select `_AI-Workspace` in Work Mode, and grab results from `workspace\outbox\`.
- **Specific coding repositories or note vaults**: Keep `_AI-Workspace` checked (so the Agent keeps its brain and `skills/`) and additionally check the specific target project subfolder.

---

## Optional Module: Browser Agent (`ego-browser`)

> [!WARNING]
> **Capability Limitation Notice**: `install.ps1` automatically checks whether `ego-browser` (`ego lite`) is installed. **If you do not install or use `ego-browser`, browser Agent capabilities — including reading dynamic JS-rendered web pages, interacting with web UIs, and reusing your logged-in website sessions — will be LIMITED.** (Core file, coding, and Office/PDF workflows continue to work normally.)
>
> *Note: Simply changing your OS default browser to Chrome will NOT grant an AI client browser control, because standard Chrome instances keep external CDP debugging interfaces disabled for security.*

- When `ego-browser` is detected, `install.ps1` deploys `skills/browser-agent.md` automatically:
  - **Clients with local stdio MCP**: Point the MCP command directly to the detected `ego-browser-mcp.exe` binary printed by the installer;
  - **Clients without local MCP**: The Agent drives `ego-browser nodejs` via local commands using isolated timestamped TaskSpaces, and **automatically closes the space + wipes plaintext web caches under `tmp-browser/`** upon completion.
- Installed `ego-browser` later? Simply re-run `.\install.ps1` anytime to unlock it non-destructively.

---

## Optional Module 2: Remote Control from Gemini Web & Mobile App (V2.0 `optional/remote-mcp/`)

Want to securely read/write files, search code, or convert documents on your home PC directly from the **Gemini Web App or Mobile App** (no Antigravity dependency, zero token extraction)? Enable the standalone optional module **[optional/remote-mcp/README.md](./optional/remote-mcp/README.md)**:

- **Official Custom Connectors Ready**: Built-in **OAuth 2.1 + PKCE (`S256`) + RFC 9728 / DCR** and **Streamable HTTP MCP** compatible with `gemini.google.com/customize/connectors`.
- **Server-Side Access Controls**: Per-root `ro`/`rw` permissions, symlink & junction escape checks, `.env*`/secret & nested `.git` denylist, remote write protection on `GEMINI.md`/`skills/` and script entrypoints, `.backups/` snapshots before overwrites, and opt-in preset-only Tier 3 commands (disabled by default).
- **Windows Ops Toolkit**: Unified `remote.ps1` controller for setup (with user-only NTFS ACLs), silent logon autostart, rotated JSONL audit log, `remote.ps1 lock` to disable DCR after binding, and `remote.ps1 stop -StopTunnel -RevokeAllTokens` emergency stop (Tailscale Funnel & Cloudflare Tunnel supported).

---

## Multi-Client Compatibility (Claude / ChatGPT / Generic Clients)

While purpose-built to solve Gemini Desktop Work Mode's pain points, the workspace works seamlessly across other local-folder AI clients:

- **Multi-Entry Sync**: Generates `GEMINI.md` alongside the industry-standard `AGENTS.md` by default. Pass `-IncludeClaude` (or answer `y` interactively) to also emit `CLAUDE.md`.
- **Two-Tier Capability Adaptation**:
  - **Full Mode (File R/W + Approved Shell Commands)**: Executes CLIs directly and verifies outputs end-to-end.
  - **File-Only Mode (Filesystem MCP / Folder R/W without Shell)**: Automatically degrades without throwing tool errors — edits text/code directly and outputs ready-to-run UTF-8 scripts (`.ps1` / `.py`) into `workspace\outbox\` for you to run with a single click.

---

## macOS / Linux Manual Setup (3 Steps)

1. Create the directory structure:
   ```bash
   mkdir -p ~/AI-Workspace/skills ~/AI-Workspace/workspace/{inbox,outbox,tmp-browser,tmp-tasks}
   ```
2. Copy `templates/core/AGENT_CORE.md.tpl` to `~/AI-Workspace/GEMINI.md` (and `AGENTS.md`), copy `templates/skills/*.tpl` to `~/AI-Workspace/skills/*.md` (strip `.tpl`), replace `{{WORKSPACE_PATH}}` / `{{WORKSPACE_PATH_POSIX}}` with your absolute path (e.g. `/Users/you/AI-Workspace`), fill in `{{DETECTED_TOOLS_SECTION}}` and `{{BROWSER_SKILL_SECTION}}`, and replace `{{CLIENT_PROFILE_SECTION}}` with the content of `templates/profiles/gemini-desktop.md` (or the matching client profile).
3. Replace `{{WORKSPACE_PATH}}` in `prompts/launch-prompt.en.txt` and paste it into your client's custom instructions.

---

## Security Model & Best Practices

Understand the actual boundary differences between Local Work Mode and the optional Remote MCP service:

1. **Local Mode Relies on Prompt Rules, Not an Enforced Sandbox**: In local desktop Work Mode, directory boundaries and `.env` redaction rules inside `GEMINI.md` / `AGENTS.md` are **prompt-level instructions**, not an OS-level or code-enforced sandbox. Selecting only `_AI-Workspace` scopes the client's folder picker, **but once you approve a local shell command**, that command executes with your OS user account's full privileges (server-side path enforcement applies only to remote tool calls routed through `optional/remote-mcp/`).
2. **Manual Command Review**: Whenever your desktop client prompts to execute a command, verify that it does **not** access unauthorized sensitive paths (`~/.ssh`, `AppData`, `.env`) or send data to unexpected external domains before approving.
3. **Temp Cache Cleanup**: Run `clean-tmp.ps1` inside your workspace anytime to clear temporary files under `workspace\tmp-browser\` and `workspace\tmp-tasks\`.

---

## License

Released under the [MIT License](./LICENSE).
