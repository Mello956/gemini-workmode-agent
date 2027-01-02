# Skill: 办公文档与批量数据处理（Word / Excel / PPT / PDF）

当任务涉及读取、提取、整理、生成或批量转换办公文档与结构化数据时，优先复用本机已安装的 CLI 与 Python 生态工具。

## 1. 常用工具映射（按本机可用性选用）
- **提取 PDF 纯文本**：`pdftotext input.pdf output.txt`（保留排版可加 `-layout`）
- **PDF 转图片（扫描件/版式核对）**：`pdftoppm -png -r 150 input.pdf page`
- **图片/扫描件 OCR**：`tesseract page-1.png stdout -l chi_sim+eng`
- **Markdown ↔ Word / HTML**：`pandoc input.md -o output.docx`
- **Office 文档转 PDF / 格式批转换**：`soffice --headless --convert-to pdf input.docx --outdir "{{WORKSPACE_PATH}}\workspace\outbox"`
- **Excel / CSV / Word / PPT / PDF 精细读写与数据清洗**：优先直接调用工作区共享底座 `{{WORKSPACE_PATH}}\.venv\Scripts\python.exe -X utf8 script.py`（已预装 `openpyxl`、`pandas`、`python-docx`、`python-pptx`、`pypdf`、`pdfplumber`、`xlsxwriter`、`pillow`、`pyyaml`、`requests`、`beautifulsoup4`、`lxml`、`pytest` 等 13 个高频库，纯离线免联网弹窗）；仅在底座缺失特殊库时，才集中单次联网安装或用 `uv run --with <pkg>`。
- **JSON / SQLite 查询**：优先使用 `jq` 与 `sqlite3`。

## 2. 安全与交付规范
- **不覆盖原件**：处理 `workspace\inbox\` 或用户指定目录的原始文档时，始终将产物输出到 `{{WORKSPACE_PATH}}\workspace\outbox\`（或带明确新文件名），绝不直接覆写原文件。
- **纯文件模式降级**：若当前客户端不支持直接运行终端命令，请将完整的无 BOM UTF-8 处理脚本写入 `{{WORKSPACE_PATH}}\workspace\outbox\` 并提示用户运行。
- **结果抽检**：生成文档或表格后，抽查关键行/段落，确认无中文乱码、无字段错位后再汇报完整输出路径。
