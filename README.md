# CodeSentinel

Local-first autonomous codebase auditor for vibe-coded repositories.

Scans for security vulnerabilities, secrets, quality issues, and dependency risks — **all offline, no telemetry**. Fixes are optional and powered by AI models you choose.

---

## What you need

| Requirement | Minimum | Why |
|---|---|---|
| **Python** | 3.12+ | Core runtime |
| **pip** | (any) | Installer |
| **git** | (any) | Only needed for `--diff` mode |

> No C compiler needed. No Docker required. No cloud account.

---

## Install

### New laptop — fresh start

```bash
# Minimal — scan only, no AI, no web
pip install codesentinel
codesentinel scan .

# Full — scanning + AI fixes + web dashboard
pip install "codesentinel[all]"
codesentinel scan .
```

### Pick your features

```bash
pip install "codesentinel[ai]"     # AI-powered fix suggestions
pip install "codesentinel[web]"    # Web dashboard (codesentinel serve)
pip install "codesentinel[html]"   # HTML report generation
pip install "codesentinel[dev]"    # Dev tools (pytest, ruff, mypy)
```

---

## Usage

### Quick scan

```bash
# Scan the current directory
codesentinel scan

# Scan a specific project
codesentinel scan /path/to/project

# Scan only files changed in git
codesentinel scan --diff

# Scan + auto-fix with AI
codesentinel scan --fix --ai-provider ollama
```

### Reports

After every scan, reports are written to `reports/`:

| File | Format | Contents |
|---|---|---|
| `findings.json` | JSON | Full scan data (machines) |
| `vulnerabilities.md` | Markdown | Human-readable summary |
| `metrics.csv` | CSV | Counts for spreadsheets |
| `summary.html` | HTML | Interactive dashboard (with `--html`) |

### Other commands

```bash
codesentinel scan --interactive    # Approve/reject each fix one by one
codesentinel serve                 # Launch web dashboard at http://localhost:8080
codesentinel watch                 # Re-scan every N seconds
codesentinel fix                   # Apply fixes from a previous scan
codesentinel baseline              # Save scan results for comparison
codesentinel clear-cache           # Reset incremental scan cache
```

---

## AI Provider Setup

CodeSentinel generates fixes using templates only (no AI required). For smarter fixes, connect an AI model:

### Option A: Ollama (free, local, private)

```bash
# 1. Install ollama: https://ollama.com
# 2. Pull a model:
ollama pull codellama:7b

# 3. Scan + fix:
codesentinel scan --fix --ai-provider ollama
```

### Option B: OpenAI

```bash
codesentinel scan --fix --ai-provider openai --ai-api-key sk-...
```

### Option C: Anthropic

```bash
codesentinel scan --fix --ai-provider anthropic --ai-api-key sk-ant-...
```

### Option D: Custom (any OpenAI-compatible API)

Works with **vLLM**, **Together**, **Groq**, **LocalAI**, or any OpenAI-compatible endpoint:

```bash
codesentinel scan --fix --ai-provider custom --ai-base-url http://localhost:8000/v1
```

### Set defaults in pyproject.toml

Instead of typing CLI flags every time, configure once in your project's `pyproject.toml`:

```toml
[tool.codesentinel.fix]
enabled = true
provider = "ollama"
model = "codellama:7b"
# host = "http://localhost:11434"
```

See the commented examples in `pyproject.toml` for every provider.

---

## Configuration reference

All settings are optional. Edit `pyproject.toml` under `[tool.codesentinel]`:

```toml
[tool.codesentinel]
severity_threshold = "low"     # info, low, medium, high, critical
threads = 4                    # parallel scanner threads
incremental = false            # skip unchanged files
exclude = []                   # dirs to skip
```

For the full list with documentation, open `pyproject.toml` and look for the `[tool.codesentinel]` section — every option is commented with its purpose and examples.

---

## Architecture

```
codesentinel/
├── analyzers/       # Security, quality, architecture, secrets, taint
├── scanners/        # File discovery, git diff, walker
├── fix/             # Fix engine, validation, cache, AI providers
├── models/          # Finding, Config, Report (Pydantic)
├── reporters/       # JSON, Markdown, HTML, CSV
├── cache/           # SQLite incremental scan cache
├── dependency/      # Dependency auditor
├── parsers/         # Python, JS/TS, Go parsers
├── plugins/         # Plugin system
├── server/          # FastAPI web dashboard
├── cli/             # Typer CLI
└── utils/           # Gitignore, hashing, logger
```

---

## License

MIT
