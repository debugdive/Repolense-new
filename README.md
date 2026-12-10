# 🔎 RepoLens

**Read-Only Local Error Advisor, Code & Security Auditor, and GitHub Repository Investigator**

RepoLens runs locally on your machine and connects to a local Ollama model (with deterministic static fallbacks) to inspect codebases and GitHub repositories without ever modifying your files.

---

## Features

- **💻 Local Error Helper (`code_scanner.py` + Ollama):**
  Pick your project folder with the VS Code–style **📁 Open Folder...** File Explorer button, paste an error or traceback, and get read-only verification checks grounded in the exact files and lines.
- **🛡️ Code & Security Audit (Local Folder or GitHub Account):**
  Scan a local folder or shallow-cloned GitHub repository across four categories:
  - **Errors:** Syntax errors, bare `except:`, swallowed exceptions, mutable default arguments, unreachable code, duplicate dict keys.
  - **Missing Values:** Direct `os.environ[...]` lookups, undocumented env vars, inconsistent `None` returns, `requests.*` calls without timeouts.
  - **Ambiguity:** Deeply nested control flow, missing public docstrings, built-in shadowing, `== None` checks, unresolved task comments.
  - **Security:** Hardcoded secrets/tokens, `eval`/`exec`, `shell=True`, unsafe `pickle`/`yaml.load`, SQL string formatting, disabled TLS verification, exposed `.env` files.
- **🔐 GitHub Account Sign-In (OAuth Device Flow):**
  Sign in once with your GitHub account (`Continue with GitHub`) to automatically access all of your public, private, and internal organization repositories using signed local `HttpOnly` session cookies.
- **📊 GitHub Activity Investigator (`server.py` + `analyzer.py`):**
  Inspects repository metadata, stale issues, PR backlog, commit cadence, and contributor concentration.

---

## Requirements

- **Python:** 3.10+
- **Git:** Required for auditing remote GitHub repositories via shallow clone
- **Ollama:** Running locally at `http://localhost:11434` (default model: `qwen3:1.7b`; deterministic static checks still work if Ollama is offline)

---

## Run Locally on Windows (Without Docker)

1. **Create a virtual environment & install dependencies:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Start Ollama & pull the default model (for local AI summaries):**
   ```powershell
   ollama pull qwen3:1.7b
   ollama serve
   ```

3. **Start RepoLens Web UI:**
   ```powershell
   python web_ui.py
   ```
   Open **http://127.0.0.1:8080** in your browser.

---

## GitHub OAuth Setup

RepoLens uses **GitHub OAuth Device Flow** (pre-configured default Client ID: `Ov23liqqjzjGPW9ZMAQa`, overridable via `GITHUB_OAUTH_CLIENT_ID`).

1. In your GitHub OAuth App settings (**GitHub → Settings → Developer settings → OAuth Apps**), ensure **Enable Device Flow** is checked.
2. In RepoLens, click **Continue with GitHub**, authorize the displayed code at `https://github.com/login/device`, and your public, private, and internal repositories will load automatically.

---

## Run Tests

```powershell
python -m unittest discover -s tests -v
```
