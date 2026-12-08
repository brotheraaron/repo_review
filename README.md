# repo_review

[![standard-readme compliant](https://img.shields.io/badge/readme%20style-standard-brightgreen.svg?style=flat-square)](https://github.com/RichardLitt/standard-readme)

A zero-dependency Python CLI tool to security-audit, explain, or interactively chat with any public GitHub repository using the Google AI Studio API.

## Table of Contents

- [Background](#background)
- [Install](#install)
- [Usage](#usage)
  - [Modes](#modes)
  - [Options](#options)
  - [Output Structure](#output-structure)
- [License](#license)

## Background

Reviewing unfamiliar GitHub repositories manually before running or contributing to them takes time. `repo_review.py` fetches a repository's file tree directly via the GitHub API, filters out binary assets, lockfiles, tests, and documentation bloat, bundles the core source code, and sends it to Gemini via the Google AI Studio REST API—producing a self-contained HTML report or starting an interactive terminal Q&A session.

## Install

`repo_review.py` runs exclusively on the Python 3.10+ standard library. No `pip install` or virtual environment is required.

1. Clone or download `repo_review.py` and make it executable:
   ```bash
   chmod +x repo_review.py
   ```

2. Configure your Google AI Studio API key using any of the following methods (checked in order):
   - **CLI flag:** `--api-key YOUR_KEY`
   - **Environment variable:**
     ```bash
     export GEMINI_API_KEY="your-api-key"
     ```
   - **System keyring (`secret-tool` on Linux):**
     ```bash
     secret-tool store --label="Google AI Studio" service google-ai-studio account default
     ```

## Usage

### Modes

- **Security Audit (`audit`, default):** Scans the codebase for malicious code, backdoors, obfuscated payloads, unauthorized network calls, credential harvesting, and command injection, then opens a self-contained HTML report in your browser.
  ```bash
  ./repo_review.py --url https://github.com/owner/repo --mode audit
  ```

- **Codebase Walkthrough (`explain`):** Generates a structured HTML architectural overview covering project purpose, tech stack, data flow, file-by-file breakdown, and setup gotchas.
  ```bash
  ./repo_review.py --url https://github.com/owner/repo --mode explain
  ```

- **Interactive Chat (`load`):** Loads the repository context into the model and starts a multi-turn terminal Q&A session, saving the full transcript locally.
  ```bash
  ./repo_review.py --url https://github.com/owner/repo --mode load
  ```

### Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `--url` | GitHub repository URL (root, `/tree/<branch>`, or `/blob/...`) | *(Required)* |
| `--mode` | Review mode: `audit`, `explain`, or `load` | `audit` |
| `--model` | Google AI Studio model name | `gemini-3.5-flash-lite` |
| `--api-key` | Google AI Studio API key | Auto-detected |
| `--output-dir` | Custom directory for saved links, HTML reports, and chat logs | `.logs/<mode>_repo` |
| `--include-all` | Include test suites, docs, and non-root Markdown files | `False` |

### Output Structure

By default, all generated artifacts are written under `.logs/` (which should be added to your `.gitignore`):

```text
.logs/
├── audit_repo/
│   ├── html/owner_repo_YYYYMMDDTHHMM.html
│   └── text/owner_repo_YYYYMMDDTHHMM.txt
├── explain_repo/
│   ├── html/owner_repo_YYYYMMDDTHHMM.html
│   └── text/owner_repo_YYYYMMDDTHHMM.txt
└── load_repo/
    └── text/
        ├── owner_repo_YYYYMMDDTHHMM.txt
        ├── owner_repo_YYYYMMDDTHHMM_bundle.txt
        └── owner_repo_YYYYMMDDTHHMM_chat.txt
```

## License

MIT
