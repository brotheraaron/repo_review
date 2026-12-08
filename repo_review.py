#!/usr/bin/env python3

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import datetime
import html
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse
import webbrowser

DEFAULT_MODEL = "gemini-3.5-flash-lite"

IGNORED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".wav", ".avi", ".mov",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".class",
    ".gitkeep", ".map", ".srt", ".vtt",
}

IGNORED_FILENAMES = {
    ".gitkeep", ".ds_store", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "cargo.lock", "poetry.lock", "gemfile.lock", "composer.lock",
    "license", "license.md", "license.txt", "contributing.md", "changelog.md",
    "code_of_conduct.md", "security.md",
}

BLOAT_DIRS = {
    "test", "tests", "__tests__", "spec", "specs",
    "docs", "doc", "examples", "example", "fixtures",
    "benchmarks", "benchmark", "assets", "public", "static",
    ".github", ".vscode", ".idea",
}

MODE_DIRS = {
    "audit": "audit_repo",
    "explain": "explain_repo",
    "load": "load_repo",
}

MODE_PROMPTS = {
    "audit": (
        "You are a senior application security engineer. Review every file in the GitHub repository "
        "provided below for malicious code, backdoors, obfuscated payloads, unauthorized network "
        "requests, data exfiltration, credential harvesting, command injection, or supply-chain risks. "
        "Output ONLY a complete, self-contained HTML security audit report starting with <!DOCTYPE html> "
        "and ending with </html>. Include an executive summary verdict, risk severity badges, a "
        "file-by-file breakdown, and specific line references for any findings or operational caveats."
    ),
    "explain": (
        "You are a senior software architect. Analyze every file in the GitHub repository provided "
        "below and explain clearly how the project works. Output ONLY a complete, self-contained HTML "
        "technical walkthrough starting with <!DOCTYPE html> and ending with </html>. Include: "
        "1) Project Overview & Purpose, 2) Tech Stack & Dependencies, 3) System Architecture & Data Flow, "
        "4) File-by-File Breakdown, and 5) Setup, Usage & Potential Gotchas."
    ),
}


def is_code_file(file_path: str, include_all: bool = False) -> bool:
    p = Path(file_path)
    name_lower = p.name.lower()
    suffix_lower = p.suffix.lower()

    if name_lower in IGNORED_FILENAMES or suffix_lower in IGNORED_EXTENSIONS:
        return False

    if name_lower.endswith((".min.js", ".min.css", ".d.ts")):
        return False

    if not include_all:
        if any(token in name_lower for token in (".test.", ".spec.", "_test.", "_spec.")):
            return False

        if suffix_lower == ".md" and file_path.lower() != "readme.md":
            return False

        parent_parts = {part.lower() for part in p.parts[:-1]}
        if parent_parts & BLOAT_DIRS:
            return False

    return True


def parse_github_url(url: str) -> tuple[str, str, str]:
    parsed = urlparse(url.strip())
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Invalid GitHub repository URL: {url}")

    owner = parts[0]
    repo = parts[1].removesuffix(".git")

    if len(parts) >= 4 and parts[2] in ("tree", "blob"):
        branch = "/".join(parts[3:])
    else:
        api_host = ".".join(["api", "github", "com"])
        repo_api = f"https://{api_host}/repos/{owner}/{repo}"
        req = urllib.request.Request(repo_api, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req) as resp:
            branch = json.loads(resp.read().decode())["default_branch"]

    return owner, repo, branch


def get_repo_files(
    owner: str, repo: str, branch: str, include_all: bool = False
) -> tuple[list[str], list[str]]:
    api_host = ".".join(["api", "github", "com"])
    raw_host = ".".join(["raw", "githubusercontent", "com"])

    api_url = f"https://{api_host}/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
    raw_base = f"https://{raw_host}/{owner}/{repo}/{branch}/"

    req = urllib.request.Request(api_url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req) as resp:
        print("Fetching repository file tree...")
        data = json.loads(resp.read().decode())

    paths = [
        item["path"]
        for item in data.get("tree", [])
        if item["type"] == "blob" and is_code_file(item["path"], include_all=include_all)
    ]
    urls = [raw_base + quote(p, safe="/") for p in paths]
    return paths, urls


def fetch_single_file(raw_base: str, file_path: str) -> str | None:
    file_url = raw_base + quote(file_path, safe="/")
    req = urllib.request.Request(file_url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw_bytes = resp.read()
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    except Exception as exc:
        text = f"[Error fetching file: {exc}]"

    divider = "=" * 80
    return f"{divider}\nFILE: {file_path}\n{divider}\n{text.rstrip()}\n"


def bundle_repository(owner: str, repo: str, branch: str, paths: list[str]) -> str:
    raw_host = ".".join(["raw", "githubusercontent", "com"])
    raw_base = f"https://{raw_host}/{owner}/{repo}/{branch}/"

    print(f"Downloading {len(paths)} core files...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        sections = list(pool.map(lambda p: fetch_single_file(raw_base, p), paths))

    valid_sections = [s for s in sections if s is not None]
    header = (
        f"REPOSITORY: {owner}/{repo} (branch: {branch})\n"
        f"FILES INCLUDED: {len(valid_sections)}\n\n"
    )
    return header + "\n".join(valid_sections)


def resolve_api_key(cli_key: str | None) -> str:
    if cli_key:
        return cli_key.strip()

    env_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key

    if shutil.which("secret-tool"):
        res = subprocess.run(
            ["secret-tool", "lookup", "service", "google-ai-studio", "account", "default"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()

    raise RuntimeError(
        "No Google AI Studio API key found. Set GEMINI_API_KEY, pass --api-key, "
        "or store it via: secret-tool store --label=\"Google AI Studio\" service google-ai-studio account default"
    )


def send_chat_turn(api_key: str, model: str, contents: list[dict], max_retries: int = 4) -> str:
    api_host = ".".join(["generativelanguage", "googleapis", "com"])
    endpoint = f"https://{api_host}/v1beta/models/{model}:generateContent"

    payload = {
        "contents": contents,
        "generationConfig": {
            "temperature": 0.2,
        },
    }

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )

    data = None
    for attempt in range(max_retries):
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            break
        except urllib.error.HTTPError as err:
            detail = err.read().decode("utf-8", errors="replace")
            if err.code in (429, 500, 502, 503, 504) and attempt < max_retries - 1:
                wait = 3 * (2 ** attempt)
                print(
                    f"API temporarily busy (HTTP {err.code}). Retrying in {wait}s "
                    f"(attempt {attempt + 2}/{max_retries})...",
                    file=sys.stderr,
                )
                time.sleep(wait)
                continue
            raise RuntimeError(f"Google AI Studio API error ({err.code}): {detail}") from err

    candidates = data.get("candidates", [])
    if not candidates:
        raise RuntimeError(f"No response returned by API: {json.dumps(data)}")

    parts = candidates[0].get("content", {}).get("parts", [])
    return "".join(part.get("text", "") for part in parts)


def call_gemini_api(api_key: str, model: str, system_prompt: str, repo_bundle: str) -> str:
    contents = [
        {
            "role": "user",
            "parts": [{"text": f"{system_prompt}\n\n{repo_bundle}"}],
        }
    ]
    return send_chat_turn(api_key, model, contents)


def extract_or_wrap_html(raw_text: str, title: str) -> str:
    fenced = re.search(r"```html\s*(.*?)\s*```", raw_text, re.IGNORECASE | re.DOTALL)
    if fenced:
        candidate = fenced.group(1).strip()
        if "<html" in candidate.lower() or "<!doctype html" in candidate.lower():
            return candidate

    doc_match = re.search(r"(<!DOCTYPE html[\s\S]*?</html>|<html[\s\S]*?</html>)", raw_text, re.IGNORECASE)
    if doc_match:
        return doc_match.group(1).strip()

    escaped = html.escape(raw_text.strip())
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1.5rem; line-height: 1.6; color: #1f2937; }}
    h1 {{ border-bottom: 2px solid #e5e7eb; padding-bottom: 0.5rem; }}
    pre {{ white-space: pre-wrap; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 8px; padding: 1.25rem; font-family: inherit; }}
  </style>
</head>
<body>
  <h1>{html.escape(title)}</h1>
  <pre>{escaped}</pre>
</body>
</html>"""


def interactive_chat(api_key: str, model: str, repo_bundle: str, chat_log_path: Path) -> None:
    contents = [
        {
            "role": "user",
            "parts": [
                {
                    "text": (
                        "I am loading a GitHub repository codebase below. Confirm you have read all "
                        "the files briefly (list the files loaded and a 1-sentence summary) and wait "
                        "for my questions.\n\n" + repo_bundle
                    )
                }
            ],
        }
    ]

    print(f"Loading repository context into {model}...")
    reply = send_chat_turn(api_key, model, contents)
    contents.append({"role": "model", "parts": [{"text": reply}]})

    print(f"\nAI:\n{reply}\n")
    transcript = [f"AI:\n{reply}\n"]

    while True:
        with suppress(EOFError, KeyboardInterrupt):
            user_prompt = input("You (or 'exit' to quit): ").strip()
            if not user_prompt:
                continue
            if user_prompt.lower() in {"exit", "quit", ":q"}:
                break

            contents.append({"role": "user", "parts": [{"text": user_prompt}]})
            print("Thinking...")
            reply = send_chat_turn(api_key, model, contents)
            contents.append({"role": "model", "parts": [{"text": reply}]})

            print(f"\nAI:\n{reply}\n")
            transcript.append(f"You:\n{user_prompt}\n\nAI:\n{reply}\n")
            chat_log_path.write_text("\n" + ("-" * 80 + "\n").join(transcript), encoding="utf-8")
            continue

        print("\nExiting chat.")
        break

    if transcript:
        chat_log_path.write_text("\n" + ("-" * 80 + "\n").join(transcript), encoding="utf-8")
        print(f"Saved chat transcript to {chat_log_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compliant GitHub repository security auditor, explainer, and interactive loader via Google AI Studio API.",
        epilog=(
            "Examples:\n"
            "  ./repo_review.py --url https://github.com/EmSchw/loutechcal/tree/master --mode audit\n"
            "  ./repo_review.py --url https://github.com/EmSchw/loutechcal/tree/master --mode explain\n"
            "  ./repo_review.py --url https://github.com/EmSchw/loutechcal/tree/master --mode load"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--url", required=True, help="GitHub repository URL")
    parser.add_argument(
        "--mode",
        choices=["audit", "explain", "load"],
        default="audit",
        help="Review mode: 'audit' (security), 'explain' (walkthrough), or 'load' (interactive terminal chat)",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"Google AI Studio model name (default: {DEFAULT_MODEL})",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Google AI Studio API key (optional if GEMINI_API_KEY or secret-tool is configured)",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Base output directory (default: .logs/<mode>_repo)",
    )
    parser.add_argument(
        "--include-all",
        action="store_true",
        help="Include test suites, docs, and non-root markdown files",
    )

    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)

    args = parser.parse_args()
    owner, repo, branch = parse_github_url(args.url)
    paths, urls = get_repo_files(owner, repo, branch, include_all=args.include_all)

    if not paths:
        print("No code files found in repository.", file=sys.stderr)
        sys.exit(1)

    base_dir = (
        Path(args.output_dir).expanduser().resolve()
        if args.output_dir
        else (Path(".logs") / MODE_DIRS[args.mode]).resolve()
    )
    text_dir = base_dir / "text"
    html_dir = base_dir / "html"
    text_dir.mkdir(parents=True, exist_ok=True)
    if args.mode != "load":
        html_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%dT%H%M")
    base_name = f"{owner}_{repo}_{timestamp}"
    txt_path = text_dir / f"{base_name}.txt"

    txt_content = "\n".join(urls) + f"\n\nMode: {args.mode}\n"
    txt_path.write_text(txt_content, encoding="utf-8")
    print(f"Saved links to {txt_path}")

    repo_bundle = bundle_repository(owner, repo, branch, paths)
    api_key = resolve_api_key(args.api_key)

    if args.mode == "load":
        bundle_path = text_dir / f"{base_name}_bundle.txt"
        chat_log_path = text_dir / f"{base_name}_chat.txt"
        bundle_path.write_text(repo_bundle, encoding="utf-8")
        print(f"Saved repository bundle to {bundle_path}")
        interactive_chat(api_key, args.model, repo_bundle, chat_log_path)
        return

    print(f"Sending repository to {args.model} via Google AI Studio API...")
    raw_response = call_gemini_api(api_key, args.model, MODE_PROMPTS[args.mode], repo_bundle)

    report_title = (
        f"Security Audit Report — {owner}/{repo}"
        if args.mode == "audit"
        else f"Codebase Walkthrough — {owner}/{repo}"
    )
    html_content = extract_or_wrap_html(raw_response, report_title)
    html_path = html_dir / f"{base_name}.html"
    html_path.write_text(html_content, encoding="utf-8")
    print(f"Saved HTML report to {html_path}")

    webbrowser.open(html_path.as_uri())
    print("Opened HTML report in your default browser.")


if __name__ == "__main__":
    main()
