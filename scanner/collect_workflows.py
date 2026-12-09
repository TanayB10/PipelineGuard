#!/usr/bin/env python3
"""Collect a larger, balanced corpus of public AI-enabled GitHub Actions workflows.

Includes both high-risk trigger patterns (pull_request_target, issue_comment, workflow_run)
and baseline pull_request AI workflows so downstream analysis & ML splits are not skewed.
Uses GitHub REST Search API (requires GITHUB_TOKEN env var for code search).
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_QUERIES = [
    # Privileged / external-trigger AI workflows
    "path:.github/workflows pull_request_target openai",
    "path:.github/workflows pull_request_target anthropic",
    "path:.github/workflows pull_request_target gemini",
    "path:.github/workflows pull_request_target claude-code-action",
    "path:.github/workflows pull_request_target codex-action",
    "path:.github/workflows issue_comment openai",
    "path:.github/workflows issue_comment claude",
    "path:.github/workflows issue_comment gemini",
    "path:.github/workflows workflow_run openai",
    "path:.github/workflows workflow_run claude",
    # Baseline / standard pull_request AI workflows (for negative/hardened examples)
    "path:.github/workflows pull_request openai",
    "path:.github/workflows pull_request claude-code-action",
    "path:.github/workflows pull_request gemini",
    "path:.github/workflows pull_request codex-action",
]


def github_get(url: str, token: str) -> dict:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "PipelineGuard-Research-Collector",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch balanced public AI GitHub Actions workflows")
    parser.add_argument("--out", type=Path, default=Path("security-lab/dataset_large"), help="Output directory")
    parser.add_argument("--per-query", type=int, default=35, help="Results per search page (max 100)")
    parser.add_argument("--pages", type=int, default=1, help="Number of pages per query (1-5)")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        print(
            "Error: Set GITHUB_TOKEN environment variable first (GitHub Code Search API requires auth).\n"
            "In PowerShell: $env:GITHUB_TOKEN = 'github_pat_...'",
            file=sys.stderr,
        )
        return 1

    args.out.mkdir(parents=True, exist_ok=True)
    saved = 0
    skipped_existing = 0
    seen_urls: set[str] = set()
    manifest_rows: list[list[str]] = []

    for query in DEFAULT_QUERIES:
        for page in range(1, max(1, min(args.pages, 5)) + 1):
            encoded = urllib.parse.quote(query)
            search_url = (
                f"https://api.github.com/search/code?q={encoded}"
                f"&per_page={min(args.per_query, 100)}&page={page}"
            )
            try:
                data = github_get(search_url, token)
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")[:300]
                print(f"Search failed for '{query}' (page {page}): HTTP {exc.code} -> {body}", file=sys.stderr)
                time.sleep(10.0)
                continue

            items = data.get("items", [])
            if not items:
                break

            for item in items:
                api_url = item.get("url")
                repo = item.get("repository", {}).get("full_name", "unknown")
                repo_safe = repo.replace("/", "__")
                wf_path = item.get("path", "workflow.yml")
                wf_name = Path(wf_path).name
                html_url = item.get("html_url", "")
                if not api_url or api_url in seen_urls:
                    continue
                seen_urls.add(api_url)

                out_name = f"{repo_safe}__{wf_name}"
                out_file = args.out / out_name
                if out_file.exists():
                    skipped_existing += 1
                    manifest_rows.append([out_name, repo, wf_path, html_url, query])
                    continue

                try:
                    file_obj = github_get(api_url, token)
                    content_b64 = file_obj.get("content", "")
                    raw = base64.b64decode(content_b64).decode("utf-8", errors="replace")
                    out_file.write_text(raw, encoding="utf-8")
                    manifest_rows.append([out_name, repo, wf_path, html_url, query])
                    saved += 1
                    print(f"Saved [{saved}]: {out_file}")
                    time.sleep(0.3)
                except Exception as exc:
                    print(f"Skip {repo}/{wf_name}: {exc}", file=sys.stderr)

            # Respect GitHub Code Search limit (10 requests/minute)
            time.sleep(6.5)

    manifest_path = args.out / "manifest.csv"
    with manifest_path.open("w", newline="", encoding="utf-8") as fp:
        writer = csv.writer(fp)
        writer.writerow(["local_file", "repository", "workflow_path", "html_url", "query"])
        writer.writerows(manifest_rows)

    print(
        f"Done. Newly saved={saved}, already_cached={skipped_existing}, "
        f"total_manifest={len(manifest_rows)} in {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
