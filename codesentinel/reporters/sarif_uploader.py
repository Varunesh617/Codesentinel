from __future__ import annotations

import json
import os
from pathlib import Path

from codesentinel.utils.logger import logger


def upload_sarif_to_github(
    sarif_path: Path,
    token: str = "",
    repo: str = "",
) -> bool:
    if not token:
        token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        logger.error("GitHub token required: set GITHUB_TOKEN env var or pass --token")
        return False

    if not repo:
        repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        logger.error("GitHub repo required: set GITHUB_REPOSITORY env var or pass --repo")
        return False

    if not sarif_path.exists():
        logger.error("SARIF file not found: %s", sarif_path)
        return False

    try:
        import requests
    except ImportError:
        logger.error("requests library required (install with: pip install requests)")
        return False

    with sarif_path.open("r", encoding="utf-8") as f:
        sarif_data = f.read()

    url = f"https://api.github.com/repos/{repo}/code-scanning/sarifs"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/vnd.github+json",
    }
    payload = {
        "commit_sha": os.environ.get("GITHUB_SHA", ""),
        "ref": os.environ.get("GITHUB_REF", "refs/heads/main"),
        "sarif": sarif_data,
    }

    if not payload["commit_sha"]:
        import subprocess
        try:
            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0:
                payload["commit_sha"] = result.stdout.strip()
        except Exception:
            pass

    if not payload["commit_sha"]:
        logger.error("Commit SHA required: pass via GITHUB_SHA env var or run from a git repo")
        return False

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=30)
        if resp.status_code in (200, 201, 202):
            logger.info("SARIF uploaded to GitHub Code Scanning for %s", repo)
            return True
        elif resp.status_code == 422:
            data = resp.json()
            if "already exists" in str(data.get("errors", "")):
                logger.info("SARIF already uploaded for this commit")
                return True
            logger.error("GitHub API error 422: %s", resp.text[:500])
            return False
        else:
            logger.error("GitHub API error %d: %s", resp.status_code, resp.text[:500])
            return False
    except Exception as e:
        logger.error("GitHub API request failed: %s", e)
        return False
