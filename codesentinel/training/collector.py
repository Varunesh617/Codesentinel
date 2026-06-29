# Copyright (c) 2025 CodeSentinel Contributors
# SPDX-License-Identifier: MIT

"""Fetches security-related commits from GitHub repositories."""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn, BarColumn

from codesentinel.training.models import CommitInfo, TrainingConfig, VulnCategory
from codesentinel.training.repository import SECURITY_KEYWORDS, VULNERABLE_REPOS
from codesentinel.utils.logger import logger

console = Console()


def _find_category(message: str, files: list[str]) -> VulnCategory:
    msg_lower = message.lower()
    for cat, keywords in {
        VulnCategory.SQL_INJECTION: ["sql", "sqli", "injection", "database query"],
        VulnCategory.COMMAND_INJECTION: ["command injection", "rce", "code execution", "shell injection"],
        VulnCategory.PATH_TRAVERSAL: ["path traversal", "directory traversal", "lfi", "file read"],
        VulnCategory.XSS: ["xss", "cross-site", "cross site scripting"],
        VulnCategory.SSRF: ["ssrf", "server-side request forgery"],
        VulnCategory.OPEN_REDIRECT: ["open redirect", "url redirect"],
        VulnCategory.INSECURE_DESERIALIZATION: ["deserialization", "unsafe deserialize"],
        VulnCategory.HARDCODED_SECRET: ["hardcoded secret", "hardcoded credential", "api key leak"],
        VulnCategory.WEAK_CRYPTO: ["weak crypto", "deprecated cipher", "md5", "sha1"],
        VulnCategory.MISSING_AUTH: ["missing auth", "auth bypass", "authentication bypass"],
        VulnCategory.PROTOTYPE_POLLUTION: ["prototype pollution", "__proto__"],
        VulnCategory.RCE: ["remote code execution", "arbitrary code"],
    }.items():
        if any(kw in msg_lower for kw in keywords):
            return cat
    return VulnCategory.OTHER


class RateLimitError(Exception):
    """Raised when GitHub API rate limiting is exhausted after retries."""


class CheckpointManager:
    """Tracks already-processed commits so training can resume incrementally."""

    def __init__(self, checkpoint_path: Optional[Path] = None) -> None:
        self.checkpoint_path = checkpoint_path or Path(".training_checkpoint.json")
        self._data: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if self.checkpoint_path.exists():
            try:
                raw = self.checkpoint_path.read_text(encoding="utf-8")
                self._data = json.loads(raw)
            except Exception:
                self._data = {}

    def save(self) -> None:
        try:
            self.checkpoint_path.write_text(
                json.dumps(self._data, indent=2, default=str), encoding="utf-8"
            )
        except Exception as e:
            logger.debug("Failed to save checkpoint: %s", e)

    def is_processed(self, repo: str, sha: str) -> bool:
        repo_data = self._data.get(repo)
        if repo_data:
            processed = repo_data.get("commits", [])
            if sha in processed:
                return True
        return False

    def mark_processed(self, repo: str, sha: str) -> None:
        if repo not in self._data:
            self._data[repo] = {"commits": [], "latest_sha": ""}
        self._data[repo].setdefault("commits", []).append(sha)

    def latest_sha(self, repo: str) -> str:
        return self._data.get(repo, {}).get("latest_sha", "")

    def set_latest_sha(self, repo: str, sha: str) -> None:
        if repo not in self._data:
            self._data[repo] = {"commits": [], "latest_sha": ""}
        self._data[repo]["latest_sha"] = sha

    def is_repo_up_to_date(self, repo: str, sha: str) -> bool:
        return self.latest_sha(repo) == sha

    def reset(self) -> None:
        self._data = {}
        if self.checkpoint_path.exists():
            self.checkpoint_path.unlink()


class CommitCollector:
    """Collects security-related commits from GitHub repositories."""

    MAX_RETRIES = 3
    BASE_DELAY = 1.0
    MAX_DELAY = 60.0

    def __init__(self, config: TrainingConfig, checkpoint: Optional[CheckpointManager] = None) -> None:
        self.config = config
        self.checkpoint = checkpoint
        self.token = config.github_token or os.environ.get("GITHUB_TOKEN", "")
        self.headers = {"Accept": "application/vnd.github.v3+json"}
        if self.token:
            self.headers["Authorization"] = f"Bearer {self.token}"
        self.commits: list[CommitInfo] = []
        self._session = None
        self._consecutive_failures = 0

    @property
    def _requests(self):
        if self._session is None:
            import certifi
            import requests
            self._session = requests.Session()
            self._session.headers.update(self.headers)
            self._session.verify = certifi.where()
            self._session.trust_env = False
        return self._session

    def collect(self) -> list[CommitInfo]:
        repos = VULNERABLE_REPOS[: self.config.max_repos]

        # Filter repos by language
        filtered_repos = [
            entry for entry in repos
            if entry["lang"] in self.config.languages
        ]

        console.print(f"  [dim]Processing {len(filtered_repos)} repositories (filtered by language)[/dim]")

        # Use concurrent processing if enabled
        if self.config.concurrent_repos > 1:
            return self._collect_concurrent(filtered_repos)
        else:
            return self._collect_sequential(filtered_repos)

    def _collect_sequential(self, repos: list[dict]) -> list[CommitInfo]:
        """Sequential collection (original behavior)."""
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task("Collecting commits from repos...", total=len(repos))

            for entry in repos:
                repo = entry["repo"]
                progress.update(task, description=f"Fetching {repo}")

                if self.checkpoint and self.checkpoint.latest_sha(repo):
                    logger.info("Skipping %s — already in checkpoint", repo)
                    progress.advance(task)
                    continue

                try:
                    repo_commits = self._fetch_repo_commits(repo, entry.get("cves", []))
                    self.commits.extend(repo_commits)
                    if repo_commits and self.checkpoint:
                        self.checkpoint.set_latest_sha(repo, repo_commits[0].commit_hash)
                        for c in repo_commits:
                            self.checkpoint.mark_processed(repo, c.commit_hash)
                    logger.info("Collected %d commits from %s", len(repo_commits), repo)
                except Exception as e:
                    logger.debug("Failed to fetch %s: %s", repo, e)
                progress.advance(task)
                time.sleep(0.3)

        return self.commits

    def _collect_concurrent(self, repos: list[dict]) -> list[CommitInfo]:
        """Concurrent collection using thread pool for faster processing."""
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task(
                f"Collecting commits from {len(repos)} repos (concurrent)...",
                total=len(repos)
            )

            def fetch_repo(entry: dict) -> tuple[str, list[CommitInfo]]:
                repo = entry["repo"]
                cves = entry.get("cves", [])

                if self.checkpoint and self.checkpoint.latest_sha(repo):
                    logger.info("Skipping %s — already in checkpoint", repo)
                    return repo, []

                try:
                    repo_commits = self._fetch_repo_commits(repo, cves)
                    if repo_commits and self.checkpoint:
                        self.checkpoint.set_latest_sha(repo, repo_commits[0].commit_hash)
                        for c in repo_commits:
                            self.checkpoint.mark_processed(repo, c.commit_hash)
                    logger.info("Collected %d commits from %s", len(repo_commits), repo)
                    return repo, repo_commits
                except Exception as e:
                    logger.debug("Failed to fetch %s: %s", repo, e)
                    return repo, []

            # Process in batches to avoid overwhelming the API
            batch_size = self.config.batch_size
            for i in range(0, len(repos), batch_size):
                batch = repos[i:i + batch_size]
                console.print(f"  [dim]Processing batch {i//batch_size + 1}/{(len(repos)-1)//batch_size + 1}[/dim]")

                with ThreadPoolExecutor(max_workers=self.config.concurrent_repos) as executor:
                    futures = {
                        executor.submit(fetch_repo, entry): entry["repo"]
                        for entry in batch
                    }

                    for future in as_completed(futures):
                        repo = futures[future]
                        try:
                            _, repo_commits = future.result()
                            self.commits.extend(repo_commits)
                        except Exception as e:
                            logger.debug("Error processing %s: %s", repo, e)
                        progress.advance(task)

                # Small delay between batches to respect rate limits
                if i + batch_size < len(repos):
                    time.sleep(1.0)

        return self.commits

    def _fetch_repo_commits(self, repo: str, cves: list[str]) -> list[CommitInfo]:
        results: list[CommitInfo] = []

        if cves:
            results = self._search_repo_commits(repo, cves)
            if len(results) >= self.config.max_commits_per_repo:
                return results[: self.config.max_commits_per_repo]

        fetched: set[str] = {c.commit_hash for c in results}
        page = 1
        remaining = self.config.max_commits_per_repo - len(results)

        while remaining > 0:
            per_page = min(remaining, 100)
            resp = self._api_get(
                f"https://api.github.com/repos/{repo}/commits",
                params={"per_page": per_page, "page": page},
            )
            if resp is None:
                break

            try:
                commit_query = resp.json()
            except Exception:
                break
            if not commit_query:
                break

            for commit_data in commit_query:
                sha = commit_data.get("sha", "")
                if sha in fetched:
                    continue
                fetched.add(sha)

                message = commit_data.get("commit", {}).get("message", "")

                if not self._is_security_relevant(message, cves):
                    continue

                author = commit_data.get("commit", {}).get("author", {})
                date_str = author.get("date", "")
                date = datetime.now(timezone.utc)
                if date_str:
                    try:
                        date = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    except Exception:
                        pass

                files = self._get_commit_files(repo, sha)

                ci = CommitInfo(
                    repo=repo,
                    commit_hash=sha,
                    author=author.get("name", ""),
                    date=date,
                    message=message[:500],
                    files_changed=files,
                )
                results.append(ci)
                remaining -= 1
                if remaining <= 0:
                    break

            next_url = self._parse_next_link(resp)
            if not next_url:
                break
            page += 1

        return results

    def _search_repo_commits(self, repo: str, cves: list[str]) -> list[CommitInfo]:
        results: list[CommitInfo] = []
        fetched: set[str] = set()

        search_url = "https://api.github.com/search/commits"
        search_headers = {"Accept": "application/vnd.github.cloak-preview"}

        # Search each CVE individually — ANDing them together finds nothing
        search_terms: list[str] = list(cves) if cves else ["security", "fix", "vulnerability"]

        for term in search_terms:
            if len(results) >= self.config.max_commits_per_repo:
                break
            query = f"repo:{repo}+{quote(term)}"
            resp = self._api_get(search_url, params={"q": query, "per_page": 100, "page": 1})
            if resp is None:
                continue
            try:
                data = resp.json()
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            items = data.get("items", [])
            for item in items:
                sha = item.get("sha", "")
                if sha in fetched:
                    continue
                fetched.add(sha)

                commit_info = item.get("commit", {})
                message = commit_info.get("message", "") if commit_info else ""

                author_data = commit_info.get("author", {}) if commit_info else {}
                date_str = author_data.get("date", "") if author_data else ""
                date = datetime.now(timezone.utc)
                if date_str:
                    try:
                        date = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    except Exception:
                        pass

                files = self._get_commit_files(repo, sha)

                results.append(CommitInfo(
                    repo=repo,
                    commit_hash=sha,
                    author=author_data.get("name", "") if author_data else "",
                    date=date,
                    message=message[:500],
                    files_changed=files,
                ))

                if len(results) >= self.config.max_commits_per_repo:
                    break

        return results

    def _get_commit_files(self, repo: str, sha: str) -> list[str]:
        resp = self._api_get(f"https://api.github.com/repos/{repo}/commits/{sha}")
        if resp is None:
            return []
        try:
            data = resp.json()
        except Exception:
            return []
        files = data.get("files", [])
        return [f["filename"] for f in files if f.get("status") == "modified"]

    def _is_security_relevant(self, message: str, cves: list[str]) -> bool:
        msg_lower = message.lower()
        for cve in cves:
            if cve.lower() in msg_lower:
                return True
        for kw in SECURITY_KEYWORDS:
            if kw.lower() in msg_lower:
                return True
        return False

    def _check_rate_limit(self, resp) -> None:
        remaining = resp.headers.get("X-RateLimit-Remaining")
        if remaining is not None:
            remaining = int(remaining)
            if remaining < 5:
                reset_time = resp.headers.get("X-RateLimit-Reset")
                if reset_time:
                    wait = int(reset_time) - time.time() + 1
                    if wait > 0 and wait < 300:
                        logger.warning("Rate limit low (%d remaining), sleeping %.0fs", remaining, wait)
                        time.sleep(wait)

    def _api_get(self, url: str, params: Optional[dict] = None) -> Optional[requests.Response]:
        import requests
        last_error: Optional[Exception] = None

        for attempt in range(1, self.MAX_RETRIES + 1):
            try:
                if self._consecutive_failures > 0:
                    backoff = min(self.BASE_DELAY * (2 ** (self._consecutive_failures - 1)), self.MAX_DELAY)
                    time.sleep(backoff)

                resp = self._requests.get(url, params=params, timeout=15)

                self._check_rate_limit(resp)

                if resp.status_code == 403:
                    reset_str = resp.headers.get("X-RateLimit-Reset", "")
                    retry_after = resp.headers.get("Retry-After", "")
                    wait = 0
                    if retry_after:
                        try:
                            wait = int(retry_after)
                        except ValueError:
                            wait = 10
                    elif reset_str:
                        try:
                            wait = int(reset_str) - time.time() + 1
                        except (ValueError, OverflowError):
                            wait = 10
                    wait = max(wait, 1)
                    wait = min(wait, self.MAX_DELAY)
                    if attempt < self.MAX_RETRIES:
                        logger.warning(
                            "Rate limited on %s (attempt %d/%d), waiting %.0fs",
                            url, attempt, self.MAX_RETRIES, wait,
                        )
                        time.sleep(wait)
                        self._consecutive_failures += 1
                        continue
                    self._consecutive_failures += 1
                    logger.error("Rate limit exhausted after %d retries: %s", self.MAX_RETRIES, url)
                    return None

                if resp.status_code in (404, 409):
                    return None

                resp.raise_for_status()
                self._consecutive_failures = 0
                return resp

            except requests.Timeout:
                logger.debug("Timeout on %s (attempt %d/%d)", url, attempt, self.MAX_RETRIES)
                last_error = None
                if attempt < self.MAX_RETRIES:
                    time.sleep(min(self.BASE_DELAY * attempt, self.MAX_DELAY))
                    continue
                return None
            except requests.ConnectionError as e:
                logger.debug("Connection error on %s: %s", url, e)
                last_error = e
                if attempt < self.MAX_RETRIES:
                    time.sleep(min(self.BASE_DELAY * attempt, self.MAX_DELAY))
                    continue
                return None
            except Exception as e:
                logger.debug("GitHub API error for %s: %s", url, e)
                last_error = e
                if attempt < self.MAX_RETRIES:
                    continue
                return None

        return None

    @staticmethod
    def _parse_next_link(resp) -> Optional[str]:
        link_header = resp.headers.get("Link", "")
        if not link_header:
            return None
        for part in link_header.split(","):
            part = part.strip()
            if 'rel="next"' in part:
                m = re.search(r'<([^>]+)>', part)
                if m:
                    return m.group(1)
        return None


class LocalGitCollector:
    """Collects commits from local git repositories (for benchmark repos)."""

    def __init__(self, config: TrainingConfig) -> None:
        self.config = config

    def collect_from_local(self, repo_path: Path) -> list[CommitInfo]:
        import subprocess

        results: list[CommitInfo] = []
        try:
            log = subprocess.run(
                ["git", "log", "--oneline", "--format=%H||%an||%ai||%s", "-200"],
                cwd=repo_path, capture_output=True, timeout=30,
            )
            if log.returncode != 0:
                return results

            stdout = log.stdout.decode("utf-8", errors="replace")
            for line in stdout.strip().split("\n"):
                if not line:
                    continue
                parts = line.split("||", 3)
                if len(parts) < 4:
                    continue
                commit_hash, author, date_str, message = parts

                date = datetime.now(timezone.utc)
                try:
                    date = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                except Exception:
                    pass

                diff_files = self._get_diff_files(repo_path, commit_hash)
                results.append(CommitInfo(
                    repo=repo_path.name,
                    commit_hash=commit_hash,
                    author=author,
                    date=date,
                    message=message[:500],
                    files_changed=diff_files,
                ))
        except Exception as e:
            logger.debug("Local git collection failed for %s: %s", repo_path, e)

        return results

    def _get_diff_files(self, repo_path: Path, commit_hash: str) -> list[str]:
        import subprocess
        try:
            result = subprocess.run(
                ["git", "diff-tree", "--no-commit-id", "-r", "--name-only", commit_hash, "-r"],
                cwd=repo_path, capture_output=True, timeout=10,
            )
            if result.returncode == 0:
                stdout = result.stdout.decode("utf-8", errors="replace")
                return [f.strip() for f in stdout.strip().split("\n") if f.strip()]
        except Exception:
            pass
        return []
