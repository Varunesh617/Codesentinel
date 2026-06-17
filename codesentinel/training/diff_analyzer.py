"""Analyzes commit diffs to extract vulnerable and fixed code patterns."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from rich.console import Console

from codesentinel.training.collector import CommitInfo
from codesentinel.training.models import DiffHunk, TrainingConfig, VulnCategory
from codesentinel.training.repository import SECURITY_CATEGORY_KEYWORDS
from codesentinel.utils.logger import logger

console = Console()

LANGUAGE_EXT_MAP: dict[str, str] = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".rs": "rust",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
}

SUPPORTED_EXTS = set(LANGUAGE_EXT_MAP.keys())


class DiffAnalyzer:
    """Analyzes git diffs to extract vulnerable code patterns and their fixes."""

    def __init__(self, config: TrainingConfig) -> None:
        self.config = config
        self.hunks: list[DiffHunk] = []

    def analyze_commit(self, commit: CommitInfo, repo_path: Optional[Path] = None) -> list[DiffHunk]:
        if repo_path and repo_path.exists():
            return self._analyze_from_local(commit, repo_path)
        return self._analyze_from_gh_patch(commit)

    def _analyze_from_local(self, commit: CommitInfo, repo_path: Path) -> list[DiffHunk]:
        hunks: list[DiffHunk] = []
        try:
            # Try diff with parent (for non-initial commits)
            result = subprocess.run(
                ["git", "diff", f"{commit.commit_hash}^!", f"{commit.commit_hash}",
                 "--unified=5"],
                cwd=repo_path, capture_output=True, timeout=30,
            )
            if result.returncode != 0 or not result.stdout.strip():
                # Fall back to git show for initial commit
                result = subprocess.run(
                    ["git", "show", commit.commit_hash, "--unified=5"],
                    cwd=repo_path, capture_output=True, timeout=30,
                )
            stdout = result.stdout.decode("utf-8", errors="replace")
            hunks = self._parse_diff(stdout)
        except Exception as e:
            logger.debug("Diff analysis failed for %s: %s", commit.commit_hash, e)
        return hunks

    def _analyze_from_gh_patch(self, commit: CommitInfo) -> list[DiffHunk]:
        import certifi
        import requests
        import urllib3
        urllib3.disable_warnings()
        patch_url = f"https://api.github.com/repos/{commit.repo}/commits/{commit.commit_hash}"
        headers = {"Accept": "application/vnd.github.v3.diff"}
        token = self.config.github_token or os.environ.get("GITHUB_TOKEN", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            s = requests.Session()
            s.headers.update(headers)
            s.verify = certifi.where()
            s.trust_env = False
            resp = s.get(patch_url, timeout=15)
            if resp.status_code == 200:
                return self._parse_diff(resp.text)
        except Exception as e:
            logger.debug("Patch fetch failed for %s: %s", commit.commit_hash, e)
        finally:
            try:
                s.close()
            except Exception:
                pass
        return []

    def _parse_diff(self, diff_text: str) -> list[DiffHunk]:
        hunks: list[DiffHunk] = []
        current_file = ""
        current_lang = ""
        hunk_old_start = 0
        hunk_new_start = 0
        old_lines: list[str] = []
        new_lines: list[str] = []
        context_before: list[str] = []
        context_after: list[str] = []
        in_hunk = False
        capturing_context_before = True

        for line in diff_text.split("\n"):
            if line.startswith("diff --git"):
                if in_hunk and (old_lines or new_lines):
                    hunk = self._build_hunk(
                        current_file, current_lang, old_lines, new_lines,
                        context_before, context_after, hunk_old_start, hunk_new_start,
                    )
                    if hunk:
                        hunks.append(hunk)
                current_file = self._extract_file_path(line)
                current_lang = LANGUAGE_EXT_MAP.get(
                    Path(current_file).suffix.lower(), "unknown"
                )
                old_lines, new_lines = [], []
                context_before, context_after = [], []
                in_hunk = False
                capturing_context_before = True

            elif line.startswith("@@"):
                if in_hunk and (old_lines or new_lines):
                    hunk = self._build_hunk(
                        current_file, current_lang, old_lines, new_lines,
                        context_before, context_after, hunk_old_start, hunk_new_start,
                    )
                    if hunk:
                        hunks.append(hunk)

                old_lines, new_lines = [], []
                context_before = context_after[-3:] if context_after else []
                context_after = []
                capturing_context_before = True

                hdr_match = re.match(r"@@ -(\d+),?\d* \+(\d+),?\d* @@", line)
                if hdr_match:
                    hunk_old_start = int(hdr_match.group(1))
                    hunk_new_start = int(hdr_match.group(2))
                in_hunk = True

            elif in_hunk:
                if line.startswith("---") or line.startswith("+++"):
                    continue
                if line.startswith("-"):
                    code = line[1:]
                    old_lines.append(code)
                elif line.startswith("+"):
                    code = line[1:]
                    capturing_context_before = False
                    new_lines.append(code)
                else:
                    code = line
                    if capturing_context_before:
                        context_before.append(code)
                    else:
                        context_after.append(code)

        if in_hunk and (old_lines or new_lines):
            hunk = self._build_hunk(
                current_file, current_lang, old_lines, new_lines,
                context_before, context_after, hunk_old_start, hunk_new_start,
            )
            if hunk:
                hunks.append(hunk)

        return hunks

    def _extract_file_path(self, diff_line: str) -> str:
        m = re.search(r"b/(.+)", diff_line)
        return m.group(1) if m else ""

    def _build_hunk(
        self, file_path: str, lang: str,
        old_lines: list[str], new_lines: list[str],
        context_before: list[str], context_after: list[str],
        old_start: int, new_start: int,
    ) -> Optional[DiffHunk]:
        if not old_lines or not new_lines:
            return None
        if not file_path or Path(file_path).suffix.lower() not in SUPPORTED_EXTS:
            return None

        cat = self._classify_hunk(old_lines + new_lines)
        return DiffHunk(
            file_path=file_path,
            language=lang,
            vulnerable_lines=old_lines,
            fixed_lines=new_lines,
            context_before=context_before[-5:],
            context_after=context_after[:5],
            start_line_old=old_start,
            start_line_new=new_start,
            category=cat,
            cwe=self._cwe_for_category(cat),
        )

    def _classify_hunk(self, lines: list[str]) -> VulnCategory:
        text = " ".join(lines).lower()
        best_cat = VulnCategory.OTHER
        best_score = 0

        for cat, keywords in SECURITY_CATEGORY_KEYWORDS.items():
            score = sum(1 for kw in keywords if kw in text)
            if score > best_score:
                best_score = score
                best_cat = VulnCategory(cat)

        return best_cat

    def _cwe_for_category(self, cat: VulnCategory) -> str:
        mapping = {
            VulnCategory.SQL_INJECTION: "CWE-89",
            VulnCategory.COMMAND_INJECTION: "CWE-78",
            VulnCategory.PATH_TRAVERSAL: "CWE-22",
            VulnCategory.XSS: "CWE-79",
            VulnCategory.SSRF: "CWE-918",
            VulnCategory.OPEN_REDIRECT: "CWE-601",
            VulnCategory.INSECURE_DESERIALIZATION: "CWE-502",
            VulnCategory.HARDCODED_SECRET: "CWE-798",
            VulnCategory.WEAK_CRYPTO: "CWE-327",
            VulnCategory.MISSING_AUTH: "CWE-306",
            VulnCategory.RCE: "CWE-94",
            VulnCategory.PROTOTYPE_POLLUTION: "CWE-1321",
        }
        return mapping.get(cat, "")
