from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Optional

from codesentinel.utils.logger import logger


def is_git_repo(repo_path: Path) -> bool:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--git-dir"],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return result.returncode == 0
    except FileNotFoundError:
        logger.debug("git not found on system path")
        return False
    except Exception as e:
        logger.debug("git check error: %s", e)
        return False


def get_changed_files(repo_path: Path, branch: str = "HEAD") -> list[str]:
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", branch],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            logger.warning("git diff failed (returned %d)", result.returncode)
            return []
        return [str(Path(f.strip())) for f in result.stdout.splitlines() if f.strip()]
    except FileNotFoundError:
        logger.warning("git not found on system path")
        return []
    except subprocess.TimeoutExpired:
        logger.warning("git diff timed out")
        return []
    except Exception as e:
        logger.debug("git diff error: %s", e)
        return []


def get_changed_lines(repo_path: Path, file_path: str, branch: str = "HEAD") -> set[int]:
    try:
        result = subprocess.run(
            ["git", "diff", "-U0", branch, "--", file_path],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            return set()
    except Exception:
        return set()

    lines: set[int] = set()
    hunk_header = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

    for line in result.stdout.splitlines():
        m = hunk_header.match(line)
        if m:
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) else 1
            for i in range(count):
                lines.add(start + i)

    return lines
