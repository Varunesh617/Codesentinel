from __future__ import annotations

import os
from typing import Optional

from codesentinel.utils.logger import logger


def post_pr_comment(
    token: str = "",
    repo: str = "",
    pr_number: int = 0,
    markdown: str = "",
) -> bool:
    if not token:
        token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        logger.error("GitHub token required")
        return False
    if not repo:
        repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        logger.error("GitHub repo required")
        return False
    if not pr_number or not markdown:
        return False

    try:
        import requests
    except ImportError:
        logger.error("requests library required")
        return False

    url = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/vnd.github+json",
    }
    payload = {"body": markdown}

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=15)
        if resp.status_code in (200, 201):
            logger.info("PR comment posted to %s#%d", repo, pr_number)
            return True
        logger.error("GitHub API error %d: %s", resp.status_code, resp.text[:300])
        return False
    except Exception as e:
        logger.error("GitHub API request failed: %s", e)
        return False


def build_pr_comment(
    total_findings: int,
    summary_by_severity: dict[str, int],
    top_findings: list[dict],
    report_url: str = "",
) -> str:
    lines = ["### CodeSentinel Scan Results\n"]

    lines.append(f"**{total_findings} findings** detected\n")

    if summary_by_severity.get("critical"):
        lines.append(f"- :red_circle: Critical: {summary_by_severity['critical']}")
    if summary_by_severity.get("high"):
        lines.append(f"- :orange_circle: High: {summary_by_severity['high']}")
    if summary_by_severity.get("medium"):
        lines.append(f"- :yellow_circle: Medium: {summary_by_severity['medium']}")
    if summary_by_severity.get("low"):
        lines.append(f"- :green_circle: Low: {summary_by_severity['low']}")
    lines.append("")

    if top_findings:
        lines.append("| Severity | Title | File | Line |")
        lines.append("|----------|-------|------|------|")
        for f in top_findings[:10]:
            lines.append(
                f"| {f.get('severity', '').upper()} | {f.get('title', '')} | "
                f"{f.get('file', '')} | {f.get('line', '-')} |"
            )
        lines.append("")

    if report_url:
        lines.append(f"[Full report]({report_url})")

    return "\n".join(lines)
