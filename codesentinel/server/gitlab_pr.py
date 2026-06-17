from __future__ import annotations

import os
from typing import Optional

from codesentinel.utils.logger import logger


def post_mr_note(
    token: str = "",
    project_id: str = "",
    mr_iid: int = 0,
    markdown: str = "",
) -> bool:
    if not token:
        token = os.environ.get("GITLAB_TOKEN", "")
    if not token:
        logger.error("GitLab token required")
        return False
    if not project_id or not mr_iid or not markdown:
        return False

    try:
        import requests
    except ImportError:
        logger.error("requests library required")
        return False

    url = f"https://gitlab.com/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"
    headers = {"PRIVATE-TOKEN": token}
    payload = {"body": markdown}

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=15)
        if resp.status_code in (200, 201):
            logger.info("MR note posted to project %s !%d", project_id, mr_iid)
            return True
        logger.error("GitLab API error %d: %s", resp.status_code, resp.text[:300])
        return False
    except Exception as e:
        logger.error("GitLab API request failed: %s", e)
        return False
