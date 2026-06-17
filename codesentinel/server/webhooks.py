from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Optional

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse

from codesentinel.server.tasks import TaskManager
from codesentinel.utils.logger import logger


def verify_github_signature(payload: bytes, signature_header: str, secret: str) -> bool:
    if not signature_header:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def verify_gitlab_token(token_header: Optional[str], secret: str) -> bool:
    if not token_header:
        return False
    return hmac.compare_digest(token_header, secret)


async def handle_github_webhook(request: Request, task_manager: TaskManager, project_root: Path) -> dict[str, Any]:
    secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "")
    if secret:
        signature = request.headers.get("x-hub-signature-256", "")
        payload = await request.body()
        if not verify_github_signature(payload, signature, secret):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid signature")

    event = request.headers.get("x-github-event", "push")
    body = await request.json()

    if event == "push":
        branch = body.get("ref", "").replace("refs/heads/", "")
        repo_name = body.get("repository", {}).get("full_name", "unknown")
        logger.info("GitHub webhook: push to %s on %s", repo_name, branch)

        task_id = task_manager.create_task(debug=False, use_osv=True)
        task_manager.start_task(task_id, project_root)
        return {"status": "started", "task_id": task_id, "event": event, "repo": repo_name, "branch": branch}

    if event == "pull_request":
        action = body.get("action", "")
        if action not in ("opened", "synchronize"):
            logger.info("GitHub webhook: ignored PR action %s", action)
            return {"status": "ignored", "event": event, "action": action}

        repo_name = body.get("repository", {}).get("full_name", "unknown")
        pr_number = body.get("pull_request", {}).get("number", 0)
        logger.info("GitHub webhook: PR #%d %s on %s", pr_number, action, repo_name)

        task_id = task_manager.create_task(
            debug=False, use_osv=True,
            pr_info={
                "platform": "github",
                "repo": repo_name,
                "pr_number": pr_number,
                "token": os.environ.get("GITHUB_TOKEN", ""),
            },
        )
        task_manager.start_task(task_id, project_root)
        return {"status": "started", "task_id": task_id, "event": event, "pr": pr_number, "repo": repo_name}

    logger.info("GitHub webhook: ignored event %s", event)
    return {"status": "ignored", "event": event}


async def handle_gitlab_webhook(request: Request, task_manager: TaskManager, project_root: Path) -> dict[str, Any]:
    secret = os.environ.get("GITLAB_WEBHOOK_SECRET", "")
    if secret:
        token = request.headers.get("x-gitlab-token")
        if not verify_gitlab_token(token, secret):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    body = await request.json()
    event = request.headers.get("x-gitlab-event", "Push Hook")

    if event == "Push Hook":
        branch = body.get("ref", "").replace("refs/heads/", "")
        repo_name = body.get("project", {}).get("path_with_namespace", "unknown")
        logger.info("GitLab webhook: push to %s on %s", repo_name, branch)

        task_id = task_manager.create_task(debug=False, use_osv=True)
        task_manager.start_task(task_id, project_root)
        return {"status": "started", "task_id": task_id, "event": event, "repo": repo_name, "branch": branch}

    if event == "Merge Request Hook":
        action = body.get("object_attributes", {}).get("action", "")
        if action not in ("open", "update"):
            logger.info("GitLab webhook: ignored MR action %s", action)
            return {"status": "ignored", "event": event, "action": action}

        project_id = str(body.get("project", {}).get("id", ""))
        mr_iid = body.get("object_attributes", {}).get("iid", 0)
        repo_name = body.get("project", {}).get("path_with_namespace", "unknown")
        logger.info("GitLab webhook: MR !%d %s on %s", mr_iid, action, repo_name)

        task_id = task_manager.create_task(
            debug=False, use_osv=True,
            pr_info={
                "platform": "gitlab",
                "project_id": project_id,
                "mr_iid": mr_iid,
                "token": os.environ.get("GITLAB_TOKEN", ""),
            },
        )
        task_manager.start_task(task_id, project_root)
        return {"status": "started", "task_id": task_id, "event": event, "mr": mr_iid, "repo": repo_name}

    logger.info("GitLab webhook: ignored event %s", event)
    return {"status": "ignored", "event": event}
