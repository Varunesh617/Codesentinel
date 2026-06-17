from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from codesentinel.models.config import Config, ScanConfig
from codesentinel.models.report import Report
from codesentinel.scanners.scanner import Scanner
from codesentinel.reporters.json_reporter import JSONReporter


@dataclass
class ScanTask:
    task_id: str
    status: str = "pending"  # pending, running, completed, failed
    progress: str = ""
    result: Optional[Report] = None
    error: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    debug: bool = False
    use_osv: bool = False
    pr_info: Optional[dict] = None


class TaskManager:
    _lock: threading.Lock
    _tasks: dict[str, ScanTask]

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tasks = {}

    def create_task(self, debug: bool = False, use_osv: bool = False, pr_info: Optional[dict] = None) -> str:
        task_id = uuid.uuid4().hex[:12]
        task = ScanTask(task_id=task_id, debug=debug, use_osv=use_osv, pr_info=pr_info)
        with self._lock:
            self._tasks[task_id] = task
            self._prune_locked()
        return task_id

    def start_task(self, task_id: str, project_root: Path) -> None:
        task = self._get_task(task_id)
        if task is None:
            return
        thread = threading.Thread(
            target=self._run_scan,
            args=(task_id, project_root),
            daemon=True,
        )
        thread.start()

    def _run_scan(self, task_id: str, project_root: Path) -> None:
        task = self._get_task(task_id)
        if task is None:
            return
        try:
            task.status = "running"
            task.progress = "Starting scan..."
            config = ScanConfig(path=project_root, debug=task.debug)
            app_config = Config.load()
            scanner = Scanner(config, app_config)
            task.progress = "Analyzing repository..."
            report = scanner.scan()
            task.result = report
            task.progress = "Scan complete"
            task.status = "completed"

            if task.pr_info:
                self._post_pr_comment(task)
        except Exception as e:
            task.status = "failed"
            task.error = str(e)
            task.progress = ""

    def _post_pr_comment(self, task) -> None:
        if not task.result:
            return
        report = task.result
        summary = report.summary.severity_distribution
        dist = {"critical": summary.critical, "high": summary.high, "medium": summary.medium, "low": summary.low, "informational": summary.informational}
        top = []
        for f in sorted(report.findings, key=lambda x: x.severity_score, reverse=True)[:10]:
            top.append({"severity": f.severity.value, "title": f.title, "file": f.file, "line": f.line})

        pi = task.pr_info
        platform = pi.get("platform", "github")

        if platform == "github":
            from codesentinel.server.github_pr import build_pr_comment, post_pr_comment
            markdown = build_pr_comment(len(report.findings), dist, top)
            post_pr_comment(
                token=pi.get("token", ""),
                repo=pi.get("repo", ""),
                pr_number=pi.get("pr_number", 0),
                markdown=markdown,
            )
        elif platform == "gitlab":
            from codesentinel.server.gitlab_pr import post_mr_note
            mark_lines = [f"**CodeSentinel Scan: {len(report.findings)} findings**"]
            for f in report.findings[:10]:
                mark_lines.append(f"- {f.severity.value.upper()} {f.title} at {f.file}:{f.line}")
            post_mr_note(
                token=pi.get("token", ""),
                project_id=pi.get("project_id", ""),
                mr_iid=pi.get("mr_iid", 0),
                markdown="\n".join(mark_lines),
            )

    def _run_sync_scan(self, task_id: str, project_root: Path) -> Report:
        self._run_scan(task_id, project_root)
        task = self._get_task(task_id)
        if task is None or task.result is None:
            msg = "Scan failed"
            if task and task.error:
                msg = task.error
            raise RuntimeError(msg)
        return task.result

    def get_task(self, task_id: str) -> Optional[ScanTask]:
        with self._lock:
            return self._tasks.get(task_id)

    def _get_task(self, task_id: str) -> Optional[ScanTask]:
        return self._tasks.get(task_id)

    def latest_task(self) -> Optional[ScanTask]:
        with self._lock:
            if not self._tasks:
                return None
            return max(self._tasks.values(), key=lambda t: t.created_at)

    def latest_completed(self) -> Optional[ScanTask]:
        with self._lock:
            completed = [t for t in self._tasks.values() if t.status == "completed"]
            if not completed:
                return None
            return max(completed, key=lambda t: t.created_at)

    def _prune_locked(self) -> None:
        now = time.time()
        stale_ids = [
            tid
            for tid, t in self._tasks.items()
            if t.status in ("completed", "failed") and now - t.created_at > 3600
        ]
        for tid in stale_ids:
            del self._tasks[tid]
