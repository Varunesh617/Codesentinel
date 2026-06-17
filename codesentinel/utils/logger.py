from __future__ import annotations

import logging
import re
import sys
from pathlib import Path
from typing import Optional


class RedactionFilter(logging.Filter):
    _PATTERNS: list[re.Pattern] = [
        re.compile(r"(?i)(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"),
        re.compile(r"(?i)(?:sk-[A-Za-z0-9]{20,})"),
        re.compile(r"(?i)(?:api[-_]?key|apikey|secret[-_]?key|access[-_]?key)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}"),
        re.compile(r"(?i)(?:token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-.]{8,}"),
        re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"]?[A-Za-z0-9_\-!@#$%^&*()]{8,}"),
        re.compile(r"(?i)(?:authorization:\s*)(?:bearer\s+)?[A-Za-z0-9_\-.]{20,}"),
        re.compile(r"(?i)(?:x-?(?:api|auth)-?key)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}"),
    ]
    _REDACTED = "[REDACTED]"

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            for pattern in self._PATTERNS:
                record.msg = pattern.sub(self._REDACTED, record.msg)
        if record.args:
            args = []
            for arg in record.args:
                if isinstance(arg, str):
                    for pattern in self._PATTERNS:
                        arg = pattern.sub(self._REDACTED, arg)
                args.append(arg)
            record.args = tuple(args)
        return True


class CodeSentinelLogger:
    _instance: Optional[logging.Logger] = None

    @classmethod
    def get(cls, name: str = "codesentinel") -> logging.Logger:
        if cls._instance is None:
            cls._instance = setup_logging(name)
        return cls._instance


def setup_logging(
    name: str = "codesentinel",
    level: int = logging.INFO,
    log_file: Optional[Path] = None,
) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(level)

    if logger.handlers:
        return logger

    logger.addFilter(RedactionFilter())

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    logger.addHandler(handler)

    if log_file:
        file_handler = logging.FileHandler(str(log_file), encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


logger = CodeSentinelLogger.get()
