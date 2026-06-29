# Copyright (c) 2025 CodeSentinel Contributors
# SPDX-License-Identifier: MIT

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class VulnCategory(str, Enum):
    SQL_INJECTION = "sql_injection"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    XSS = "xss"
    SSRF = "ssrf"
    OPEN_REDIRECT = "open_redirect"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    MISSING_AUTH = "missing_auth"
    RCE = "rce"
    PROTOTYPE_POLLUTION = "prototype_pollution"
    RECOMMENDATION = "recommendation"
    CODE_QUALITY = "code_quality"
    DEPENDENCY = "dependency"
    OTHER = "other"


class CommitInfo(BaseModel):
    repo: str
    commit_hash: str
    author: str
    date: datetime
    message: str
    files_changed: list[str] = Field(default_factory=list)


class DiffHunk(BaseModel):
    file_path: str
    language: str
    vulnerable_lines: list[str] = Field(default_factory=list)
    fixed_lines: list[str] = Field(default_factory=list)
    context_before: list[str] = Field(default_factory=list)
    context_after: list[str] = Field(default_factory=list)
    start_line_old: int = 0
    start_line_new: int = 0
    category: VulnCategory = VulnCategory.OTHER
    cwe: str = ""


class MinedPattern(BaseModel):
    category: VulnCategory
    cwe: str
    language: str
    regex_pattern: str
    description: str
    severity: str = "high"
    confidence: str = "medium"
    fix_template: str = ""
    source_count: int = 1
    source_examples: list[dict] = Field(default_factory=list)
    match_rate: float = 0.0
    false_positive_rate: float = 0.0


class TrainedDetector(BaseModel):
    class_name: str
    category: VulnCategory
    cwe: str
    severity: str
    languages: list[str] = Field(default_factory=list)
    patterns: list[str] = Field(default_factory=list)
    description: str
    fix_advice: str
    code_output: str = ""
    source_commits: list[str] = Field(default_factory=list)


class TrainingConfig(BaseModel):
    max_repos: int = 100
    max_commits_per_repo: int = 50
    output_dir: str = "training_output"
    min_pattern_occurrences: int = 2
    github_token: str = ""
    include_benchmark: bool = True
    languages: list[str] = Field(default_factory=lambda: ["python", "javascript", "typescript", "go", "java"])
    resume: bool = False
    checkpoint_file: str = ".training_checkpoint.json"
    concurrent_repos: int = 5
    batch_size: int = 10
    enable_progress: bool = True
    save_intermediate: bool = True
    max_file_size_mb: int = 10
