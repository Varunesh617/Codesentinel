from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Optional

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger

SHANNON_URL = os.environ.get("SHANNON_URL", "http://[::1]:8080")
SHANNON_MODEL = os.environ.get("SHANNON_MODEL", "qwen/qwen3-32b")
SHANNON_TIMEOUT = int(os.environ.get("SHANNON_TIMEOUT", "120"))
SHANNON_ENABLED = os.environ.get("SHANNON_ENABLED", "1") == "1"


def _fetch_tree(path: Path, max_depth: int = 2) -> list[str]:
    lines: list[str] = []
    try:
        result = subprocess.run(
            ["cmd", "/c", f"tree /F /A {path}"],
            capture_output=True, text=True, timeout=15
        )
        tree_lines = result.stdout.splitlines()
        depth_limit = 0
        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build"}
        for line in tree_lines:
            if any(s in line for s in skip_dirs):
                continue
            indent = len(line) - len(line.lstrip())
            if indent // 4 > max_depth:
                continue
            if depth_limit > 150:
                lines.append("  ... (truncated)")
                break
            lines.append(line)
            depth_limit += 1
    except Exception:
        lines.append(f"  [tree command failed, using path: {path}]")
    return lines


def _read_key_files(path: Path, max_files: int = 25) -> dict[str, str]:
    key_files: dict[str, str] = {}
    skip_dirs = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", ".tox", ".eggs", "egg-info"})
    patterns = [
        "**/.env*", "**/settings*.py", "**/docker-compose*.yml",
        "**/docker-compose*.yaml", "**/*.env.*", "**/config/*.py",
        "**/configuration/*.py", "**/appsettings*.json",
        "**/application*.yml", "**/application*.yaml",
        "**/Dockerfile*", "**/next.config.*", "**/nuxt.config.*",
        "**/vue.config.*", "**/angular.json", "**/package.json",
        "**/requirements*.txt", "**/Pipfile*",
    ]
    size_limit = 30_000
    count = 0
    for pattern in patterns:
        for f in sorted(path.glob(pattern)):
            if count >= max_files:
                break
            if f.is_dir():
                continue
            parts = f.resolve().parts
            if any(s in parts for s in skip_dirs):
                continue
            if f.stat().st_size > size_limit:
                continue
            rel = f.relative_to(path)
            try:
                content = f.read_text(encoding="utf-8", errors="replace")
                if len(content) > 2000:
                    content = content[:2000] + "\n  ... (truncated)"
                key_files[str(rel)] = content
                count += 1
            except Exception:
                pass
    return key_files


CONFIG_PATTERNS: list[tuple[re.Pattern, str, Severity, Confidence, str]] = [
    # --- Django / Python-specific ---
    (re.compile(r"SECRET_KEY\s*=\s*['\"][^'\"]{3,}['\"]"), "Django SECRET_KEY in source code", Severity.CRITICAL, Confidence.CERTAIN, "Move SECRET_KEY to environment variables via os.environ.get()"),
    (re.compile(r"ALLOWED_HOSTS\s*=\s*\[\s*['\"][*]['\"]\s*\]"), "ALLOWED_HOSTS set to wildcard", Severity.HIGH, Confidence.CERTAIN, "Restrict ALLOWED_HOSTS to specific domains"),
    (re.compile(r"CORS_ORIGIN_ALLOW_ALL\s*=\s*True", re.IGNORECASE), "CORS allowing all origins", Severity.HIGH, Confidence.CERTAIN, "Restrict CORS to specific allowed origins"),
    (re.compile(r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True", re.IGNORECASE), "CORS allowing all origins", Severity.HIGH, Confidence.CERTAIN, "Restrict CORS to specific allowed origins"),
    (re.compile(r"CORS_ORIGIN_WHITELIST\s*=\s*\[\s*['\"][*]['\"]\s*\]"), "CORS whitelist set to wildcard", Severity.HIGH, Confidence.CERTAIN, "Restrict CORS whitelist to specific domains"),
    (re.compile(r"SESSION_COOKIE_SECURE\s*=\s*False", re.IGNORECASE), "Session cookie not marked secure", Severity.MEDIUM, Confidence.CERTAIN, "Set SESSION_COOKIE_SECURE=True in production"),
    (re.compile(r"SESSION_COOKIE_HTTPONLY\s*=\s*False", re.IGNORECASE), "Session cookie not httpOnly", Severity.MEDIUM, Confidence.CERTAIN, "Set SESSION_COOKIE_HTTPONLY=True"),
    (re.compile(r"CSRF_COOKIE_SECURE\s*=\s*False", re.IGNORECASE), "CSRF cookie not marked secure", Severity.MEDIUM, Confidence.CERTAIN, "Set CSRF_COOKIE_SECURE=True in production"),
    (re.compile(r"WSGI_APPLICATION|ASGI_APPLICATION"), "No security middleware check", Severity.INFO, Confidence.LOW, "Ensure SecurityMiddleware is enabled in production"),
    # --- Secrets (multi-language) ---
    (re.compile(r"^SECRET_KEY\s*=|^API_KEY\s*=|^API_SECRET\s*=", re.MULTILINE), "Secret/API key in .env checked into source", Severity.CRITICAL, Confidence.HIGH, "Add .env to .gitignore"),
    (re.compile(r"(?:JWT_SECRET|jwtSecret|JWT_SECRET_KEY|secret_key|APP_SECRET)\s*[:=]\s*['\"][^'\"]{8,}['\"]"), "JWT secret in source code", Severity.CRITICAL, Confidence.HIGH, "Move JWT secret to environment variables"),
    (re.compile(r"NEXTAUTH_SECRET|AUTH_SECRET|SESSION_SECRET"), "Auth secret in source code", Severity.CRITICAL, Confidence.HIGH, "Move auth secret to environment variables"),
    (re.compile(r"SENDGRID_API_KEY\s*=\s*['\"][^'\"]+['\"]"), "SendGrid API key in source code", Severity.CRITICAL, Confidence.CERTAIN, "Use environment variables for API keys"),
    (re.compile(r"TWILIO_[A-Z_]+\s*=\s*['\"][^'\"]+['\"]"), "Twilio credential in source code", Severity.CRITICAL, Confidence.CERTAIN, "Use environment variables for credentials"),
    (re.compile(r"STRIPE_[A-Z_]+\s*=\s*['\"][^'\"]+['\"]"), "Stripe secret in source code", Severity.CRITICAL, Confidence.CERTAIN, "Use environment variables for Stripe keys"),
    (re.compile(r"(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]"), "Hardcoded password", Severity.HIGH, Confidence.HIGH, "Use environment variables or secrets manager"),
    # --- Cross-language framework config ---
    (re.compile(r"DEBUG\s*=\s*True", re.IGNORECASE), "DEBUG mode enabled in production config", Severity.CRITICAL, Confidence.CERTAIN, "Set DEBUG=False in production and use environment-specific settings"),
    (re.compile(r"debug:\s*true", re.IGNORECASE), "Debug mode enabled (YAML config)", Severity.CRITICAL, Confidence.CERTAIN, "Set debug: false in production"),
    (re.compile(r"NODE_ENV\s*[:=]\s*['\"]development['\"]", re.IGNORECASE), "Node.js development mode in config", Severity.HIGH, Confidence.HIGH, "Set NODE_ENV=production in production"),
    (re.compile(r"(?:spring\.profiles\.active|SPRING_PROFILES_ACTIVE)\s*[:=]\s*['\"]dev['\"]", re.IGNORECASE), "Spring dev profile in production config", Severity.HIGH, Confidence.HIGH, "Use 'prod' profile in production"),
    (re.compile(r"(?:server\.ssl\.enabled|security\.require-ssl)\s*[:=]\s*false", re.IGNORECASE), "SSL disabled in config", Severity.HIGH, Confidence.HIGH, "Enable SSL in production"),
    (re.compile(r"ALLOWED_HOSTS\s*[:=]\s*\[\s*['\"][*]['\"]\s*\]"), "Wildcard allowed hosts", Severity.HIGH, Confidence.CERTAIN, "Restrict allowed hosts to specific domains"),
    (re.compile(r"(?:cors|cors_origin|CORS_ORIGIN)\s*[:=]\s*['\"][*]['\"]", re.IGNORECASE), "CORS wildcard origin", Severity.HIGH, Confidence.CERTAIN, "Restrict CORS to specific origins"),
    # --- Web security headers (cross-language) ---
    (re.compile(r"Content-Security-Policy", re.IGNORECASE), "CSP header present", Severity.INFO, Confidence.LOW, "Good - verify the policy is restrictive enough"),
    (re.compile(r"Strict-Transport-Security", re.IGNORECASE), "HSTS header present", Severity.INFO, Confidence.LOW, "Good - verify max-age is sufficient (>=31536000)"),
    (re.compile(r"X-Content-Type-Options", re.IGNORECASE), "X-Content-Type-Options header present", Severity.INFO, Confidence.LOW, "Good - verify it is set to 'nosniff'"),
    (re.compile(r"X-Frame-Options", re.IGNORECASE), "X-Frame-Options header present", Severity.INFO, Confidence.LOW, "Good - verify it is set to DENY or SAMEORIGIN"),
    (re.compile(r"SECURE_SSL_REDIRECT\s*=\s*True", re.IGNORECASE), "SSL redirect enabled", Severity.INFO, Confidence.LOW, "Good"),
    (re.compile(r"SECURE_HSTS_SECONDS\s*=\s*\d+", re.IGNORECASE), "HSTS configured", Severity.INFO, Confidence.LOW, "Good"),
    # --- Browser/JS-specific ---
    (re.compile(r"JWT.*(?:localStorage|sessionStorage)"), "JWT stored in browser storage (XSS risk)", Severity.HIGH, Confidence.HIGH, "Use httpOnly cookies instead of localStorage for JWT"),
    (re.compile(r"password_reset.*token.*(?:uid|url)"), "Password reset token in URL", Severity.MEDIUM, Confidence.MEDIUM, "Use signed tokens with expiration for password reset"),
    (re.compile(r"REGISTRATION.*(?:open|enabled|True)", re.IGNORECASE), "Open user registration enabled", Severity.MEDIUM, Confidence.MEDIUM, "Restrict registration or add email verification"),
]


class ShannonArchAnalyzer:
    languages: Optional[set[str]] = None

    def __init__(self, project_path: Path, use_shannon: bool = True) -> None:
        self.project_path = project_path
        self.use_shannon = use_shannon
        self.findings: list[Finding] = []

    def analyze(self, file_info: FileInfo) -> None:
        pass

    def run(self) -> list[Finding]:
        self.findings = []
        self._run_config_patrol()
        if self.use_shannon:
            self._run_shannon_analysis()
        return self.findings

    def _run_config_patrol(self) -> None:
        ext_whitelist = frozenset({".py", ".env", ".yml", ".yaml", ".json", ".toml", ".cfg", ".ini", ".conf", ".txt"})
        skip_dirs = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", ".tox", ".eggs", "egg-info"})

        for f in self.project_path.rglob("*"):
            if f.is_dir():
                continue
            parts = f.resolve().parts
            if any(s in parts for s in skip_dirs):
                continue
            ext = f.suffix.lower()
            if ext not in ext_whitelist:
                continue
            if f.stat().st_size > 200_000:
                continue
            try:
                content = f.read_text(encoding="utf-8", errors="replace")
                lines = content.splitlines()
            except Exception:
                continue
            rel = f.relative_to(self.project_path)
            for i, line in enumerate(lines, 1):
                for pattern, title, severity, confidence, fix in CONFIG_PATTERNS:
                    m = pattern.search(line)
                    if m:
                        # Skip SECRET_KEY/API_KEY patterns when value reads from env (not hardcoded)
                        if re.search(r"(?:getenv|environ|process\.env|System\.getenv|os\.Getenv|\$_?ENV)", line[m.end():]):
                            continue
                        # Skip SECRET_KEY patterns in .env files (purpose is to hold secrets)
                        if '.env' in str(rel) and 'SECRET_KEY' in title:
                            continue
                        # Skip SECRET_KEY/API_KEY with django-insecure- development placeholder
                        if re.search(r"['\"]django-insecure-", line):
                            continue
                        # Skip DEBUG=True when indented (inside conditional/development guard)
                        if 'DEBUG' in title and line.startswith((" ", "\t")):
                            continue
                        self.findings.append(Finding(
                            title=title,
                            severity=severity,
                            confidence=confidence,
                            file=str(rel),
                            line=i,
                            description=m.group()[:200],
                            evidence=line.strip()[:200],
                            fix=fix,
                            category=Category.SECURITY,
                        ))
                        break

    def _run_shannon_analysis(self) -> None:
        if not SHANNON_ENABLED:
            logger.debug("Shannon arch analysis disabled via SHANNON_ENABLED=0")
            return
        tree_lines = _fetch_tree(self.project_path, max_depth=2)
        key_files = _read_key_files(self.project_path, max_files=15)

        prompt = self._build_prompt(tree_lines, key_files)
        if len(prompt) < 50:
            return

        response_text = self._call_shannon(prompt)
        if response_text:
            self._parse_shannon_response(response_text)
        elif len(key_files) > 5:
            logger.info("Retrying Shannon with fewer config files...")
            key_files = dict(list(key_files.items())[:5])
            prompt = self._build_prompt(tree_lines, key_files)
            response_text = self._call_shannon(prompt)
            if response_text:
                self._parse_shannon_response(response_text)

    def _build_prompt(self, tree_lines: list[str], key_files: dict[str, str]) -> str:
        header = (
            "You are a senior application security architect. "
            "Analyze this project for architectural and configuration vulnerabilities.\n"
            "Focus on: hardcoded secrets, misconfigurations, missing security headers, "
            "insecure defaults (DEBUG=True, wildcard hosts), JWT in localStorage, "
            "open registration, missing CSRF/CORS restrictions, and other architectural weaknesses.\n\n"
            "Project structure:\n"
        )
        tree = "\n".join(tree_lines)

        configs = "\n\nKey configuration files:\n"
        for rel, content in key_files.items():
            configs += f"\n--- {rel} ---\n{content}\n"

        footer = (
            "\n\nRespond with a JSON array of findings. Each finding is an object with:\n"
            "- title (string, short)\n"
            "- severity (critical/high/medium/low/info)\n"
            "- file (relative path)\n"
            "- line (int, approximate)\n"
            "- description (string, 1-2 sentences)\n"
            "- fix (string, actionable recommendation)\n"
            "If no issues found, respond with empty array [].\n"
            "Do NOT include code fences - raw JSON only."
        )

        prompt = header + tree + configs + footer
        if len(prompt) > 12000:
            prompt = prompt[:11500] + "\n  ... (truncated)\n" + footer
        return prompt

    def _call_shannon(self, prompt: str) -> Optional[str]:
        import requests
        url = f"{SHANNON_URL.rstrip('/')}/v1/completions"
        payload = {
            "model": SHANNON_MODEL,
            "messages": [
                {"role": "system", "content": "You are a security architect. Respond ONLY with the JSON array, no thinking blocks or explanation."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
            "max_tokens": 1024,
        }
        logger.info("Calling Shannon arch analyzer via /v1/completions")
        try:
            resp = requests.post(url, json=payload, timeout=SHANNON_TIMEOUT)
            resp.raise_for_status()
            data = resp.json()
            content = data.get("output_text", "")
            if not content:
                content = data.get("choices", [{}])[0].get("text", "")
            # Strip <think> blocks from Qwen models
            if "<think>" in content:
                content = content.split("</think>")[-1].strip()
            return content.strip()
        except Exception as e:
            logger.warning("Shannon arch analysis failed: %s", e)
            return None

    def _parse_shannon_response(self, text: str) -> None:
        text = text.strip()
        if text.startswith("```json"):
            text = text[7:]
        if text.startswith("```"):
            text = text[3:]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()

        try:
            items = json.loads(text)
            if not isinstance(items, list):
                raise ValueError("expected a list")
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning("Failed to parse Shannon response as JSON: %s", e)
            logger.debug("Raw response: %s", text[:500])
            return

        sev_map = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
            "informational": Severity.INFO,
        }

        # Cache file → line count for validation
        _line_count_cache: dict[str, int] = {}

        def _get_line_count(rel_path: str) -> int:
            cached = _line_count_cache.get(rel_path)
            if cached is not None:
                return cached
            try:
                full = (self.project_path / rel_path).resolve()
                if full.exists() and full.is_file():
                    with full.open(encoding="utf-8", errors="ignore") as f:
                        count = sum(1 for _ in f)
                    _line_count_cache[rel_path] = count
                    return count
            except Exception:
                pass
            _line_count_cache[rel_path] = 0
            return 0

        for item in items:
            if not isinstance(item, dict):
                continue
            title = item.get("title", "")
            if not title:
                continue
            severity = sev_map.get(item.get("severity", "").lower(), Severity.MEDIUM)
            file = item.get("file", "")
            line = int(item.get("line", 0)) if item.get("line") else 0
            description = item.get("description", "")
            fix = item.get("fix", "")

            # Validate file path
            if not file or not _get_line_count(file):
                logger.debug("Shannon: skipping finding with invalid/missing file '%s'", file)
                continue

            # Validate line number
            total = _get_line_count(file)
            if line < 1 or line > total:
                logger.debug("Shannon: skipping finding '%s' — line %d out of range [1-%d]", title, line, total)
                continue

            self.findings.append(Finding(
                title=title,
                severity=severity,
                confidence=Confidence.HIGH,
                file=file,
                line=line,
                description=description,
                evidence="",
                fix=fix,
                category=Category.SECURITY,
            ))
