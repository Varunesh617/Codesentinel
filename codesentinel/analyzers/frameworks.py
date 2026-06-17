from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Callable, Optional

from codesentinel.models.finding import Finding
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger


class SuppressionRule:
    """A rule that suppresses findings matching a detector title when a condition holds."""

    def __init__(
        self,
        detector_title: str,
        condition: Callable[[Finding, FileInfo, Path], bool],
        reason: str,
    ) -> None:
        self.detector_title = detector_title
        self.condition = condition
        self.reason = reason

    def should_suppress(self, finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
        if finding.title == self.detector_title:
            return self.condition(finding, file_info, project_root)
        return False


class FrameworkProfile:
    """A named collection of suppression rules for a project framework."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.rules: list[SuppressionRule] = []

    def add_rule(
        self,
        detector_title: str,
        condition: Callable[[Finding, FileInfo, Path], bool],
        reason: str,
    ) -> FrameworkProfile:
        self.rules.append(SuppressionRule(detector_title, condition, reason))
        return self


class FrameworkManager:
    """Orchestrates framework detection and applies suppression rules to findings."""

    def __init__(
        self,
        project_root: Path,
        frameworks: list[str],
        profiles_dir: Optional[Path] = None,
    ) -> None:
        self.project_root = project_root
        self.frameworks = frameworks
        self.active_profiles: list[FrameworkProfile] = []
        for fw in frameworks:
            profile = BUILTIN_PROFILES.get(fw)
            if profile:
                self.active_profiles.append(profile)
                logger.debug("Active framework profile: %s", fw)
        self._load_custom_profiles(profiles_dir)

    def _load_custom_profiles(self, profiles_dir: Optional[Path] = None) -> None:
        """Load user-trained suppression profiles from disk."""
        if profiles_dir is None:
            profiles_dir = Path.home() / ".config" / "codesentinel" / "profiles"
        if not profiles_dir.exists():
            return

        candidates: list[Path] = []

        name_path = profiles_dir / f"{self.project_root.name}.json"
        if name_path.exists():
            candidates.append(name_path)

        for fw in self.frameworks:
            fw_path = profiles_dir / f"{fw}.json"
            if fw_path.exists() and fw_path not in candidates:
                candidates.append(fw_path)

        for profile_path in candidates:
            try:
                data = json.loads(profile_path.read_text(encoding="utf-8"))
                profile = FrameworkProfile(data.get("name", profile_path.stem))
                for rule_data in data.get("suppressions", []):
                    condition = _make_custom_condition(rule_data)
                    profile.add_rule(
                        rule_data["detector_title"],
                        condition,
                        rule_data.get("reason", "Custom suppression rule"),
                    )
                self.active_profiles.append(profile)
                logger.debug("Loaded custom profile: %s", profile_path.name)
            except Exception as e:
                logger.debug("Failed to load profile %s: %s", profile_path.name, e)

    def suppress(self, findings: list[Finding], file_info: FileInfo) -> list[Finding]:
        """Apply all active rules to findings for a single file."""
        if not self.active_profiles:
            return findings
        result: list[Finding] = []
        for finding in findings:
            suppressed = False
            for profile in self.active_profiles:
                for rule in profile.rules:
                    if rule.should_suppress(finding, file_info, self.project_root):
                        logger.debug(
                            "Suppressed %s at %s:%d — %s",
                            finding.title, file_info.rel_path, finding.line, rule.reason,
                        )
                        suppressed = True
                        break
                if suppressed:
                    break
            if not suppressed:
                result.append(finding)
        return result


# =============================================================================
# Condition functions for built-in profiles
# =============================================================================

# ---- Django: global REST_FRAMEWORK auth detection ----

@lru_cache(maxsize=None)
def _scan_for_django_auth(root: Path) -> bool:
    """Recursively scan project root for settings with REST_FRAMEWORK global auth."""
    skip_dirs = {"venv", ".venv", "node_modules", ".git", "__pycache__", "migrations", ".tox", "env", ".env"}
    candidates: list[Path] = []
    try:
        for level in range(6):
            glob_pattern = "*/" * level + "settings.py"
            candidates.extend(root.glob(glob_pattern))
            if level <= 4:
                glob_pkg = "*/" * level + "settings/__init__.py"
                candidates.extend(root.glob(glob_pkg))
    except PermissionError:
        pass

    for candidate in candidates:
        parts = candidate.relative_to(root).parts
        if any(skip in parts for skip in skip_dirs):
            continue
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
            if "REST_FRAMEWORK" in text and "DEFAULT_AUTHENTICATION_CLASSES" in text:
                return True
        except Exception:
            pass
    return False


@lru_cache(maxsize=256)
def _settings_file_has_auth(path: Path) -> bool:
    """Check a single settings file for DRF global auth config."""
    if path.exists():
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            return "REST_FRAMEWORK" in text and "DEFAULT_AUTHENTICATION_CLASSES" in text
        except Exception:
            pass
    return False


@lru_cache(maxsize=256)
def _check_settings_in(directory: Path) -> bool:
    """Check if a directory has settings.py or settings/__init__.py with DRF auth."""
    return (
        _settings_file_has_auth(directory / "settings.py")
        or _settings_file_has_auth(directory / "settings/__init__.py")
    )


def _has_global_django_auth(file_path: Path) -> bool:
    """Check if any Django settings file in the project has REST_FRAMEWORK global auth."""
    home = Path.home()
    for depth, parent in enumerate(file_path.parents):
        if parent == home:
            continue
        if (parent / "manage.py").exists() or (parent / ".git").exists():
            return _scan_for_django_auth(parent)
        if depth < 3 and _check_settings_in(parent):
            return True
        if depth == 0 and parent.parent and parent.parent != parent:
            for sibling in parent.parent.iterdir():
                if sibling.is_dir() and sibling != parent and not sibling.name.startswith("."):
                    if _check_settings_in(sibling):
                        return True
        if parent.parent == parent:
            return False
    return False


def _django_missing_auth_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    """Suppress MissingAuth when Django REST Framework global auth is configured."""
    return _has_global_django_auth(file_info.path)


# ---- Flask: @login_required decorator in same file ----

def _flask_login_required_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    """Check if the current file has @login_required decorator on a route."""
    try:
        text = file_info.path.read_text(encoding="utf-8", errors="replace")
        return "@login_required" in text
    except Exception:
        return False


# ---- Express: auth middleware detected in project ----

def _express_auth_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    """Check if Express project has auth middleware in any JS/TS entry file."""
    patterns = [
        re.compile(r"app\.use\(.*auth", re.IGNORECASE),
        re.compile(r"passport\.", re.IGNORECASE),
        re.compile(r"express-session", re.IGNORECASE),
        re.compile(r"jwt\s*=\s*require", re.IGNORECASE),
    ]
    try:
        for f in project_root.rglob("*.js"):
            if "node_modules" in f.parts:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")[:20000]
            for pat in patterns:
                if pat.search(text):
                    return True
        return False
    except Exception:
        return False




# ---- FastAPI: Depends() auth dependency in same file ----

def _fastapi_auth_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    try:
        text = file_info.path.read_text(encoding="utf-8", errors="replace")
        return bool(re.search(
            r"Depends\(\s*(get_current_user|get_current_active_user|"
            r"get_current_|verify_token|get_user|auth\.|deps\.|security\.)",
            text,
        ))
    except Exception:
        return False


# ---- Nest.js: @UseGuards decorator or global guard in main.ts ----

@lru_cache(maxsize=1)
def _nestjs_has_global_guard(project_root: Path) -> bool:
    try:
        for f in project_root.rglob("main.ts"):
            if "node_modules" in f.parts:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")[:20000]
            if "useGlobalGuards" in text:
                return True
        return False
    except Exception:
        return False


def _nestjs_auth_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    try:
        text = file_info.path.read_text(encoding="utf-8", errors="replace")
        if "@UseGuards(" in text:
            return True
        if re.search(r"extends\s+(AuthGuard|JwtAuthGuard)", text):
            return True
    except Exception:
        pass
    return _nestjs_has_global_guard(project_root)


# ---- Rails: before_action :authenticate_user! in controller ----

def _rails_auth_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    try:
        text = file_info.path.read_text(encoding="utf-8", errors="replace")
        return bool(re.search(
            r"before_action\s*:\s*(authenticate_user|authenticate|"
            r"require_login|authorize|authorize_user)",
            text,
        ))
    except Exception:
        return False


# ---- Spring: @EnableWebSecurity or SecurityFilterChain bean ----

@lru_cache(maxsize=1)
def _spring_has_security(project_root: Path) -> bool:
    try:
        for f in project_root.rglob("*.java"):
            if any(skip in f.parts for skip in {".git", "node_modules", "target", "build"}):
                continue
            text = f.read_text(encoding="utf-8", errors="replace")[:20000]
            if "@EnableWebSecurity" in text or "SecurityFilterChain" in text:
                return True
        return False
    except Exception:
        return False


def _spring_auth_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    return _spring_has_security(project_root)


# ---- Go (Gin / Echo / Fiber): auth middleware in project ----

@lru_cache(maxsize=1)
def _go_has_auth_middleware(project_root: Path) -> bool:
    patterns = [
        re.compile(r"(r|router|e|mux)\.Use\(.*(auth|jwt|token|bearer)", re.IGNORECASE),
        re.compile(r"gin\.BasicAuth\(\)"),
        re.compile(r"jwt\.", re.IGNORECASE),
        re.compile(r"middleware\.(Auth|Jwt|Token)", re.IGNORECASE),
        re.compile(r"AuthMiddleware", re.IGNORECASE),
    ]
    try:
        for f in project_root.rglob("*.go"):
            if any(skip in f.parts for skip in {".git", "vendor"}):
                continue
            text = f.read_text(encoding="utf-8", errors="replace")[:20000]
            for pat in patterns:
                if pat.search(text):
                    return True
        return False
    except Exception:
        return False


def _go_auth_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    return _go_has_auth_middleware(project_root)


# ---- Rust (Actix / Rocket): auth guard / middleware in project ----

@lru_cache(maxsize=1)
def _rust_has_auth(project_root: Path) -> bool:
    patterns = [
        re.compile(r"HttpAuthentication::(?:bearer|basic)", re.IGNORECASE),
        re.compile(r"impl\s+FromRequest\s+for", re.IGNORECASE),
        re.compile(r"(?:AuthenticationExt|AuthenticationGuard|AuthenticationMiddleware)", re.IGNORECASE),
        re.compile(r"impl\s+\w+\s+Guard", re.IGNORECASE),
    ]
    try:
        for f in project_root.rglob("*.rs"):
            if any(skip in f.parts for skip in {".git", "target"}):
                continue
            text = f.read_text(encoding="utf-8", errors="replace")[:20000]
            for pat in patterns:
                if pat.search(text):
                    return True
        return False
    except Exception:
        return False


def _rust_auth_condition(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
    return _rust_has_auth(project_root)


def _make_custom_condition(rule_data: dict) -> Callable[[Finding, FileInfo, Path], bool]:
    """Create a condition function from a JSON profile rule."""
    file_pattern = rule_data.get("file_pattern", "")

    if file_pattern:
        regex = re.compile(fnmatch_translate(file_pattern), re.IGNORECASE)
        def _check(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
            return bool(regex.search(file_info.rel_path))
        return _check

    def _always(finding: Finding, file_info: FileInfo, project_root: Path) -> bool:
        return True
    return _always


def fnmatch_translate(pattern: str) -> str:
    """Convert a glob pattern to a regex pattern."""
    parts = pattern.split("/")
    regex_parts: list[str] = []
    for i, part in enumerate(parts):
        if part == "**":
            regex_parts.append(".*")
        else:
            escaped = re.escape(part).replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
            regex_parts.append(escaped)
    return "^" + "/".join(regex_parts) + "$"


# =============================================================================
# Built-in profiles
# =============================================================================

django_profile = FrameworkProfile("django")
django_profile.add_rule(
    "Missing Authentication Check",
    _django_missing_auth_condition,
    "Django REST Framework global auth (REST_FRAMEWORK with DEFAULT_AUTHENTICATION_CLASSES) configured",
)

flask_profile = FrameworkProfile("flask")
flask_profile.add_rule(
    "Missing Authentication Check",
    _flask_login_required_condition,
    "Flask @login_required decorator found on route",
)

express_profile = FrameworkProfile("express")
express_profile.add_rule(
    "Missing Authentication Check",
    _express_auth_condition,
    "Express auth middleware (passport/express-session/jwt) detected in project",
)


fastapi_profile = FrameworkProfile("fastapi")
fastapi_profile.add_rule(
    "Missing Authentication Check",
    _fastapi_auth_condition,
    "FastAPI Depends() auth dependency found in route handler",
)

nestjs_profile = FrameworkProfile("nestjs")
nestjs_profile.add_rule(
    "Missing Authentication Check",
    _nestjs_auth_condition,
    "Nest.js @UseGuards decorator or global auth guard detected",
)

rails_profile = FrameworkProfile("rails")
rails_profile.add_rule(
    "Missing Authentication Check",
    _rails_auth_condition,
    "Rails before_action authentication callback found",
)

spring_profile = FrameworkProfile("spring")
spring_profile.add_rule(
    "Missing Authentication Check",
    _spring_auth_condition,
    "Spring Security (@EnableWebSecurity / SecurityFilterChain) configured",
)

go_auth_profile = FrameworkProfile("go")
go_auth_profile.add_rule(
    "Missing Authentication Check",
    _go_auth_condition,
    "Go auth middleware (jwt/gin.BasicAuth/middleware) detected in project",
)

rust_auth_profile = FrameworkProfile("rust")
rust_auth_profile.add_rule(
    "Missing Authentication Check",
    _rust_auth_condition,
    "Rust auth guard/middleware detected in project",
)


BUILTIN_PROFILES: dict[str, FrameworkProfile] = {
    "django": django_profile,
    "flask": flask_profile,
    "express": express_profile,
    "fastapi": fastapi_profile,
    "nestjs": nestjs_profile,
    "rails": rails_profile,
    "spring": spring_profile,
    "gin": go_auth_profile,
    "echo": go_auth_profile,
    "fiber": go_auth_profile,
    "actix": rust_auth_profile,
    "rocket": rust_auth_profile,
}
