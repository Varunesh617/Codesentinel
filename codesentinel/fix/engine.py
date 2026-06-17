from __future__ import annotations

import importlib.util
import os
import re
import shutil
from pathlib import Path
from typing import Callable, Optional

from codesentinel.fix.cache import FixCache
from codesentinel.fix.providers import FixProvider, ProviderFactory
from codesentinel.fix.validation import FixValidator
from codesentinel.models.config import FixConfig
from codesentinel.models.finding import Finding
from codesentinel.utils.logger import logger


class FixSuggestion:
    def __init__(
        self,
        fix_code: str,
        source: str = "template",
        confidence: float = 1.0,
        validated: bool = False,
    ) -> None:
        self.fix_code = fix_code
        self.source = source
        self.confidence = confidence
        self.validated = validated


class FixEngine:
    TEMPLATES: dict[str, Callable] = {}

    def __init__(
        self,
        config: Optional[FixConfig] = None,
        ai_provider: Optional[FixProvider] = None,
        fast_provider: Optional[FixProvider] = None,
        cache: Optional[FixCache] = None,
    ) -> None:
        self.config = config or FixConfig()
        self.ai_provider = ai_provider or ProviderFactory.create(self.config)
        self.fast_provider = fast_provider
        self.cache = cache
        self.validator = FixValidator()
        self._register_templates()
        self._load_external_templates()

    def _register_templates(self) -> None:
        self.TEMPLATES = {
            # Security
            "SQL Injection": self._fix_sql_injection,
            "Command Injection": self._fix_command_injection,
            "Path Traversal": self._fix_path_traversal,
            "Hardcoded Secrets": self._fix_hardcoded_secret,
            "Hardcoded Secret": self._fix_hardcoded_secret,
            "Hardcoded API Key": self._fix_hardcoded_secret,
            "Hardcoded Password": self._fix_hardcoded_secret,
            "Hardcoded Database URI": self._fix_hardcoded_secret,
            "Hardcoded IP Address": self._fix_hardcoded_ip,
            "Unsafe Eval/Exec Usage": self._fix_eval,
            "Unsafe Deserialization": self._fix_deserialization,
            "Weak Cryptography": self._fix_weak_crypto,
            "Dangerous Subprocess Usage": self._fix_subprocess,
            "Open Redirect": self._fix_open_redirect,
            "Insecure HTTP Request": self._fix_insecure_http,
            "Weak SSL/TLS Configuration": self._fix_weak_ssl,
            "Insecure Cookie": self._fix_insecure_cookie,
            "No CSRF Protection": self._fix_no_csrf,
            "Open S3 Bucket": self._fix_open_s3,
            "Missing Encryption": self._fix_missing_encryption,
            "Too Permissive IAM Policy": self._fix_too_permissive_iam,
            "Unvalidated Redirect": self._fix_unvalidated_redirect,
            "Missing Authentication": self._fix_missing_auth,
            "Missing Authorization Check": self._fix_missing_auth,
            # Best Practice
            "Mutable Default Argument": self._fix_mutable_default_args,
            "Bare Except Clause": self._fix_bare_except,
            "Debug Mode Enabled": self._fix_debug_enabled,
            "No Request Timeout": self._fix_missing_timeout,
            "No Logging Configured": self._fix_no_logging,
            "Unused Import": self._fix_unused_import,
            "Comparison with Self": self._fix_comparison_self,
            "Missing Error Handling": self._fix_missing_error_handling,
            # Performance
            "Deprecated Function Call": self._fix_deprecated_call,
            "Unused Variable": self._fix_unused_variable,
            # Architecture
            "Missing Rate Limiting": self._fix_missing_rate_limit,
            "Hardcoded Region": self._fix_hardcoded_secret,
            "No Backup Policy": self._fix_no_backup,
        }

    def _load_external_templates(self) -> None:
        template_dir = Path.home() / ".config" / "codesentinel" / "templates"
        if not template_dir.is_dir():
            return
        import importlib.util
        import inspect
        for py_file in sorted(template_dir.glob("*.py")):
            try:
                source = py_file.read_text(encoding="utf-8")
            except Exception:
                logger.warning("Cannot read template file: %s", py_file)
                continue
            try:
                compile(source, str(py_file), "exec")
            except SyntaxError as e:
                logger.warning("Syntax error in template %s: %s", py_file.name, e)
                continue
            try:
                spec = importlib.util.spec_from_file_location(f"ext_template_{py_file.stem}", py_file)
                if spec is None or spec.loader is None:
                    continue
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
            except Exception as e:
                logger.warning("Failed to load template %s: %s", py_file.name, e)
                continue
            overrides = getattr(mod, "OVERRIDES", {})
            if not isinstance(overrides, dict):
                logger.warning("Template %s: OVERRIDES must be a dict, got %s", py_file.name, type(overrides).__name__)
                continue
            loaded = 0
            for title, fn in list(overrides.items()):
                if not callable(fn):
                    logger.warning("Template %s: '%s' is not callable, skipping", py_file.name, title)
                    continue
                try:
                    sig = inspect.signature(fn)
                    params = list(sig.parameters.values())
                    if len(params) != 2:
                        logger.warning("Template %s: '%s' must accept 2 params (finding, code_lines), got %d", py_file.name, title, len(params))
                        continue
                except (ValueError, TypeError):
                    pass
                self.TEMPLATES[title] = fn
                loaded += 1
            logger.info("Loaded %d template override(s) from %s", loaded, py_file.name)

    def generate_fix(
        self,
        finding: Finding,
        file_path: Path,
        code_lines: Optional[list[str]] = None,
    ) -> Optional[FixSuggestion]:
        if code_lines is None:
            try:
                code_lines = file_path.read_text(encoding="utf-8").splitlines()
            except Exception:
                return None

        if self.cache:
            provider_name = self.ai_provider.name if self.ai_provider else ""
            cached = self.cache.get(finding, code_lines, provider_name)
            if cached:
                return FixSuggestion(fix_code=cached, source="cache", confidence=1.0)

        template_fn = self.TEMPLATES.get(finding.title)
        if template_fn:
            try:
                fix = template_fn(finding, code_lines)
                if fix:
                    suggestion = FixSuggestion(fix_code=fix, source="template", confidence=1.0)
                    self._validate_and_cache(finding, file_path, code_lines, suggestion)
                    return suggestion
            except Exception as e:
                logger.debug("Template fix failed for %s: %s", finding.title, e)

        provider = self._select_provider(finding)
        if provider and provider.is_available():
            try:
                fix = provider.generate_fix(finding, code_lines)
                if fix:
                    confidence = 0.85 if provider is self.fast_provider else 0.7
                    suggestion = FixSuggestion(fix_code=fix, source=provider.name, confidence=confidence)
                    self._validate_and_cache(finding, file_path, code_lines, suggestion)
                    return suggestion
            except Exception as e:
                logger.debug("AI fix failed for %s: %s", finding.title, e)

        return None

    def _select_provider(self, finding: Finding) -> Optional[FixProvider]:
        if not self.fast_provider:
            return self.ai_provider
        fast_categories = {"best_practice", "performance", "code_quality"}
        if finding.category.value in fast_categories:
            return self.fast_provider
        return self.ai_provider

    def generate_batch_fix(self, file_path: Path, findings: list[Finding]) -> tuple[Optional[str], list[Finding], dict]:
        stats = {"template": 0, "llm_batch": 0, "llm_split": 0, "failed": 0}
        try:
            code_lines = file_path.read_text(encoding="utf-8").splitlines()
        except Exception:
            return None, [], stats

        patched = code_lines.copy()
        fixed: list[Finding] = []

        # Handle OSV advisory fixes (package.json version bumps) before template/LLM
        osv_findings = [f for f in findings if f.title.startswith("OSV Advisory:")]
        for f in osv_findings:
            patched = self._apply_osv_fix(f, patched)
            fixed.append(f)
            stats["template"] += 1
        remaining = [f for f in findings if not f.title.startswith("OSV Advisory:")]

        template_findings = [f for f in remaining if f.title in self.TEMPLATES]
        llm_findings = [f for f in remaining if f.title not in self.TEMPLATES]

        if not template_findings and not llm_findings:
            if fixed:
                return "\n".join(patched), fixed, stats
            return None, [], stats
        line_offset = 0

        # ── Insert module-level imports needed by templates (bugs 5-7) ──
        needed_imports: dict[str, str] = {}
        for f in template_findings:
            imp = self._IMPORT_FOR_TITLE.get(f.title)
            if imp:
                needed_imports.setdefault(imp, f.title)
        already_present = {"import os", "import ast"}
        for imp in sorted(needed_imports):
            if any(imp in l for l in patched[:30]):
                continue
            already_present.add(imp)
            patched.insert(0, imp)
            line_offset += 1

        for f in template_findings:
            try:
                fn = self.TEMPLATES.get(f.title)
                if fn is None:
                    continue
                orig_line = f.line + line_offset
                if not (0 < orig_line <= len(patched)):
                    continue
                saved_line = f.line
                f.line = orig_line
                fix = fn(f, patched)
                if fix:
                    fix_lines = fix.strip().splitlines()
                    if 0 < orig_line <= len(patched):
                        idx = orig_line - 1
                        old_len = len(patched)
                        if len(fix_lines) == 1:
                            patched[idx] = fix_lines[0]
                        else:
                            before = patched[:idx]
                            after = patched[idx + 1:]
                            patched = before + fix_lines + after
                        line_offset += len(patched) - old_len
                        fixed.append(f)
                        stats["template"] += 1
                f.line = saved_line
            except Exception:
                stats["failed"] += 1

        if not llm_findings:
            if fixed:
                return "\n".join(patched), fixed, stats
            return None, [], stats

        # Bug 3: supply template-patched content to LLM, not original file content
        patched_text = "\n".join(patched)
        provider = self.ai_provider

        new_content = self._try_llm_batch(provider, patched_text, llm_findings, file_path)
        if new_content and new_content.strip():
            stats["llm_batch"] = len(llm_findings)
            fixed.extend(llm_findings)
            return new_content, fixed, stats

        remaining = list(llm_findings)
        fixed_ids = {f.id for f in fixed}
        max_iterations = 100  # Bug 1: safety bound
        iterations = 0

        while remaining and iterations < max_iterations:
            chunk = remaining[:3]
            chunk_content = "\n".join(patched)
            chunk_result = self._try_llm_batch(
                provider, chunk_content, chunk, file_path,
                retry_msg="Fix only the issues listed above, no others.",
            )
            if chunk_result and chunk_result.strip():
                patched = chunk_result.splitlines()
                # Bug 2: compare by finding.id, not object identity
                newly_fixed = [c for c in chunk if c.id not in fixed_ids]
                fixed.extend(newly_fixed)
                fixed_ids.update(c.id for c in newly_fixed)
                remaining = remaining[3:]
                if newly_fixed:
                    stats["llm_split"] += len(newly_fixed)
            else:
                chunk_result_single = self._try_llm_batch(
                    provider, chunk_content, chunk[:1], file_path,
                    retry_msg="Fix exactly this one issue.",
                )
                if chunk_result_single and chunk_result_single.strip():
                    patched = chunk_result_single.splitlines()
                    if chunk[0].id not in fixed_ids:
                        fixed.append(chunk[0])
                        fixed_ids.add(chunk[0].id)
                        stats["llm_split"] += 1
                    remaining = remaining[1:]
                else:
                    remaining = remaining[1:]
                    stats["failed"] += 1
            iterations += 1

        for f in remaining:
            try:
                suggestion = self.generate_fix(f, file_path)
                if suggestion and suggestion.fix_code:
                    if self.apply_fix(f, suggestion.fix_code, file_path):
                        if f.id not in fixed_ids:
                            fixed.append(f)
                            fixed_ids.add(f.id)
                            stats["llm_split"] += 1
                        patched = file_path.read_text(encoding="utf-8").splitlines()
                        continue
            except Exception:
                pass
            stats["failed"] += 1

        if fixed:
            return "\n".join(patched) if isinstance(patched, list) else patched, fixed, stats
        return None, [], stats

    def _try_llm_batch(
        self,
        provider: Optional[FixProvider],
        file_content: str,
        findings: list[Finding],
        file_path: Path,
        retry_msg: str = "",
    ) -> Optional[str]:
        if not provider or not provider.is_available():
            return None
        try:
            return provider.generate_full_file_fix(file_content, findings, file_path, retry_msg=retry_msg)
        except Exception as e:
            logger.debug("LLM batch fix error for %s: %s", file_path.name, e)
            return None

    def _validate_and_cache(
        self,
        finding: Finding,
        file_path: Path,
        code_lines: list[str],
        suggestion: FixSuggestion,
    ) -> None:
        result = self.validator.validate(finding, suggestion.fix_code, file_path)
        if result.valid:
            suggestion.validated = True
            suggestion.confidence = 1.0

        if self.cache:
            provider = suggestion.source
            self.cache.set(finding, code_lines, suggestion.fix_code, provider)

    @staticmethod
    def _validate_target_path(project_root: Path, target_path: Path) -> Path:
        resolved = target_path.resolve()
        root_resolved = project_root.resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            raise PermissionError(
                f"Path traversal blocked: {resolved} is outside {root_resolved}"
            )
        return resolved

    def apply_fix(self, finding: Finding, fix_code: str, file_path: Path, project_root: Optional[Path] = None) -> bool:
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
        except Exception as e:
            logger.error("Cannot read %s: %s", file_path, e)
            return False

        if project_root:
            try:
                self._validate_target_path(project_root, file_path)
            except PermissionError as e:
                logger.error("Security error: %s", e)
                return False

        bak_path = file_path.with_suffix(file_path.suffix + ".bak")
        try:
            shutil.copy2(file_path, bak_path)
        except Exception as e:
            logger.warning("Could not create backup: %s", e)

        fix_lines = fix_code.strip().splitlines()
        if not fix_lines:
            return False

        if len(fix_lines) == 1:
            if finding.line < 1 or finding.line > len(lines):
                return False
            lines[finding.line - 1] = fix_lines[0]
        else:
            if finding.line < 1 or finding.line > len(lines):
                return False
            before = lines[: finding.line - 1]
            after = lines[finding.line:]
            lines = before + fix_lines + after

        try:
            file_path.write_text("\n".join(lines), encoding="utf-8")
            return True
        except Exception as e:
            logger.error("Failed to write fix: %s", e)
            return False

    # ── Imports needed by templates (inserted at module level during batch fix) ──
    _IMPORT_FOR_TITLE: dict[str, str] = {
        "Path Traversal": "import os",
        "Hardcoded Secrets": "import os",
        "Hardcoded Secret": "import os",
        "Hardcoded API Key": "import os",
        "Hardcoded Password": "import os",
        "Hardcoded Database URI": "import os",
        "Hardcoded IP Address": "import os",
        "Unsafe Eval/Exec Usage": "import ast",
    }

    # codesentinel-disable-start Unsafe Eval/Exec Usage, Unsafe Deserialization, Weak Cryptography, Dangerous Subprocess Usage, Command Injection
    # ═══════════════════ Templates ═══════════════════
    # These fix templates contain pattern-matching strings (eval, pickle, md5, etc.)
    # that are detected as vulnerabilities — but they are fix logic, not vulnerabilities.

    def _fix_sql_injection(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        m = re.search(r'(\.execute(?:many|)\s*\()\s*(f["\'])(.*?)\{(.*?)\}(.*?)(["\'])', line)
        if m:
            prefix = m.group(3)
            var = m.group(4)
            suffix = m.group(5)
            indent = len(line) - len(line.lstrip())
            spaces = " " * indent
            return f'{spaces}cursor.execute("{prefix}?{suffix}", ({var},))'
        m = re.search(r'(\w+\s*=\s*["\'])(.*?)["\']\s*\+\s*(\w+)', line)
        if m:
            return line.replace("+ " + m.group(3), "", 1).rstrip(" +")
        return None

    def _fix_command_injection(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        m = re.search(r'shell\s*=\s*True', line)
        if m:
            return line.replace("shell=True", "shell=False").replace("shell = True", "shell = False")
        return None

    def _fix_path_traversal(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "open(" in line and ("f'" in line or 'f"' in line):
            indent = len(line) - len(line.lstrip())
            spaces = " " * indent
            return f"{spaces}safe_path = os.path.realpath(os.path.join('/safe/dir', filename))\n{line}"
        return None

    def _fix_hardcoded_secret(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        m = re.match(r'(\s*(?:\w+\s*=\s*)?)(["\'])(.+?)(\2)', line)
        if m:
            indent = m.group(1)
            var_match = re.match(r'(\w+)\s*=\s*', indent)
            if var_match:
                var_name = var_match.group(1)
                return f"{indent}{var_name} = os.getenv(\"{var_name.upper()}\", \"default\")"
            return line + "  # TODO: move to environment variable"
        return None

    def _fix_hardcoded_ip(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        m = re.match(r'(\s*\w+\s*=\s*["\'])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(["\'])', line)
        if m:
            var_match = re.match(r'\s*(\w+)\s*=\s*', m.group(1))
            if var_match:
                name = var_match.group(1)
                indent = len(line) - len(line.lstrip())
                spaces = " " * indent
                return f'{spaces}{name} = os.getenv("{name.upper()}_HOST", "{m.group(2)}")'
        return None

    def _fix_eval(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "eval(" in line:
            indent = len(line) - len(line.lstrip())
            spaces = " " * indent
            return line.replace("eval(", "ast.literal_eval(")
        return None

    def _fix_deserialization(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "pickle.load" in line:
            return line.replace("pickle.load", "json.load").replace("pickle", "json")
        if "yaml.load(" in line:
            return line.replace("yaml.load(", "yaml.safe_load(")
        return None

    def _fix_weak_crypto(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "md5" in line.lower():
            return line.replace("md5", "sha256")
        if "sha1" in line.lower():
            return line.replace("sha1", "sha256")
        return None

    def _fix_subprocess(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        m = re.search(r'shell\s*=\s*True', line)
        if m:
            return line.replace("shell=True", "shell=False").replace("shell = True", "shell = False")
        return None

    def _fix_open_redirect(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        indent = len(line) - len(line.lstrip())
        spaces = " " * indent
        return (
            f"{spaces}ALLOWED_HOSTS = {'example.com', 'app.example.com'}\n"
            f"{spaces}if url not in ALLOWED_HOSTS:\n"
            f"{spaces}    url = '/'\n"
            f"{spaces}redirect(url)"
        )

    def _fix_insecure_http(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        new_line = line.replace('"http://', '"https://').replace("'http://", "'https://")
        if new_line != line:
            return new_line
        return None

    def _fix_weak_ssl(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        new_line = line.replace("verify=False", "verify=True").replace("verify = False", "verify = True")
        if new_line != line:
            return new_line
        return None

    def _fix_insecure_cookie(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        new_line = line.replace("secure=False", "secure=True").replace("httponly=False", "httponly=True").replace("samesite=None", 'samesite="Lax"')
        if new_line != line:
            return new_line
        return None

    def _fix_no_csrf(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "csrf" in line.lower() or "CSRF" in line:
            return line.replace("False", "True") if "False" in line else None
        return None

    def _fix_open_s3(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "public" in line.lower() and "s3" in line.lower():
            indent = len(line) - len(line.lstrip())
            spaces = " " * indent
            return f'{spaces}# TODO: remove public access\n{spaces}bucket_policy = {{\n{spaces}    "Effect": "Deny",\n{spaces}    "Principal": "*",\n{spaces}    "Action": "s3:*",\n{spaces}    "Condition": {{"Bool": {{"aws:SecureTransport": "false"}}}}\n{spaces}}}'
        return None

    def _fix_missing_encryption(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "encrypt" not in line.lower():
            indent = len(line) - len(line.lstrip())
            spaces = " " * indent
            return f"{spaces}# enable encryption\n{spaces}encryption_enabled = True"
        return None

    def _fix_too_permissive_iam(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        new_line = line.replace('"*"', '["s3:GetObject"]').replace('"Effect": "Allow"', '"Effect": "Deny"')
        if new_line != line:
            return new_line
        return None

    def _fix_unvalidated_redirect(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        indent = len(line) - len(line.lstrip())
        spaces = " " * indent
        if "redirect" in line.lower():
            return (
                f"{spaces}ALLOWED_REDIRECTS = ['/home', '/dashboard']\n"
                f"{spaces}if next_url not in ALLOWED_REDIRECTS:\n"
                f"{spaces}    next_url = '/'\n"
                + line
            )
        return None

    def _fix_missing_auth(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        indent = len(line) - len(line.lstrip())
        spaces = " " * indent
        if "@app.route" in line or "def " in line:
            return f'{spaces}@login_required\n{line}'
        return None

    def _fix_mutable_default_args(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        m = re.search(r'(\w+)\s*[:=]\s*\[([^\]]*)\]\s*[,)]', line)
        if m:
            param = m.group(1)
            indent = len(line) - len(line.lstrip())
            spaces = " " * indent
            return f"{spaces}{param}: Optional[list] = None\n{spaces}if {param} is None:\n{spaces}    {param} = []"
        return None

    def _fix_bare_except(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "except:" in line or "except :" in line:
            return line.replace("except:", "except Exception:").replace("except :", "except Exception:")
        return None

    def _fix_debug_enabled(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        new_line = line.replace("debug=True", "debug=False").replace("debug = True", "debug = False")
        if new_line != line:
            return new_line
        return None

    def _fix_missing_timeout(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "requests" in line and "timeout" not in line:
            m = re.search(r'(requests\.\w+\(.*?)(\))\s*$', line)
            if m:
                return m.group(1) + ", timeout=30)"
        return None

    def _fix_no_logging(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        if "print(" in line:
            indent = len(line) - len(line.lstrip())
            spaces = " " * indent
            var = re.search(r'print\((.+?)\)', line)
            if var:
                return f'{spaces}logger.info("%s", {var.group(1)})'
        return None

    def _fix_unused_import(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        return f"# {line}"

    def _fix_comparison_self(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        return f"# {line}  # TODO: fix self-comparison"

    def _fix_missing_error_handling(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        indent = len(line) - len(line.lstrip())
        spaces = " " * indent
        return f"{spaces}try:\n{spaces}    {line.strip()}\n{spaces}except Exception as e:\n{spaces}    logger.error(\"Error: %s\", e)"

    def _fix_deprecated_call(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        replacements = [
            (r'\.iteritems\(\)', '.items()'),
            (r'\.viewitems\(\)', '.items()'),
            (r'\.itervalues\(\)', '.values()'),
            (r'\.viewvalues\(\)', '.values()'),
            (r'basestring', 'str'),
            (r'urllib\.urlopen', 'requests.get'),
            (r'urllib2\.urlopen', 'requests.get'),
            (r'os\.system', 'subprocess.run'),
        ]
        result = line
        for pattern, replacement in replacements:
            result = re.sub(pattern, replacement, result)
        return result if result != line else None

    def _fix_unused_variable(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        return f"# {line}  # TODO: use or remove"

    def _fix_missing_rate_limit(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        indent = len(line) - len(line.lstrip())
        spaces = " " * indent
        if "@app.route" in line or "def " in line:
            return f'{spaces}@rate_limit(100, 60)\n{line}'
        return None

    def _fix_no_backup(self, finding: Finding, code_lines: list[str]) -> str | None:
        line = code_lines[finding.line - 1] if 0 < finding.line <= len(code_lines) else ""
        indent = len(line) - len(line.lstrip())
        spaces = " " * indent
        return f"{spaces}backup_retention_days = 30  # enable automated backups"

    @staticmethod
    def _parse_major(ver: str) -> int:
        m = re.search(r"(\d+)", ver)
        return int(m.group(1)) if m else 0

    def _apply_osv_fix(self, finding: Finding, code_lines: list[str]) -> list[str]:
        m = re.search(r"Package: (\S+), Version: (\S+), Fixed: (\S+)", finding.evidence)
        if not m:
            return code_lines
        pkg_name, current_version, fixed_version = m.group(1), m.group(2), m.group(3)
        # Skip if fixed version would be a downgrade (advisory may not apply to current major)
        if self._parse_major(fixed_version) < self._parse_major(current_version):
            return code_lines
        for i, line in enumerate(code_lines):
            if f'"{pkg_name}"' in line and current_version in line:
                code_lines[i] = line.replace(current_version, fixed_version, 1)
                break
        return code_lines
    # codesentinel-disable-end
