from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from codesentinel.analyzers.frameworks import FrameworkManager
from codesentinel.analyzers.taint import TaintTracker
from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger


class SecurityDetector:
    languages: Optional[set[str]] = None

    def __init__(self, name: str, description: str, severity: Severity, cwe: str = "") -> None:
        self.name = name
        self.description = description
        self.severity = severity
        self.cwe = cwe

    def analyze_line(self, line: str, line_num: int, file: str, content: list[str]) -> Optional[Finding]:
        return None

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        return []


class SQLInjectionDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "csharp", "php", "ruby", "kotlin", "swift", "scala", "perl"}

    def __init__(self) -> None:
        super().__init__(
            "SQL Injection",
            "Potential SQL injection vulnerability - user input concatenated into SQL query",
            Severity.CRITICAL,
            "CWE-89",
        )
        # codesentinel-disable-start SQL Injection
        self.patterns = [
            re.compile(r"(?:execute|(?<!shell_)exec|query|raw|sql)\s*\(\s*(?:f['\"]|['\"]\s*\+\s*|['\"].*\{)"),
            re.compile(r"SELECT\s+.*\s+FROM\s+.*\s*\+\s*", re.IGNORECASE),
            re.compile(r"cursor\.execute\(\s*['\"].*\{.*\}.*['\"]"),
            re.compile(r"db\.\w+\(\s*f['\"]"),
            re.compile(r"\.format\(.*\).*SELECT", re.IGNORECASE),
            re.compile(r"SELECT.*%s.*WHERE", re.IGNORECASE),
            re.compile(r"SqlCommand\s*\(\s*(?:f['\"]|['\"]\s*\+\s*|@)", re.IGNORECASE),  # C#
            re.compile(r"new\s+SqlCommand\s*\([^)]*\+", re.IGNORECASE),  # C#
            re.compile(r"(?:ExecuteQuery|ExecuteNonQuery|ExecuteReader|ExecuteScalar)\s*\([^)]*\+"),  # C#
            re.compile(r"(?:mysqli_query|mysql_query|pg_query|sqlite_query)\s*\([^)]*['\"].*\$"),  # PHP
            re.compile(r"(?:mysqli_query|mysql_query|pg_query|sqlite_query)\s*\([^)]*\.\$"),  # PHP
            re.compile(r"\$db\s*->\s*(?:query|exec|prepare)\s*\([^)]*\$"),  # PHP
            re.compile(r"\$conn\s*->\s*(?:query|prepare|exec)\s*\([^)]*\$"),  # PHP
            re.compile(r"(?:Model|ActiveRecord)\.(?:find_by_sql|connection\.execute|find\s*\(:conditions)"),  # Ruby
            re.compile(r"sanitize_sql\s*\([^)]*params"),  # Ruby
            re.compile(r"where\s*\(\s*['\"].*#\{.*\}.*['\"]"),  # Ruby
            re.compile(r"\.execute\s*\(\s*['\"].*#\{"),  # Ruby
            re.compile(r"Statement\.execute\s*\([^)]*\+"),  # Kotlin
            re.compile(r"db\.execSQL\s*\([^)]*\+"),  # Kotlin/Android
            re.compile(r"(?:NSPredicate|NSEntityDescription)\.\w+\s*\([^)]*format:[^)]*\+"),  # Swift
            re.compile(r"db\.query\s*\([^)]*\$"),  # Scala/Anorm
        ]
        self.orm_patterns = [
            re.compile(r"\.objects\.\w+\s*\("),
            re.compile(r"Model\.\w+\.\w+"),
            re.compile(r"session\.query"),
            re.compile(r"\.filter\s*\("),
            re.compile(r"Where\s*\(.*=>"),  # C# LINQ
            re.compile(r"\.Where\s*\("),  # C# LINQ
            re.compile(r"Eloquent"),  # PHP
            re.compile(r"ActiveRecord"),  # Ruby
        ]
        # codesentinel-disable-end

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(content, 1):
            if any(orm.search(line) for orm in self.orm_patterns):
                continue
            # Skip SQLAlchemy parameterized patterns: session.execute(text(...)) or .execute(sql, params)
            if re.search(r"\.execute\(\s*(?:text|sql|sa_text)\s*\(", line, re.IGNORECASE):
                continue
            if re.search(r"\.execute\([^)]*,\s*[\{\[\(]", line):
                continue
            # Skip %s parameterized queries with params tuple — the safest query pattern
            if re.search(r"SELECT.*%s.*WHERE", line, re.IGNORECASE) and re.search(r"\.execute\([^)]*,\s*[\[\(]", line):
                continue
            for pat in self.patterns:
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Use parameterized queries or ORM methods instead of string formatting",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class CommandInjectionDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "csharp", "php", "ruby", "kotlin", "perl"}

    def __init__(self) -> None:
        super().__init__(
            "Command Injection",
            "Potential command injection vulnerability - user input passed to shell",
            Severity.CRITICAL,
            "CWE-78",
        )
        # codesentinel-disable-start Command Injection, Dangerous Subprocess Usage, Unsafe Eval/Exec Usage
        self.patterns = [
            re.compile(r"(?:os\.system|os\.popen|subprocess\.\w+|exec|eval)\s*\(\s*(?:f['\"]|['\"]\s*\+\s*)"),
            re.compile(r"subprocess\.(?:call|Popen|run)\(.*shell\s*=\s*True"),
            re.compile(r"child_process\.exec(?:Sync)?\s*\(\s*`"),
            re.compile(r"(?<!shell_)exec(?:Sync)?\s*\(\s*['\"].*\$"),
            re.compile(r"Runtime\.getRuntime\(\)\.exec"),
            re.compile(r"ProcessBuilder\(.*\).*start\(\)"),
            re.compile(r"Process\.Start\s*\([^)]*['\"].*\+"),  # C#
            re.compile(r"(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(\s*(?:f['\"]|['\"]\s*\.\s*)"),  # PHP
            re.compile(r"`[^`]*\$\{?[^}`]"),  # PHP shell_exec backticks with interpolation
            re.compile(r"(?:IO\.popen|Open3\.popen3|Open3\.capture2|system|exec)\s*\(\s*(?:f['\"]|['\"]\s*\+\s*)"),  # Ruby
            re.compile(r"%(?:x|`)\s*\{"),  # Ruby `%x` command execution
        ]
        # codesentinel-disable-end

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        ext = Path(file).suffix.lower()
        is_js_like = ext in ('.js', '.jsx', '.ts', '.tsx', '.mjs')
        is_php = ext in ('.php', '.phtml', '.php3', '.php4', '.php5', '.phps')

        for i, line in enumerate(content, 1):
            for pat_idx, pat in enumerate(self.patterns):
                # Pattern 8 (PHP backtick shell_exec): PHP only, skip doc comments & regex delimiters
                if pat_idx == 8:
                    if not is_php:
                        continue
                    stripped = line.strip()
                    if stripped.startswith("*") or stripped.startswith("//") or stripped.startswith("#"):
                        continue
                    # Skip preg_match/preg_replace lines — backticks are regex delimiters, not shell exec
                    if re.search(r"preg_match\s*\(|preg_replace\s*\(", stripped):
                        continue
                # Pattern 0 (generic exec/eval): in JS/TS, exec() is regex, not command execution
                if pat_idx == 0 and is_js_like:
                    safe_line = line.lower()
                    # Only flag if child_process.exec or eval in JS context
                    if not re.search(r"child_process\.exec(?:Sync)?\s*\(", safe_line) and not re.search(r"\beval\s*\(", safe_line):
                        continue
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Avoid shell=True, use subprocess.run with argument lists instead of strings",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class PathTraversalDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "csharp", "php", "ruby", "kotlin", "swift"}

    def __init__(self) -> None:
        super().__init__(
            "Path Traversal",
            "Potential path traversal vulnerability - user input used in file operations",
            Severity.HIGH,
            "CWE-22",
        )
        # codesentinel-disable-start Path Traversal
        self.patterns = [
            # File operations with user input sources (request, argv, input, query params)
            re.compile(r"(?:open|read_text|write_text|read_bytes)\s*\(\s*(?:f['\"]|['\"]\s*\+\s*).*?(?:request|\.get|input\(|argv|os\.environ)"),
            re.compile(r"(?:Path|pathlib\.Path)\s*\(\s*(?:f['\"]|['\"]\s*\+\s*).*?(?:request|\.get|input\(|argv|os\.environ)"),
            re.compile(r"__import__\s*\(\s*(?:f['\"]|['\"]\s*\+\s*).*?(?:request|input\(|argv)"),
            re.compile(r"(?:readFile|writeFile|readFileSync|writeFileSync)\s*\(\s*(?:f['\"]|['\"]\s*\+\s*).*?(?:request|req|res|body|\.get|input\(|argv|query|params)"),
            re.compile(r"fs\.\w+Sync?\s*\(\s*(?:f['\"]|['\"]\s*\+\s*).*?(?:request|req|res|body|\.get|input\(|argv|query|params)"),
            re.compile(r"(?:\.read|\.write)\s*\(\s*(?:request|req|res)\."),
            re.compile(r"(?:File\.ReadAllText|File\.WriteAllText|File\.ReadAllBytes|File\.Open|Directory\.GetFiles)\s*\([^)]*\+.*?(?:request|input|argv)"),  # C#
            re.compile(r"(?:file_get_contents|file_put_contents|fopen|fread|fwrite|include|require)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|FILES)\[)"),  # PHP
            re.compile(r"(?:File\.read|File\.write|File\.binread|File\.binwrite|IO\.read|IO\.write)\s*\(\s*(?:params|request)", re.IGNORECASE),  # Ruby
            re.compile(r"(?:FileReader|FileWriter|BufferedReader|BufferedWriter)\s*\([^)]*\+.*?(?:request|input|argv)"),  # Java
            re.compile(r"Files\.(?:readString|writeString|readAllBytes|newInputStream|newOutputStream)\s*\([^)]*\+.*?(?:request|input|argv)"),  # Java NIO
        ]
        # codesentinel-disable-end
        self.upload_patterns = [
            re.compile(r"request\.FILES"),
            re.compile(r"request\.files"),
            re.compile(r"request\.FILES\["),
        ]

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(content, 1):
            if any(up.search(line) for up in self.upload_patterns):
                continue
            for pat in self.patterns:
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.MEDIUM,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Validate and sanitize user input, use allowlists, resolve/sanitize paths",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class UnsafeEvalDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "php", "ruby", "java", "lua", "perl", "kotlin"}

    def __init__(self) -> None:
        # codesentinel-disable-next-line Unsafe Eval/Exec Usage
        super().__init__(
            "Unsafe Eval/Exec Usage",
            "Use of eval() or exec() with user-controlled data can lead to code injection",
            Severity.CRITICAL,
            "CWE-95",
        )
        # codesentinel-disable-start Unsafe Eval/Exec Usage
        self.patterns = [
            re.compile(r"\b(?:eval|exec)\s*\("),
            re.compile(r"\bexecScript\s*\("),
            re.compile(r"\bFunction\s*\(.*['\"`]"),
            re.compile(r"setTimeout\s*\(\s*['\"`]"),
            re.compile(r"create_function\s*\([^)]*\$"),  # PHP
            re.compile(r"preg_replace\s*\(\s*['\"][^'\"]*e\s*['\"]"),  # PHP /e modifier (e at end of regex pattern)
            re.compile(r"(?:instance_eval|class_eval|module_eval|instance_exec|class_exec)\s*\("),  # Ruby
            re.compile(r"(?:send|public_send|try)\s*\(\s*(?:params|request)", re.IGNORECASE),  # Ruby metaprogramming
            re.compile(r"(?:ScriptEngine|ScriptEngineManager)\.\w+\s*\([^)]*\+"),  # Java
            re.compile(r"GroovyShell|GroovyClassLoader"),  # Java/Groovy
            re.compile(r"loadstring\s*\("),  # Lua
            re.compile(r"(?:eval|require)\s+\(\s*\$"),  # Perl
        ]
        # codesentinel-disable-end

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        ext = Path(file).suffix.lower()
        is_js_like = ext in ('.js', '.jsx', '.ts', '.tsx', '.mjs')

        for i, line in enumerate(content, 1):
            for pat in self.patterns:
                if pat.search(line):
                    # In JS/TS, .exec() is RegExp.prototype.exec (regex), not eval/exec.
                    # Only flag actual eval() calls, not regex exec().
                    if is_js_like:
                        pat_str = pat.pattern
                        if 'exec' in pat_str:
                            if re.search(r'\bexec\s*\(', line):
                                # Skip regex .exec() calls — only flag if it's eval
                                if not re.search(r'\beval\s*\(', line):
                                    continue
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Avoid eval/exec. Use safer alternatives like json.loads, ast.literal_eval, or Function constructor (last resort)",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class UnsafeDeserializationDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust"}

    def __init__(self) -> None:
        super().__init__(
            "Unsafe Deserialization",
            "Use of insecure deserialization library can lead to RCE",
            Severity.CRITICAL,
            "CWE-502",
        )
        # codesentinel-disable-start Unsafe Deserialization, Unsafe Eval/Exec Usage
        self.patterns = [
            re.compile(r"(?:pickle\.loads?|marshal\.loads?|yaml\.load\s*\(|PyYAML\.load)"),
            re.compile(r"(?:msgpack\.unpack|msgpack\.loads?)"),
            re.compile(r"eval\s*\(\s*request"),
        ]
        # codesentinel-disable-end

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(content, 1):
            for pat in self.patterns:
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.MEDIUM,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Use safe deserialization libraries (json, yaml.safe_load) instead of pickle/marshal",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class XSSDetector(SecurityDetector):
    languages = {"javascript", "typescript", "html", "php", "ruby", "java", "python", "csharp"}

    def __init__(self) -> None:
        super().__init__(
            "Cross-Site Scripting (XSS)",
            "Potential XSS vulnerability - user input rendered without sanitization",
            Severity.HIGH,
            "CWE-79",
        )
        # codesentinel-disable-start Cross-Site Scripting (XSS)
        self.patterns = [
            re.compile(r"(?:innerHTML|outerHTML|insertAdjacentHTML)\s*="),
            re.compile(r"dangerouslySetInnerHTML"),
            re.compile(r"(?:v-html|:inner_html)"),
            re.compile(r"response\.write\s*\(\s*(?:f['\"]|['\"]\s*\+\s*)"),
            re.compile(r"(?:document\.write|document\.writeln)\s*\("),
            re.compile(r"(?:echo|print|printf)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|SERVER)\[)"),  # PHP
            re.compile(r"(?:echo|print)\s+.*\$_(?:GET|POST|REQUEST)", re.IGNORECASE),  # PHP
            re.compile(r"(?:\braw\b|html_safe|\.html_safe|render\s+html:)"),  # Ruby
            re.compile(r"(?:content_tag|concat)\s*\([^)]*(?:params|request)", re.IGNORECASE),  # Ruby
            re.compile(r"(?:@ResponseBody|@RestController).*\n.*(?:params|request)", re.IGNORECASE),  # Java
            re.compile(r"(?:Writer|PrintWriter)\.(?:print|write|println)\s*\([^)]*request"),  # Java
            re.compile(r"MarkupBuilder|mkp\.yield"),  # Groovy
            re.compile(r"(?:Response\.Write|Response\.BinaryWrite)\s*\([^)]*Request"),  # C# ASP.NET
            re.compile(r"(?:<%=\s*|\${{)\s*(?:Request|Model\.)", re.IGNORECASE),  # C# Razor
        ]
        # codesentinel-disable-end

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        ext = Path(file).suffix.lower()
        is_ruby = ext in ('.rb', '.erb', '.haml', '.slim', '.rake', '.gemspec')
        for i, line in enumerate(content, 1):
            for pat_idx, pat in enumerate(self.patterns):
                # Pattern 7 (raw/html_safe): only apply to Ruby files
                if pat_idx == 7 and not is_ruby:
                    continue
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.MEDIUM,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Sanitize user input before rendering. Use textContent instead of innerHTML, or use a template engine with auto-escaping",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class HardcodedSecretsDetector(SecurityDetector):
    def __init__(self) -> None:
        super().__init__(
            "Hardcoded Secrets",
            "Possible hardcoded secret/credential in source code",
            Severity.HIGH,
            "CWE-798",
        )
        self.patterns = [
            re.compile(r"(?:password|passwd|pwd|secret|api_key|apikey|api\.?key)\s*[:=]\s*['\"]([^'\"]{6,})['\"]", re.IGNORECASE),
            re.compile(r"(?:aws_access_key|aws_secret_key|aws_session_token)\s*[:=]\s*['\"]([^'\"]+)['\"]"),
            re.compile(r"(?:token|auth_token|access_token|bearer)\s*[:=]\s*['\"]([^'\"]{6,})['\"]"),
        ]
        self.ignore_files = {".gitignore", ".env.example", "README.md", "pyproject.toml", "package.json", "setup.cfg", "tox.ini", "Makefile"}
        self.ignore_dirs = {"test", "tests", "spec", "__pycache__", "node_modules", ".git", "venv", ".venv"}

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        fpath = Path(file)
        if fpath.name in self.ignore_files:
            return findings
        if any(part in fpath.parts for part in self.ignore_dirs):
            return findings

        for i, line in enumerate(content, 1):
            for pat in self.patterns:
                match = pat.search(line)
                if match:
                    masked = re.sub(r"['\"][^'\"]+['\"]", "'***'", match.group())
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.MEDIUM,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=masked[:200],
                            fix="Move secrets to environment variables or a secret manager. Never hardcode credentials in source code",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class WeakCryptoDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "csharp", "php", "ruby", "kotlin"}

    def __init__(self) -> None:
        super().__init__(
            "Weak Cryptography",
            "Use of weak or deprecated cryptographic algorithms",
            Severity.HIGH,
            "CWE-327",
        )
        # codesentinel-disable-start Weak Cryptography
        self.patterns = [
            re.compile(r"(?:md5|sha1|sha_1)\s*\(", re.IGNORECASE),
            re.compile(r"(?:\bDES\b|RC2|RC4|Blowfish|ARC4)\s*[\(:]"),
            re.compile(r"(?:Cipher\.getInstance\s*\(\s*['\"]DES|['\"]RC2|['\"]RC4)"),
            re.compile(r"(?:hashlib\.md5|hashlib\.sha1)"),
            re.compile(r"(?:crypto\.createHash\s*\(\s*['\"](?:md5|sha1)['\"]\))"),
            re.compile(r"MD5\.Create|SHA1\.Create|DES\.Create|RC2\.Create"),  # C#
            re.compile(r"HMACMD5|HMACSHA1"),  # C#
            re.compile(r"(?:md5|sha1|hash)\s*\(\s*(?:\$_|file_get_contents)"),  # PHP
            re.compile(r"(?:Digest::MD5|Digest::SHA1)"),  # Ruby
            re.compile(r"MessageDigest\.getInstance\(\s*['\"]MD5|['\"]SHA-1"),  # Java
        ]
        # codesentinel-disable-end

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(content, 1):
            for pat in self.patterns:
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Use strong cryptographic algorithms like SHA-256, SHA-3, or AES-256-GCM",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class MissingAuthDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "java", "csharp", "php", "ruby", "go", "kotlin", "scala"}

    def __init__(self) -> None:
        super().__init__(
            "Missing Authentication Check",
            "API endpoint or route missing authentication check",
            Severity.HIGH,
            "CWE-306",
        )
        # codesentinel-disable-start Missing Authentication Check
        self.route_patterns = [
            re.compile(r"@app\.(?:route|get|post|put|delete|patch)"),
            re.compile(r"(?:router\.(?:get|post|put|delete|patch)|@router\.(?:get|post))"),
            re.compile(r"(?:@api\.(?:route|get|post)|def [\w_]+\(request)"),
            re.compile(r"\[HttpGet|\[HttpPost|\[HttpPut|\[HttpDelete|\[HttpPatch"),  # C#
            re.compile(r"\.MapControllerRoute|\.MapGet|\.MapPost|\.MapPut|\.MapDelete"),  # C#
            re.compile(r"Route::(?:get|post|put|delete|patch|any|match)"),  # PHP Laravel
            re.compile(r"\$router->(?:get|post|put|delete|patch)"),  # PHP Slim/FastRoute
            re.compile(r"(?:get|post|put|delete|patch)\s+(?:'/|\"|%r\{)"),  # Ruby Sinatra
            re.compile(r"resources\s+:\w+|match\s+\w+|member\s+do|collection\s+do"),  # Ruby Rails routes
            re.compile(r"r\.(?:GET|POST|PUT|DELETE|HandleFunc)\("),  # Go
            re.compile(r"(?:router|r)\.(?:GET|POST|PUT|DELETE|Handle)\("),  # Go
        ]
        self.auth_patterns = [
            re.compile(r"(?:@login_required|@auth|require_auth|authenticate)"),
            re.compile(r"(?:token_required|@jwt|verify_token|check_auth)"),
            re.compile(r"(?:middleware|auth_required|is_authenticated)"),
            re.compile(r"(?:LoginRequiredMixin|PermissionRequiredMixin)"),
            re.compile(r"(?:@permission_required|@permission_classes|@user_passes_test)"),
            re.compile(r"\[Authorize\]|\.RequireAuthorization"),  # C#
            re.compile(r"(?:auth:api|auth:web|auth:sanctum)"),  # PHP Laravel
            re.compile(r"(?:before_action|skip_before_action)\s*:.*authenticate"),  # Ruby
            re.compile(r"(?:devise_for|authenticate_user!|authenticate_admin!)"),  # Ruby Devise
            re.compile(r"(?:before_filter|skip_before_filter).*:.*authenticate"),  # Ruby old Rails
            re.compile(r"middleware\.Auth|middleware\.Authenticate"),  # Go
            re.compile(r"\.Use\(auth|\.Use\(jwt|\.Use\(middleware"),  # Go
            re.compile(r"(?:@Secured|@RolesAllowed|@PreAuthorize|@Authenticated)"),  # Java
            re.compile(r".authorize\(\"|.hasRole\(|.hasAuthority\("),  # Java Spring Security
            re.compile(r"(?:authenticate|requireAuth|withAuth)"),  # General
            re.compile(r"AllowAny|IsAuthenticated|IsAdminUser"),  # Django REST Framework
        ]
        # codesentinel-disable-end

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []

        path_parts = file.lower().replace("\\", "/").split("/")
        skip_dirs = {"test", "tests", "example", "examples", "docs", "benchmarks"}
        if any(part in skip_dirs for part in path_parts):
            return findings

        # Collect all route and auth decorator line numbers
        route_lines = []
        auth_lines = set()
        for i, line in enumerate(content):
            if any(rpat.search(line) for rpat in self.route_patterns):
                route_lines.append(i + 1)
            if any(apat.search(line) for apat in self.auth_patterns):
                auth_lines.add(i + 1)

        # Known public endpoints that deliberately don't require auth
        public_route_patterns = [
            re.compile(r"(?:login|signin|sign-up|register|signup)", re.IGNORECASE),
            re.compile(r"(?:logout|signout)", re.IGNORECASE),
            re.compile(r"(?:password-reset|forgot-password|reset-password)", re.IGNORECASE),
            re.compile(r"(?:health|healthcheck|healthz|readyz|liveness|readiness)", re.IGNORECASE),
            re.compile(r"(?:webhook|webhooks|callback)", re.IGNORECASE),
            re.compile(r"(?:static|public|assets|uploads|files|images)", re.IGNORECASE),
            re.compile(r"(?:api-docs|swagger|openapi|redoc)", re.IGNORECASE),
            re.compile(r"(?:favicon|robots\.txt|sitemap)", re.IGNORECASE),
            re.compile(r"(?:metrics|prometheus|status)", re.IGNORECASE),
        ]

        # For each route, check if any auth decorator is within the same function block
        # (look at the 6 lines before and after the route decorator)
        def has_nearby_auth(route_line: int) -> bool:
            for al in auth_lines:
                if abs(al - route_line) <= 6:
                    return True
            return False

        def is_public_route(line_idx: int) -> bool:
            if line_idx < 1 or line_idx > len(content):
                return False
            return any(p.search(content[line_idx - 1]) for p in public_route_patterns)

        for rl in route_lines:
            if is_public_route(rl):
                continue
            if not has_nearby_auth(rl):
                findings.append(
                    Finding(
                        title=self.name,
                        severity=self.severity,
                        confidence=Confidence.LOW,
                        file=file,
                        line=rl,
                        description=self.description,
                        evidence=f"Route endpoint at line {rl} may lack authentication",
                        fix="Add authentication middleware or decorator to protect this endpoint",
                        category=Category.SECURITY,
                        cwe=self.cwe,
                    )
                )

        return findings[:5]


class DangerousSubprocessDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "java", "go", "rust", "csharp", "php", "ruby"}

    def __init__(self) -> None:
        super().__init__(
            "Dangerous Subprocess Usage",
            "Subprocess call with shell=True or unsafe arguments",
            Severity.HIGH,
            "CWE-78",
        )
        # codesentinel-disable-start Dangerous Subprocess Usage, Unsafe Eval/Exec Usage
        self.patterns = [
            re.compile(r"subprocess\.\w+\(.*shell\s*=\s*True"),
            re.compile(r"os\.system\s*\("),
            re.compile(r"os\.popen\s*\("),
            re.compile(r"commands\.getoutput\s*\("),
            re.compile(r"(?:exec|execSync)\s*\(\s*(?:['\"`]|\/bin|\/usr\/bin)"),
        ]
        # codesentinel-disable-end

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(content, 1):
            for pat in self.patterns:
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.HIGH,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Avoid shell=True. Use subprocess.run with a list of arguments. Validate all inputs",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


class OpenRedirectDetector(SecurityDetector):
    languages = {"python", "javascript", "typescript", "java", "csharp", "php", "ruby", "go"}

    def __init__(self) -> None:
        super().__init__(
            "Open Redirect",
            "Potential open redirect vulnerability - user-controlled redirect URL",
            Severity.MEDIUM,
            "CWE-601",
        )
        # codesentinel-disable-start Open Redirect
        self.patterns = [
            re.compile(r"(?:redirect|redirect_to|next|return_url|return_to)\s*[:=]\s*(?:request|f['\"]|['\"]\s*\+\s*)"),
            re.compile(r"(?:HTTPFound|HTTPRedirect|redirect)\s*\(\s*(?:request|f['\"]|['\"]\s*\+\s*)"),
            re.compile(r"(?:res\.redirect|response\.redirect|ctx\.redirect)\s*\("),
            re.compile(r"(?:Redirect|LocalRedirect|RedirectToPage|RedirectToAction)\s*\([^)]*(?:Request|QueryString)"),  # C#
            re.compile(r"(?:header\s*\(\s*['\"]Location['\"]\s*,\s*\$_(?:GET|POST|REQUEST|SERVER))"),  # PHP
            re.compile(r"(?:redirect_to|redirect_back|render\s+jsend)\s*\([^)]*(?:params|request)"),  # Ruby
            re.compile(r"http\.Redirect\s*\([^)]*r\.URL"),  # Go
        ]
        # codesentinel-disable-end
        self.safe_patterns = [
            re.compile(r"redirect\(reverse\("),
            re.compile(r"redirect\(url_for\("),
            re.compile(r"redirect\(\.\.\."),
            re.compile(r"res\.redirect\(\s*['\"/]"),
            re.compile(r"response\.redirect\(\s*['\"/]"),
            re.compile(r"RedirectToAction\(\s*['\"]"),  # C# safe
            re.compile(r"redirect_to\s+[:@]"),  # Ruby symbol route
        ]

    def analyze_file(self, content: list[str], file: str) -> list[Finding]:
        findings = []
        for i, line in enumerate(content, 1):
            if any(safe.search(line) for safe in self.safe_patterns):
                continue
            for pat in self.patterns:
                if pat.search(line):
                    findings.append(
                        Finding(
                            title=self.name,
                            severity=self.severity,
                            confidence=Confidence.MEDIUM,
                            file=file,
                            line=i,
                            description=self.description,
                            evidence=line.strip()[:200],
                            fix="Validate and sanitize redirect URLs. Use an allowlist of approved redirect targets",
                            category=Category.SECURITY,
                            cwe=self.cwe,
                        )
                    )
        return findings


TAINT_LANGUAGES = {"python", "javascript", "typescript", "go", "java", "rust", "csharp", "php", "ruby"}


class SecurityAnalyzer:
    def __init__(self, fw_manager: Optional[FrameworkManager] = None, arch_mode: bool = False) -> None:
        self.taint_tracker = TaintTracker()
        self.fw_manager = fw_manager
        self.regex_detectors: list[SecurityDetector] = [
            SQLInjectionDetector(),
            CommandInjectionDetector(),
            PathTraversalDetector(),
            UnsafeEvalDetector(),
            UnsafeDeserializationDetector(),
            XSSDetector(),
            HardcodedSecretsDetector(),
            WeakCryptoDetector(),
            DangerousSubprocessDetector(),
            OpenRedirectDetector(),
        ]
        if not arch_mode:
            self.regex_detectors.append(MissingAuthDetector())
        # Load auto-generated detectors from training pipeline (Phase 2)
        from codesentinel.utils.trained_loader import load_trained_detectors
        for d in load_trained_detectors():
            if d is not None:
                self.regex_detectors.append(d)

    def analyze(self, file_info: FileInfo) -> list[Finding]:
        findings = []

        # Skip test/mock/benchmark/fixture/example files — too noisy
        rel = file_info.rel_path.lower().replace("\\", "/")
        test_segments = ("test", "tests", "spec", "__tests__", "benchmark", "benchmarks", "mock", "mocks", "fixture", "example", "examples")
        if any(s in seg for seg in rel.split("/") for s in test_segments):
            return findings

        try:
            content = file_info.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return findings

        if file_info.language in TAINT_LANGUAGES:
            taint_findings = self.taint_tracker.analyze(file_info)
            findings.extend(taint_findings)

            taint_titles = {f.title for f in taint_findings}
            for detector in self.regex_detectors:
                if detector.name not in taint_titles:
                    if detector.languages is not None and file_info.language not in detector.languages:
                        continue
                    try:
                        findings.extend(detector.analyze_file(content, file_info.rel_path))
                    except Exception as e:
                        logger.debug("Detector %s failed on %s: %s", detector.name, file_info.rel_path, e)
        else:
            for detector in self.regex_detectors:
                if detector.languages is not None and file_info.language not in detector.languages:
                    continue
                try:
                    findings.extend(detector.analyze_file(content, file_info.rel_path))
                except Exception as e:
                    logger.debug("Detector %s failed on %s: %s", detector.name, file_info.rel_path, e)

        # Apply framework-based suppression rules
        if self.fw_manager:
            findings = self.fw_manager.suppress(findings, file_info)

        return findings
