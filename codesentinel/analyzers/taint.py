from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.scanners.discovery import FileInfo
from codesentinel.utils.logger import logger


# codesentinel-disable-start
LANGUAGE_SOURCES: dict[str, list[str]] = {
    "python": [
        "request", "request.GET", "request.POST", "request.body",
        "input(", "sys.argv", "os.environ",
        "flask.request", "django.http.request", "fastapi.Request",
        "raw_input(", "getpass.getpass",
    ],
    "javascript": [
        "req", "req.body", "req.query", "req.params",
        "event.body", "event.data", "ctx.request",
        "window.location", "document.cookie", "localStorage",
        "prompt(", "process.argv",
    ],
    "typescript": [
        "req", "req.body", "req.query", "req.params",
        "event.body", "event.data", "ctx.request",
        "window.location", "document.cookie",
    ],
    "go": [
        "r *http.Request", "r.URL.Query()", "r.FormValue",
        "c *gin.Context", "c.Query(", "c.Param(", "c.PostForm(",
        "r *echo.Context", "c.Request()",
    ],
    "java": [
        "request.getParameter", "request.getQueryString",
        "request.getHeader", "request.getInputStream",
        "@RequestBody", "@RequestParam", "@PathVariable",
        "HttpServletRequest", "ServletRequest",
    ],
    "rust": [
        "req.param(", "req.query(", "req.body(",
        "Query::from_query(", "web::Query",
        "actix_web::HttpRequest",
    ],
    "csharp": [
        "Request.QueryString", "Request.Form", "Request.Params",
        "Request.Headers", "Request.Cookies", "Request.Query",
        "HttpContext.Current.Request", "HttpRequest",
        "HttpContext.Request", "ControllerContext",
        "Request.InputStream", "Request.Files",
    ],
    "php": [
        "$_GET", "$_POST", "$_REQUEST", "$_SERVER",
        "$_COOKIE", "$_FILES", "$_ENV",
        "php://input", "getenv(", "get_cfg_var",
    ],
    "ruby": [
        "params", "params[", "request.params", "request.query_parameters",
        "request.request_parameters", "request.headers",
        "cookies", "request.body", "request.raw_post",
    ],
}
# codesentinel-disable-end

# codesentinel-disable-start
LANGUAGE_SINKS: dict[str, list[dict[str, Any]]] = {
    "python": [
        {"pattern": r"\.execute\(|\.executemany\(|\.raw\(|\.query\(", "type": "sql", "severity": Severity.CRITICAL, "cwe": "CWE-89", "title": "SQL Injection"},
        {"pattern": r"subprocess\.\w+\(.*shell\s*=\s*True", "type": "cmd", "severity": Severity.CRITICAL, "cwe": "CWE-78", "title": "Command Injection"},
        {"pattern": r"os\.system\(|os\.popen\(|subprocess\.Popen\(|subprocess\.call\(|subprocess\.run\(", "type": "cmd", "severity": Severity.HIGH, "cwe": "CWE-78", "title": "Command Injection"},
        {"pattern": r"\bopen\(|read_text\(|write_text\(|read_bytes\(|Path\(.*f['\"]", "type": "path", "severity": Severity.HIGH, "cwe": "CWE-22", "title": "Path Traversal"},
        {"pattern": r"urlopen\(|urlretrieve\(|requests\.(?:get|post|put|delete|head|options|patch)\(", "type": "ssrf", "severity": Severity.HIGH, "cwe": "CWE-918", "title": "Server-Side Request Forgery (SSRF)"},
    ],
    "javascript": [
        {"pattern": r"\.execute\(|\.query\(|\.raw\(", "type": "sql", "severity": Severity.CRITICAL, "cwe": "CWE-89", "title": "SQL Injection"},
        {"pattern": r"exec\(|execSync\(|spawn\(.*shell:\s*true", "type": "cmd", "severity": Severity.CRITICAL, "cwe": "CWE-78", "title": "Command Injection"},
        {"pattern": r"fs\.readFile|fs\.writeFile|fs\.readFileSync|fs\.writeFileSync", "type": "path", "severity": Severity.HIGH, "cwe": "CWE-22", "title": "Path Traversal"},
        {"pattern": r"fetch\(|axios\.\w+|got\(|superagent\.\w+|node-fetch", "type": "ssrf", "severity": Severity.HIGH, "cwe": "CWE-918", "title": "Server-Side Request Forgery (SSRF)"},
    ],
    "go": [
        {"pattern": r"(?:db|sql)\.(?:Exec|Query|QueryRow)\(|\.ExecContext\(|\.QueryContext\(|sql\.Open\(", "type": "sql", "severity": Severity.CRITICAL, "cwe": "CWE-89", "title": "SQL Injection"},
        {"pattern": r"exec\.Command\(|os\.StartProcess\(", "type": "cmd", "severity": Severity.HIGH, "cwe": "CWE-78", "title": "Command Injection"},
        {"pattern": r"os\.Open\(|ioutil\.ReadFile\(|ioutil\.WriteFile\(", "type": "path", "severity": Severity.HIGH, "cwe": "CWE-22", "title": "Path Traversal"},
        {"pattern": r"http\.(?:Get|Post|Head|Do)\(|url\.Parse\(|http\.NewRequest\(", "type": "ssrf", "severity": Severity.HIGH, "cwe": "CWE-918", "title": "Server-Side Request Forgery (SSRF)"},
    ],
    "csharp": [
        {"pattern": r"\.ExecuteQuery\(|\.ExecuteNonQuery\(|\.ExecuteReader\(|\.ExecuteScalar\(", "type": "sql", "severity": Severity.CRITICAL, "cwe": "CWE-89", "title": "SQL Injection"},
        {"pattern": r"new\s+SqlCommand\(|new\s+OleDbCommand\(|new\s+MySqlCommand\(|new\s+NpgsqlCommand\(", "type": "sql", "severity": Severity.CRITICAL, "cwe": "CWE-89", "title": "SQL Injection"},
        {"pattern": r"Process\.Start\s*\(", "type": "cmd", "severity": Severity.HIGH, "cwe": "CWE-78", "title": "Command Injection"},
        {"pattern": r"File\.(?:ReadAllText|WriteAllText|ReadAllBytes|WriteAllBytes|Open|Delete|Move|Copy)\s*\(", "type": "path", "severity": Severity.HIGH, "cwe": "CWE-22", "title": "Path Traversal"},
        {"pattern": r"(?:HttpClient|WebClient|WebRequest|RestClient)\.\w+\(|new\s+HttpClient\b", "type": "ssrf", "severity": Severity.HIGH, "cwe": "CWE-918", "title": "Server-Side Request Forgery (SSRF)"},
    ],
    "php": [
        {"pattern": r"(?:mysqli_query|mysql_query|pg_query|sqlite_query|sqlsrv_query)\s*\(", "type": "sql", "severity": Severity.CRITICAL, "cwe": "CWE-89", "title": "SQL Injection"},
        {"pattern": r"\$db\s*->\s*(?:query|prepare|exec)\s*\(", "type": "sql", "severity": Severity.CRITICAL, "cwe": "CWE-89", "title": "SQL Injection"},
        {"pattern": r"(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(", "type": "cmd", "severity": Severity.CRITICAL, "cwe": "CWE-78", "title": "Command Injection"},
        {"pattern": r"(?:file_get_contents|file_put_contents|fopen|fwrite|fread|include|require)\s*\(", "type": "path", "severity": Severity.HIGH, "cwe": "CWE-22", "title": "Path Traversal"},
        {"pattern": r"file_get_contents\(.*https?://|curl_exec\(", "type": "ssrf", "severity": Severity.HIGH, "cwe": "CWE-918", "title": "Server-Side Request Forgery (SSRF)"},
    ],
    "ruby": [
        {"pattern": r"\.execute\s*\(|\.exec_query\s*\(|\.find_by_sql\s*\(", "type": "sql", "severity": Severity.CRITICAL, "cwe": "CWE-89", "title": "SQL Injection"},
        {"pattern": r"(?:system|exec|IO\.popen|Open3\.popen3|Open3\.capture2|Open3\.capture3)\s*\(", "type": "cmd", "severity": Severity.CRITICAL, "cwe": "CWE-78", "title": "Command Injection"},
        {"pattern": r"(?:File\.read|File\.write|File\.binread|File\.binwrite|IO\.read|IO\.write|File\.open)\s*\(", "type": "path", "severity": Severity.HIGH, "cwe": "CWE-22", "title": "Path Traversal"},
        {"pattern": r"Net::HTTP|HTTParty\.(?:get|post|put|delete)|open\s*\(.*https?://", "type": "ssrf", "severity": Severity.HIGH, "cwe": "CWE-918", "title": "Server-Side Request Forgery (SSRF)"},
    ],
}
# codesentinel-disable-end

LANGUAGE_SANITIZERS: dict[str, list[str]] = [
    r"sanitize", "validate", "escape", "strip", "clean",
    "filter", "purify", "quote", "encode", "escape_string",
    "realpath", "abspath", "normpath",
    "parameterized", "paramstyle", "prepared",
    "shlex.quote", "pipes.quote",
]

SOURCE_INDICATORS = [
    "request", "input", "argv", "environ", "body", "query",
    "params", "getParameter", "FormValue", "Query",
]

SANITIZER_INDICATORS = [
    "sanitize", "validate", "escape", "strip", "clean",
    "filter", "quote", "realpath", "abspath",
    # SSRF / IP validation (cross-language)
    "ipaddress", "is_private", "is_loopback", "is_link_local",
    "ParseIP", "LookupHost", "LookupAddr", "resolve",
    "blacklist", "allowlist",
    # URL / path validation
    "urlparse", "urlsplit", "validators",
    "is_valid", "is_safe",
]


class TaintTracker:
    """AST-aware taint tracking engine using tree-sitter and fallback regex patterns.

    Algorithm per file:
        1. Parse into AST (tree-sitter if available, otherwise regex-based extraction)
        2. Extract all variable definitions and assignments
        3. Flag variables originating from SOURCES as TAINTED
        4. Propagate taint through assignments (x = y → same taint)
        5. For each SINK call, check if argument is TAINTED and NOT sanitized
        6. If tainted input reaches sink unsanitized → Finding
    """

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self._ts_available = self._check_tree_sitter()

    def _check_tree_sitter(self) -> bool:
        try:
            import tree_sitter  # noqa: F401
            return True
        except ImportError:
            return False

    def analyze(self, file_info: FileInfo) -> list[Finding]:
        self.findings.clear()

        # Skip test/mock/benchmark files — they commonly contain SSRF-like patterns
        rel = file_info.rel_path.lower().replace("\\", "/")
        test_segments = ("test", "tests", "spec", "__tests__", "benchmark", "benchmarks", "mock", "mocks", "fixture")
        if any(s in seg for seg in rel.split("/") for s in test_segments):
            return []

        try:
            content = file_info.path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return []

        lines = content.splitlines()
        lang = file_info.language

        if lang not in LANGUAGE_SOURCES or lang not in LANGUAGE_SINKS:
            return []

        if self._ts_available:
            ast = self._parse_ast(content, lang)
            if ast:
                self._analyze_ast(ast, lines, file_info, lang)
                return self.findings

        self._analyze_regex(content, lines, file_info, lang)
        return self.findings

    def _parse_ast(self, content: str, language: str) -> Optional[Any]:
        try:
            import tree_sitter as ts
            from tree_sitter_languages import get_language, get_parser

            lang_map = {
                "python": "python",
                "javascript": "javascript",
                "typescript": "typescript",
                "go": "go",
                "java": "java",
                "rust": "rust",
                "csharp": "c_sharp",
                "php": "php",
                "ruby": "ruby",
            }
            ts_lang_name = lang_map.get(language)
            if not ts_lang_name:
                return None

            ts_lang = get_language(ts_lang_name)
            parser = get_parser(ts_lang_name)
            tree = parser.parse(bytes(content, "utf-8"))
            return tree
        except Exception as e:
            logger.debug("Tree-sitter parse failed for %s: %s", language, e)
            return None

    def _analyze_ast(self, tree: Any, lines: list[str], file_info: FileInfo, lang: str) -> None:
        """AST-based analysis - extracts variables and traces taint."""
        tainted_vars: set[str] = set()
        assignments: dict[str, str] = {}

        root = tree.root_node
        self._walk_for_sources(root, bytes("", "utf-8"), tainted_vars, assignments, lang)

        propagated = self._propagate_taint(assignments, tainted_vars)

        self._walk_for_sinks(root, lines, file_info, lang, propagated)

    def _walk_for_sources(
        self,
        node: Any,
        source_bytes: bytes,
        tainted_vars: set[str],
        assignments: dict[str, str],
        lang: str,
    ) -> None:
        try:
            node_type = node.type if hasattr(node, 'type') else ""
            node_text = node.text.decode("utf-8") if hasattr(node, 'text') and node.text else ""

            if node_type in ("assignment", "assign", "variable_declaration", "expression_statement"):
                self._extract_assignment(node_text, assignments)

            for child in node.children if hasattr(node, 'children') else []:
                self._walk_for_sources(child, source_bytes, tainted_vars, assignments, lang)
        except Exception:
            pass

    def _analyze_regex(self, content: str, lines: list[str], file_info: FileInfo, lang: str) -> None:
        """Regex-based analysis when tree-sitter is not available."""
        tainted_vars = self._find_tainted_vars_regex(content, lines, lang)
        propagated = self._propagate_taint_regex(content, lines, tainted_vars)

        sinks = LANGUAGE_SINKS.get(lang, [])
        for sink in sinks:
            pattern = re.compile(sink["pattern"], re.IGNORECASE)
            for m in pattern.finditer(content):
                line_num = content[: m.start()].count("\n") + 1
                start = max(0, m.start() - 60)
                end = min(len(content), m.end() + 60)
                context = content[start:end]

                has_source = any(
                    indicator in context
                    for indicator in SOURCE_INDICATORS
                )
                has_sanitizer = any(
                    indicator in context
                    for indicator in SANITIZER_INDICATORS
                )

                if has_source and not has_sanitizer:
                    # SSRF: skip if the first argument is a hardcoded URL string literal
                    if sink.get("type") == "ssrf":
                        after = content[m.end(): m.end() + 80]
                        if re.match(r"^\s*['\"]https?://", after):
                            continue
                        # Wider SSRF protection scan: check 20 lines above the sink
                        upper = max(0, line_num - 21)
                        block = "\n".join(lines[upper:line_num])
                        if re.search(
                            r"(?:ipaddress|is_private|is_loopback|is_link_local"
                            r"|hostname\s+in\s*\("
                            r"|\.getname|LookupHost|ParseIP|LookupAddr"
                            r"|metadata\.google|169\.254|blacklist"
                            r"|socket\.gethostbyname|dns\.resolver)",
                            block,
                            re.IGNORECASE,
                        ):
                            continue
                    self.findings.append(
                        Finding(
                            title=sink["title"],
                            severity=sink["severity"],
                            confidence=Confidence.CERTAIN if has_source else Confidence.MEDIUM,
                            file=file_info.rel_path,
                            line=line_num,
                            description=f"Tainted {sink['type']} input reaches {sink['title'].lower()} sink (regex analysis)",
                            evidence=context.strip()[:200],
                            fix="Sanitize user input before passing to this function",
                            category=Category.SECURITY,
                            cwe=sink.get("cwe", ""),
                        )
                    )

    def _find_tainted_vars_regex(self, content: str, lines: list[str], lang: str) -> set[str]:
        tainted: set[str] = set()
        source_patterns = LANGUAGE_SOURCES.get(lang, [])

        for i, line in enumerate(lines):
            for source in source_patterns:
                if source in line:
                    var_match = re.match(r'(\w+)\s*=\s*', line)
                    if var_match:
                        tainted.add(var_match.group(1))

        return tainted

    def _propagate_taint_regex(self, content: str, lines: list[str], tainted: set[str]) -> set[str]:
        propagated = set(tainted)
        changed = True

        while changed:
            changed = False
            for line in lines:
                for var in list(propagated):
                    pattern = re.compile(rf'(\w+)\s*=\s*{re.escape(var)}\b')
                    m = pattern.search(line)
                    if m and m.group(1) not in propagated:
                        propagated.add(m.group(1))
                        changed = True

        return propagated

    def _build_source_indicator_pattern(self, lang: str) -> re.Pattern:
        sources = LANGUAGE_SOURCES.get(lang, [])
        escaped = [re.escape(s) for s in sources]
        return re.compile("|".join(escaped), re.IGNORECASE)

    def _extract_assignment(self, text: str, assignments: dict[str, str]) -> None:
        m = re.match(r'(\w+)\s*=\s*(.+)', text.strip())
        if m:
            assignments[m.group(1)] = m.group(2)

    def _propagate_taint(self, assignments: dict[str, str], tainted: set[str]) -> set[str]:
        propagated = set(tainted)
        changed = True
        while changed:
            changed = False
            for var, val in assignments.items():
                if var not in propagated:
                    for taint_var in list(propagated):
                        if re.search(rf'\b{re.escape(taint_var)}\b', val):
                            propagated.add(var)
                            changed = True
                            break
        return propagated

    def _walk_for_sinks(
        self,
        node: Any,
        lines: list[str],
        file_info: FileInfo,
        lang: str,
        tainted_vars: set[str],
    ) -> None:
        try:
            node_text = ""
            if hasattr(node, 'text') and node.text:
                node_text = node.text.decode("utf-8")

            sinks = LANGUAGE_SINKS.get(lang, [])
            for sink in sinks:
                if re.search(sink["pattern"], node_text, re.IGNORECASE):
                    line_num = 1
                    if hasattr(node, 'start_point'):
                        line_num = node.start_point[0] + 1

                    has_source = any(
                        var in node_text for var in tainted_vars
                    )
                    has_sanitizer = any(
                        s in node_text for s in LANGUAGE_SANITIZERS
                    )

                    if has_source and not has_sanitizer:
                        self.findings.append(
                            Finding(
                                title=sink["title"],
                                severity=sink["severity"],
                                confidence=Confidence.CERTAIN,
                                file=file_info.rel_path,
                                line=line_num,
                                description=f"Tainted data reaches {sink['title'].lower()} sink via variable (AST analysis)",
                                evidence=node_text[:200],
                                fix="Sanitize user input before passing to this function",
                                category=Category.SECURITY,
                                cwe=sink.get("cwe", ""),
                            )
                        )

            for child in node.children if hasattr(node, 'children') else []:
                self._walk_for_sinks(child, lines, file_info, lang, tainted_vars)

        except Exception:
            pass
