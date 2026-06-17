"""Curated repository database for mining security patterns."""

from __future__ import annotations

VULNERABLE_REPOS: list[dict] = [
    # ── Python ──────────────────────────────────────────────
    {"repo": "django/django",                 "lang": "python", "tags": ["security", "web", "framework"], "cves": ["CVE-2020-13596", "CVE-2021-3281", "CVE-2022-34265"]},
    {"repo": "flask/flask",                   "lang": "python", "tags": ["security", "web", "framework"], "cves": []},
    {"repo": "pallets/werkzeug",              "lang": "python", "tags": ["security", "web"], "cves": ["CVE-2019-14806", "CVE-2023-25577"]},
    {"repo": "psf/requests",                  "lang": "python", "tags": ["security", "http"], "cves": ["CVE-2018-18074"]},
    {"repo": "pallets/jinja",                 "lang": "python", "tags": ["security", "templating"], "cves": ["CVE-2019-10906", "CVE-2024-32476"]},
    {"repo": "encode/django-rest-framework",  "lang": "python", "tags": ["security", "api"], "cves": ["CVE-2020-25620", "CVE-2023-31047"]},
    {"repo": "fastapi/fastapi",               "lang": "python", "tags": ["security", "api"], "cves": []},
    {"repo": "tiangolo/fastapi",              "lang": "python", "tags": ["security", "api"], "cves": []},
    {"repo": "sqlalchemy/sqlalchemy",         "lang": "python", "tags": ["security", "database"], "cves": ["CVE-2019-7164"]},
    {"repo": "bottlepy/bottle",               "lang": "python", "tags": ["security", "web"], "cves": ["CVE-2020-28473"]},
    {"repo": "aio-libs/aiohttp",              "lang": "python", "tags": ["security", "async", "web"], "cves": ["CVE-2021-21330", "CVE-2023-47627"]},
    {"repo": "paramiko/paramiko",             "lang": "python", "tags": ["security", "ssh"], "cves": ["CVE-2018-7750", "CVE-2022-24302"]},
    {"repo": "cryptography/python-cryptography", "lang": "python", "tags": ["crypto"], "cves": ["CVE-2020-36242", "CVE-2023-49083"]},
    {"repo": "pypa/warehouse",                "lang": "python", "tags": ["security", "web"], "cves": ["CVE-2020-29574", "CVE-2023-49063"]},

    # ── JavaScript / TypeScript ────────────────────────────
    {"repo": "expressjs/express",             "lang": "javascript", "tags": ["security", "web", "framework"], "cves": ["CVE-2022-24999", "CVE-2024-29041"]},
    {"repo": "lodash/lodash",                 "lang": "javascript", "tags": ["security", "utility"], "cves": ["CVE-2020-28502", "CVE-2021-23337"]},
    {"repo": "axios/axios",                   "lang": "javascript", "tags": ["security", "http"], "cves": ["CVE-2020-28168", "CVE-2021-3749"]},
    {"repo": "socketio/socket.io",            "lang": "javascript", "tags": ["security", "websocket"], "cves": ["CVE-2020-26770", "CVE-2023-32695"]},
    {"repo": "mozilla/nunjucks",              "lang": "javascript", "tags": ["security", "templating"], "cves": []},
    {"repo": "sequelize/sequelize",           "lang": "javascript", "tags": ["security", "orm"], "cves": ["CVE-2023-22578", "CVE-2024-32476"]},
    {"repo": "vercel/next.js",                "lang": "typescript", "tags": ["security", "web", "framework"], "cves": ["CVE-2024-34351", "CVE-2024-47831"]},
    {"repo": "nestjs/nest",                   "lang": "typescript", "tags": ["security", "web", "framework"], "cves": []},
    {"repo": "nodejs/node",                   "lang": "javascript", "tags": ["security", "runtime"], "cves": ["CVE-2021-22930", "CVE-2022-32212"]},
    {"repo": "moment/moment",                 "lang": "javascript", "tags": ["security", "date"], "cves": ["CVE-2022-24785", "CVE-2023-25345"]},
    {"repo": "strapi/strapi",                 "lang": "javascript", "tags": ["security", "cms"], "cves": ["CVE-2023-34092", "CVE-2023-34230"]},

    # ── Go ─────────────────────────────────────────────────
    {"repo": "gin-gonic/gin",                 "lang": "go", "tags": ["security", "web", "framework"], "cves": ["CVE-2023-26125", "CVE-2024-24783"]},
    {"repo": "golang/go",                     "lang": "go", "tags": ["security", "runtime"], "cves": ["CVE-2021-3115", "CVE-2022-29526"]},
    {"repo": "gorilla/mux",                   "lang": "go", "tags": ["security", "web"], "cves": []},
    {"repo": "labstack/echo",                 "lang": "go", "tags": ["security", "web", "framework"], "cves": ["CVE-2024-25619"]},
    {"repo": "hashicorp/vault",               "lang": "go", "tags": ["security", "secrets"], "cves": ["CVE-2023-7100", "CVE-2024-7594"]},
    {"repo": "kubernetes/kubernetes",         "lang": "go", "tags": ["security", "orchestration"], "cves": ["CVE-2020-8554", "CVE-2023-2727"]},

    # ── Java ───────────────────────────────────────────────
    {"repo": "spring-projects/spring-framework", "lang": "java", "tags": ["security", "web", "framework"], "cves": ["CVE-2022-22965", "CVE-2024-22262"]},
    {"repo": "spring-projects/spring-boot",      "lang": "java", "tags": ["security", "web"], "cves": ["CVE-2023-20883", "CVE-2024-22262"]},
    {"repo": "apache/logging-log4j2",            "lang": "java", "tags": ["security", "logging"], "cves": ["CVE-2021-44228", "CVE-2021-45046"]},
    {"repo": "apache/struts",                    "lang": "java", "tags": ["security", "web"], "cves": ["CVE-2017-5638", "CVE-2023-50164"]},
    {"repo": "elastic/elasticsearch",            "lang": "java", "tags": ["security", "search"], "cves": ["CVE-2021-22144", "CVE-2024-23451"]},

    # ── Rust ───────────────────────────────────────────────
    {"repo": "actix/actix-web",               "lang": "rust", "tags": ["security", "web", "framework"], "cves": []},
    {"repo": "serde-rs/serde",                "lang": "rust", "tags": ["security", "serialization"], "cves": []},
    {"repo": "hyperium/hyper",                "lang": "rust", "tags": ["security", "http"], "cves": []},

    # ── Security training / deliberately vulnerable ────────
    {"repo": "WebGoat/WebGoat",               "lang": "java", "tags": ["training", "security"], "cves": []},
    {"repo": "OWASP/NodeGoat",                "lang": "javascript", "tags": ["training", "security"], "cves": []},
    {"repo": "WebGoat/WebGoat.NET",           "lang": "csharp", "tags": ["training", "security"], "cves": []},
    {"repo": "opensecset/goat",               "lang": "go", "tags": ["training", "security"], "cves": []},
    {"repo": "anuragkroy/python-goat",         "lang": "python", "tags": ["training", "security"], "cves": []},
]

SECURITY_KEYWORDS = [
    "security", "fix", "vulnerability", "CVE", "injection",
    "XSS", "SQL", "RCE", "command", "traversal",
    "deserialization", "authentication", "authorization",
    "secret", "token", "XSS", "CSRF", "SSRF",
    "buffer overflow", "memory leak", "use after free",
    "prototype pollution", "privilege escalation",
    "sandbox escape", "path traversal", "open redirect",
    "race condition", "timing attack", "XXE",
]

SECURITY_CATEGORY_KEYWORDS: dict[str, list[str]] = {
    "sql_injection": ["sql", "sqli", "injection", "database", "query", "parameterized"],
    "command_injection": ["command", "shell", "exec", "subprocess", "RCE", "code execution"],
    "path_traversal": ["path", "traversal", "directory", "file", "readfile", "LFI"],
    "xss": ["xss", "cross-site", "cross site", "script", "sanitize"],
    "ssrf": ["ssrf", "server-side", "request forgery"],
    "open_redirect": ["redirect", "open redirect", "forward"],
    "insecure_deserialization": ["deserialization", "pickle", "serialize"],
    "hardcoded_secret": ["secret", "hardcode", "credential", "token leak", "api key"],
    "weak_crypto": ["crypto", "encryption", "hash", "md5", "sha1", "ssl", "tls"],
    "missing_auth": ["authentication", "auth bypass", "unauthorized", "permission"],
    "prototype_pollution": ["prototype", "pollution", "__proto__"],
    "code_quality": ["code quality", "lint", "complexity", "duplicate", "dead code"],
}
