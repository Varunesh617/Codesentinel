from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

from packaging.version import Version, InvalidVersion

from codesentinel.models.finding import Category, Confidence, Finding, Severity
from codesentinel.utils.logger import logger


KNOWN_VULNERABLE: dict[str, list[str]] = {
    "lodash": ["<4.17.21", "Prototype pollution (CVE-2020-28502)"],
    "axios": ["<0.21.2", "Server-Side Request Forgery (CVE-2020-28168)"],
    "minimist": ["<1.2.6", "Prototype pollution (CVE-2021-44906)"],
    "node-forge": ["<1.3.0", "Prototype pollution (CVE-2022-24771)"],
    "ansi-regex": ["<5.0.1", "ReDoS (CVE-2021-3807)"],
    "tmpl": ["<1.0.5", "Prototype pollution (CVE-2020-28470)"],
    "underscore": ["<1.12.1", "Arbitrary code execution via template (CVE-2021-23358)"],
    "semver": ["<5.7.2", "ReDoS (CVE-2022-25883)"],
    "browserslist": ["<4.16.5", "ReDoS (CVE-2021-23364)"],
    "nth-check": ["<2.0.1", "Inefficient regex (CVE-2021-3803)"],
    "postcss": ["<8.2.13", "Regular expression (CVE-2021-23368)"],
    "request": ["*", "Deprecated package (no longer maintained)"],
    "gulp-util": ["*", "Deprecated package (no longer maintained)"],
    "left-pad": ["*", "Deprecated package (no longer maintained)"],
    "colors": ["<1.4.1", "Mutation of String prototype"],
    "faker": ["*", "Deprecated (use @faker-js/faker)"],
    "python-dateutil": ["<2.8.2", "ReDoS (CVE-2019-20907)"],
    "urllib3": ["<1.26.5", "Insecure HTTPS connection (CVE-2021-33503)"],
    "cryptography": ["<3.3.2", "Insecure TLS (CVE-2020-36242)"],
    "pillow": ["<8.1.1", "Buffer overflow (CVE-2021-25292)"],
    "jwt": ["*", "Unmaintained package (use PyJWT)"],
    "nokogiri": ["<1.13.6", "XML external entity injection (CVE-2021-41098)"],
    "rack": ["<2.2.4", "Possible information disclosure (CVE-2022-30122)"],
    "devise": ["<4.8.1", "Authentication bypass"],
    "rails": ["<6.1.7", "Multiple vulnerabilities (CVE-2022-32224)"],
    "log4j": ["<2.17.1", "JNDI injection / Log4Shell (CVE-2021-44228)"],
    "log4j-core": ["<2.17.1", "JNDI injection / Log4Shell (CVE-2021-44228)"],
    "jackson-databind": ["<2.13.2.2", "Deserialization vulnerability"],
    "spring-core": ["<5.3.18", "Spring4Shell (CVE-2022-22965)"],
    "spring-beans": ["<5.3.18", "Spring4Shell (CVE-2022-22965)"],
    "nancy": ["<2.5.0", "Request validation bypass"],
}

ABANDONED_PACKAGES = {
    "request", "gulp-util", "left-pad", "faker", "jwt", "bower", "grunt",
    "coffeescript", "socket.io", "momentjs", "forever",
    "rickshaw", "jquery-migrate", "jquery-ui", "prototypejs",
}


def _fetch_osv_vulnerabilities(package_name: str, ecosystem: str) -> list[dict]:
    """Query OSV.dev API for known vulnerabilities on a package."""
    import urllib.request

    url = "https://api.osv.dev/v1/query"
    payload = json.dumps({"package": {"name": package_name, "ecosystem": ecosystem}}).encode()
    try:
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
            return data.get("vulns", [])
    except Exception:
        return []


def _strip_version_prefix(version: str) -> str:
    version = version.strip()
    for prefix in [">=", "<=", "!=", "==", ">", "<", "~", "^", "=", "v", "V"]:
        if version.startswith(prefix):
            version = version[len(prefix):].strip()
    return version


def _parse_version(version: str) -> Optional[Version]:
    try:
        return Version(_strip_version_prefix(version))
    except InvalidVersion:
        return None


_GIT_HASH_RE = re.compile(r'^[a-f0-9]{40,}$')


def _is_version_affected(installed: str, introduced: str, fixed: str) -> bool:
    installed_v = _parse_version(installed)
    if installed_v is None:
        return True  # can't parse, report as vulnerable (safe side)
    intro_v = _parse_version(introduced) if introduced else None
    fixed_v = _parse_version(fixed) if fixed else None

    if intro_v and installed_v < intro_v:
        return False  # installed before vulnerability was introduced
    if fixed_v:
        return installed_v < fixed_v  # affected if installed < fixed
    # If fixed version is a git hash and installed is a real version, assume patched
    if fixed and _GIT_HASH_RE.match(fixed):
        return False  # real version likely includes the commit-hash-only fix
    return True  # within vulnerable range


def _check_constraint(installed: str, constraint: str) -> bool:
    """Check if installed version satisfies a constraint like '<4.17.21'."""
    m = re.match(r'([<>=!]+)\s*([\w.*]+)', constraint)
    if not m:
        return True
    op, ver = m.group(1), m.group(2)
    installed_v = _parse_version(installed)
    constraint_v = _parse_version(ver)
    if installed_v is None or constraint_v is None:
        return True
    if op == '<':
        return installed_v < constraint_v
    elif op == '<=':
        return installed_v <= constraint_v
    elif op == '>':
        return installed_v > constraint_v
    elif op == '>=':
        return installed_v >= constraint_v
    elif op == '==':
        return installed_v == constraint_v
    return True


class DependencyAuditor:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.findings: list[Finding] = []
        self.dependencies: list[dict] = []
        self._parsed_files: set[str] = set()
        self._use_osv: bool = True

    def audit(self, use_osv: bool = True) -> list[dict]:
        self._use_osv = use_osv
        self._parse_requirements_txt()
        self._parse_pyproject_toml()
        self._parse_package_json()
        self._parse_cargo_toml()
        self._parse_go_mod()
        self._parse_gemfile()
        self._parse_pom_xml()
        self._parse_packages_config()
        self._deduplicate()
        return self.dependencies

    def _add_finding(
        self,
        title: str,
        description: str,
        severity: Severity,
        file: str,
        package: str,
        version: str = "",
        fix: str = "",
        evidence: str = "",
    ) -> None:
        self.findings.append(
            Finding(
                title=title,
                severity=severity,
                confidence=Confidence.HIGH if severity in {Severity.CRITICAL, Severity.HIGH} else Confidence.MEDIUM,
                file=file,
                line=1,
                description=description,
                evidence=evidence or f"Package: {package}, Version: {version}",
                fix=fix,
                category=Category.DEPENDENCY,
            )
        )

    def _normalize_name(self, name: str) -> str:
        return name.lower().strip()

    def _parse_requirements_txt(self) -> None:
        req_file = self.root / "requirements.txt"
        if not req_file.exists():
            return

        with req_file.open(encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                m = re.match(r"([\w\-_.]+)\s*(?:[><=!~]+\s*([\w.*]+))?", line)
                if m:
                    name = self._normalize_name(m.group(1))
                    version = m.group(2) or "any"
                    self._check_package(name, version, "requirements.txt", "PyPI")

    def _parse_pyproject_toml(self) -> None:
        pyproject = self.root / "pyproject.toml"
        if not pyproject.exists():
            return

        try:
            with pyproject.open("rb") as f:
                data = tomllib.load(f)
        except Exception:
            return

        deps = (
            data.get("project", {}).get("dependencies", [])
            or data.get("project", {}).get("optional-dependencies", {}).get("dev", [])
            or []
        )
        for dep in deps:
            if isinstance(dep, str):
                m = re.match(r"([\w\-_.]+)\s*(?:([><=!~]+)\s*([\w.*]+))?", dep)
                if m:
                    name = self._normalize_name(m.group(1))
                    ver = f"{m.group(2) or ''}{m.group(3) or ''}" if m.group(2) else "any"
                    self._check_package(name, ver, "pyproject.toml", "PyPI")

    def _parse_package_json(self) -> None:
        pkg_json = self.root / "package.json"
        if not pkg_json.exists():
            return

        try:
            with pkg_json.open(encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return

        for section in ["dependencies", "devDependencies", "peerDependencies"]:
            deps = data.get(section, {})
            for name, version in deps.items():
                self._check_package(self._normalize_name(name), version, "package.json", "npm")

    def _parse_cargo_toml(self) -> None:
        cargo = self.root / "Cargo.toml"
        if not cargo.exists():
            return

        try:
            with cargo.open("rb") as f:
                data = tomllib.load(f)
        except Exception:
            return

        deps = data.get("dependencies", {})
        if isinstance(deps, dict):
            for name, info in deps.items():
                if isinstance(info, str):
                    self._check_package(self._normalize_name(name), info, "Cargo.toml", "crates.io")
                elif isinstance(info, dict) and "version" in info:
                    self._check_package(self._normalize_name(name), info["version"], "Cargo.toml", "crates.io")

    def _parse_go_mod(self) -> None:
        go_mod = self.root / "go.mod"
        if not go_mod.exists():
            return

        with go_mod.open(encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = re.match(r"\s+([\w\-./]+)\s+(v[\w.]+)", line)
                if m:
                    name = self._normalize_name(m.group(1))
                    version = m.group(2)
                    self._check_package(name, version, "go.mod", "Go")

    def _parse_gemfile(self) -> None:
        gemfile = self.root / "Gemfile"
        if not gemfile.exists():
            return

        with gemfile.open(encoding="utf-8", errors="ignore") as f:
            for line in f:
                stripped = line.strip()
                m = re.match(r'gem\s+["\']([\w\-_.]+)["\'],?\s*(?:["\']([>\~=< ]*[\w.]+)["\'])?', stripped)
                if m:
                    name = self._normalize_name(m.group(1))
                    version = m.group(2) or "any"
                    self._check_package(name, version, "Gemfile", "RubyGems")

    def _parse_pom_xml(self) -> None:
        pom = self.root / "pom.xml"
        if not pom.exists():
            return

        try:
            tree = ET.parse(pom)
            root = tree.getroot()
            ns = {"m": "http://maven.apache.org/POM/4.0.0"}
            for dep in root.iter("{http://maven.apache.org/POM/4.0.0}dependency"):
                artifact = dep.find("m:artifactId", ns)
                version = dep.find("m:version", ns)
                if artifact is not None and artifact.text:
                    name = self._normalize_name(artifact.text)
                    ver = version.text if version is not None else "any"
                    self._check_package(name, ver, "pom.xml", "Maven")
        except Exception:
            pass

    def _parse_packages_config(self) -> None:
        packages_config = self.root / "packages.config"
        if not packages_config.exists():
            return

        try:
            tree = ET.parse(packages_config)
            root = tree.getroot()
            for pkg in root.iter("package"):
                name = pkg.get("id", "")
                version = pkg.get("version", "any")
                if name:
                    self._check_package(self._normalize_name(name), version, "packages.config", "NuGet")
        except Exception:
            pass

    def _check_package(self, name: str, version: str, source_file: str, ecosystem: str = "") -> None:
        if name not in self._parsed_files:
            self._parsed_files.add(source_file)

        dep_entry = {
            "name": name, "version": version, "source": source_file,
            "vulnerable": False, "abandoned": False,
        }
        self.dependencies.append(dep_entry)

        name_lower = self._normalize_name(name)
        if name_lower in KNOWN_VULNERABLE:
            info = KNOWN_VULNERABLE[name_lower]
            constraint = info[0]
            if constraint != "*" and not _check_constraint(version, constraint):
                pass  # already patched — skip
            else:
                dep_entry["vulnerable"] = True
                dep_entry["vulnerability"] = info[1]
                sev = Severity.HIGH if "CVE" in info[1] else Severity.MEDIUM
                self._add_finding(
                    title="Vulnerable Dependency",
                    description=f"Known vulnerability in {name}: {info[1]}",
                    severity=sev,
                    file=source_file,
                    package=name,
                    version=version,
                    fix=f"Update {name} to {info[0]} or later",
                )

        if name_lower in ABANDONED_PACKAGES:
            dep_entry["abandoned"] = True
            self._add_finding(
                title="Abandoned/Deprecated Package",
                description=f"Package '{name}' is abandoned or deprecated",
                severity=Severity.MEDIUM,
                file=source_file,
                package=name,
                version=version,
                fix=f"Migrate to a maintained alternative for '{name}'",
            )

        if self._use_osv and ecosystem:
            osv_vulns = _fetch_osv_vulnerabilities(name, ecosystem)
            if osv_vulns:
                reported = 0
                for vuln in osv_vulns:
                    if reported >= 3:
                        break
                    vuln_id = vuln.get("id", "unknown")
                    summary = vuln.get("summary", "")[:200]
                    # Extract version events from OSV response
                    events = []
                    affected = vuln.get("affected", [])
                    if affected:
                        ranges = affected[0].get("ranges", [])
                        if ranges:
                            events = ranges[0].get("events", [])
                    introduced = next((e["introduced"] for e in events if "introduced" in e), "")
                    fixed = next((e["fixed"] for e in events if "fixed" in e), "")
                    # Skip advisories with no known fix version — no actionable upgrade path
                    if not fixed:
                        continue
                    # Skip if the installed version is already patched
                    if not _is_version_affected(version, introduced, fixed):
                        continue
                    reported += 1
                    if dep_entry.get("vulnerable") is False:
                        dep_entry["vulnerable"] = True
                        dep_entry["vulnerability"] = ""
                    vuln_count = dep_entry["vulnerability"]
                    new_count = (vuln_count.split(" ")[0] if vuln_count else "0")
                    dep_entry["vulnerability"] = f"{int(new_count) + 1 if new_count.isdigit() else 1} advisory(ies) from OSV.dev"
                    evidence = f"Package: {name}, Version: {version}, Fixed: {fixed}"
                    self._add_finding(
                        title=f"OSV Advisory: {vuln_id}",
                        description=summary or f"OSV.dev advisory in {name}",
                        severity=Severity.HIGH,
                        file=source_file,
                        package=name,
                        version=version,
                        evidence=evidence,
                        fix=f"Update {name} to {fixed}",
                    )

    def _deduplicate(self) -> None:
        seen = set()
        unique = []
        for dep in self.dependencies:
            key = (dep["name"], dep["version"])
            if key not in seen:
                seen.add(key)
                unique.append(dep)
            else:
                self._add_finding(
                    title="Duplicate Dependency",
                    description=f"Duplicate dependency: {dep['name']} appears multiple times",
                    severity=Severity.LOW,
                    file=dep["source"],
                    package=dep["name"],
                    version=dep["version"],
                    fix="Consolidate duplicate dependency declarations",
                )
        self.dependencies = unique
