from __future__ import annotations

import concurrent.futures
import shutil
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.syntax import Syntax
from rich.panel import Panel

from codesentinel.analyzers.architecture import ArchitectureAnalyzer
from codesentinel.fix.evaluation import evaluate_fix, log_fix_experiment
from codesentinel.analyzers.quality import QualityAnalyzer
from codesentinel.analyzers.secrets import SecretDetector
from codesentinel.cache.cache import ScanCache
from codesentinel.dependency.auditor import DependencyAuditor
from codesentinel.models.config import Config, FixConfig, ScanConfig
from codesentinel.models.finding import Finding, Severity
from codesentinel.models.report import FileHotspot, Report, ReportSummary, SeverityDistribution
from codesentinel.scanners.discovery import RepoDiscovery
from codesentinel.scanners.git_diff import get_changed_files, get_changed_lines, is_git_repo
from codesentinel.parsers.python_parser import PythonParser
from codesentinel.parsers.js_ts_parser import JSTSparser
from codesentinel.parsers.go_parser import GoParser
from codesentinel.parsers.java_parser import JavaParser
from codesentinel.parsers.csharp_parser import CSharpParser
from codesentinel.parsers.php_parser import PHPParser
from codesentinel.parsers.ruby_parser import RubyParser
from codesentinel.parsers.rust_parser import RustParser
from codesentinel.plugins.plugin_manager import PluginManager
from codesentinel.scanners.walker import FileWalker
from codesentinel.utils.logger import logger
from codesentinel.utils.suppression import SuppressionChecker

console = Console()


class Scanner:
    def __init__(
        self,
        config: ScanConfig,
        app_config: Optional[Config] = None,
    ) -> None:
        from codesentinel.fix.cache import FixCache

        self.config = config
        self.app_config = app_config or Config.load()
        self.cache = ScanCache(Path(self.app_config.cache_dir))
        self.cache._scan_path = config.path  # For scoped cache keys
        self.fix_cache = FixCache(Path(self.app_config.cache_dir))
        self.findings: list[Finding] = []
        self.dependencies: list[dict] = []
        self.scan_id = str(uuid.uuid4())[:8]
        self._start_time: float = 0.0
        self._fix_engine = None
        self._changed_lines_map: dict[str, set[int]] = {}
        self.plugin_manager: Optional[PluginManager] = None
        if self.app_config.plugin_dirs:
            dirs = [Path(d) for d in self.app_config.plugin_dirs]
            self.plugin_manager = PluginManager(dirs)
            self.plugin_manager.discover_and_load()

    def scan(self) -> Report:
        self._start_time = time.time()
        logger.info("Starting CodeSentinel scan (id=%s)", self.scan_id)

        discovery = RepoDiscovery(self.config.path, self.config.exclude)
        walker = FileWalker(discovery)
        files = walker.walk()

        # Git diff mode: filter to only changed files
        if self.config.diff and is_git_repo(self.config.path):
            changed = get_changed_files(self.config.path, self.config.diff_branch)
            if changed:
                changed_set = set(changed)
                files = [f for f in files if f.rel_path in changed_set]
                for f in files:
                    self._changed_lines_map[f.rel_path] = get_changed_lines(
                        self.config.path, f.rel_path.replace("\\", "/"), self.config.diff_branch
                    )
                logger.info("Diff mode: %d files changed since %s", len(files), self.config.diff_branch)

        languages = discovery.detect_languages()
        frameworks = discovery.detect_frameworks()

        from codesentinel.analyzers.frameworks import FrameworkManager
        fw_manager = FrameworkManager(self.config.path, frameworks) if frameworks else None

        self._parse_files(files)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:

            if not self.config.incremental:
                is_arch = self.config.arch_only
                task = progress.add_task("Scanning for vulnerabilities...", total=8 if not is_arch else 5)

                supported = [f for f in files if self._is_supported(f.language)]
                iac_files = [f for f in files if f.path.suffix in (".tf", ".tf.json")]
                max_workers = self.config.threads or 4

                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                    progress.update(task, description="Running security analysis...")
                    from codesentinel.analyzers.security import SecurityAnalyzer
                    sec_futures = {pool.submit(SecurityAnalyzer(fw_manager, arch_mode=is_arch).analyze, f): f for f in supported}
                    for future in concurrent.futures.as_completed(sec_futures):
                        self.findings.extend(future.result())
                    progress.advance(task)

                    if not is_arch:
                        progress.update(task, description="Running quality analysis...")
                        qa_futures = {pool.submit(QualityAnalyzer().analyze, f): f for f in supported}
                        for future in concurrent.futures.as_completed(qa_futures):
                            self.findings.extend(future.result())
                        progress.advance(task)
                    else:
                        progress.advance(task)

                    progress.update(task, description="Running architecture analysis...")
                    arch = ArchitectureAnalyzer()
                    arch_futures = {pool.submit(arch.analyze, f): f for f in supported}
                    for future in concurrent.futures.as_completed(arch_futures):
                        future.result()
                    self.findings.extend(arch.finalize())
                    progress.advance(task)

                    progress.update(task, description="Scanning for secrets...")
                    def _scan_secrets(f):
                        sd = SecretDetector(arch_mode=is_arch)
                        sd.analyze(f)
                        return sd.findings
                    secr_futures = {pool.submit(_scan_secrets, f): f for f in supported}
                    for future in concurrent.futures.as_completed(secr_futures):
                        self.findings.extend(future.result())
                    progress.advance(task)

                    progress.update(task, description="Scanning IaC configurations...")
                    from codesentinel.analyzers.iac import IacAnalyzer
                    iac_analyzer = IacAnalyzer()
                    iac_futures = {pool.submit(iac_analyzer.analyze, f.path): f for f in iac_files}
                    for future in concurrent.futures.as_completed(iac_futures):
                        self.findings.extend(future.result())
                    progress.advance(task)

                if not is_arch:
                    # Plugin hooks (skipped in arch-only mode)
                    if self.plugin_manager and self.plugin_manager.plugins:
                        progress.update(task, description="Running plugin analyzers...")
                        for f in supported:
                            try:
                                content_lines = f.path.read_text(encoding="utf-8", errors="ignore").splitlines()
                                self.findings.extend(self.plugin_manager.run_analyze_file(f, content_lines))
                            except Exception:
                                pass
                        self.findings.extend(self.plugin_manager.run_finalize())
                        progress.advance(task)
                else:
                    progress.advance(task)

                progress.update(task, description="Running architectural config analysis...")
                from codesentinel.analyzers.shannon_arch import ShannonArchAnalyzer
                shannon = ShannonArchAnalyzer(self.config.path)
                try:
                    arch_findings = shannon.run()
                    self.findings.extend(arch_findings)
                    if arch_findings:
                        logger.info("Shannon arch analysis: %d findings", len(arch_findings))
                except Exception as e:
                    logger.debug("Shannon arch analysis error: %s", e)
                progress.advance(task)

                progress.update(task, description="Auditing dependencies...")
                dep_auditor = DependencyAuditor(self.config.path)
                self.dependencies = dep_auditor.audit(use_osv=self.config.use_osv)
                self.findings.extend(dep_auditor.findings)
                progress.advance(task)
            else:
                self._incremental_scan(files)

        # Deduplicate findings by (file, line, title) — keep the first occurrence
        seen = set()
        unique = []
        for f in self.findings:
            key = (f.file, f.line, f.title)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.findings = unique

        # Apply inline suppression comments
        sup_checker = SuppressionChecker()
        before = len(self.findings)
        self.findings = [
            f for f in self.findings
            if not sup_checker.is_suppressed(f, self.config.path / f.file)
        ]
        suppressed = before - len(self.findings)
        if suppressed:
            logger.info("Suppressed %d findings via inline comments", suppressed)

        # Filter by changed lines in diff mode
        if self._changed_lines_map:
            filtered = []
            for f in self.findings:
                changed = self._changed_lines_map.get(f.file, set())
                if not changed or f.line in changed:
                    filtered.append(f)
            self.findings = filtered

        # Apply baseline suppression (skip previously-known findings)
        if self.config.baseline:
            from codesentinel.utils.baseline import filter_baseline
            self.findings = filter_baseline(self.findings, self.config.baseline)

        self.cache.save_scan_metadata(self.scan_id, files)
        self._cloud_scan()
        report = self._build_report(files, languages, frameworks)
        self.cache.close()
        return report

    def _cloud_scan(self) -> None:
        providers = self.config.cloud_providers
        if not providers:
            return

        for name in providers:
            name = name.strip().lower()
            if name == "aws":
                self._run_aws_scan()
            elif name == "digitalocean":
                self._run_do_scan()
            else:
                logger.warning("Unknown cloud provider: %s", name)

    def _run_aws_scan(self) -> None:
        try:
            from codesentinel.cloud.aws import AWSProvider
            provider = AWSProvider(
                regions=self.app_config.cloud.aws_regions if hasattr(self.app_config, "cloud") else None,
            )
            if not provider.is_available():
                logger.warning("AWS provider not available (set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)")
                return
            findings = provider.scan()
            self.findings.extend(findings)
            logger.info("Cloud scan (AWS): %d findings", len(findings))
        except ImportError:
            logger.warning("boto3 not installed. Run: pip install codesentinel[cloud]")
        except Exception as e:
            logger.debug("AWS cloud scan failed: %s", e)

    def _run_do_scan(self) -> None:
        try:
            from codesentinel.cloud.digitalocean import DigitalOceanProvider
            provider = DigitalOceanProvider(
                checks=self.app_config.cloud.do_checks if hasattr(self.app_config, "cloud") else None,
            )
            if not provider.is_available():
                logger.warning("DigitalOcean provider not available (set DO_API_TOKEN)")
                return
            findings = provider.scan()
            self.findings.extend(findings)
            logger.info("Cloud scan (DigitalOcean): %d findings", len(findings))
        except ImportError:
            logger.warning("requests library required for DigitalOcean scanning")
        except Exception as e:
            logger.debug("DigitalOcean cloud scan failed: %s", e)

    _PARSER_MAP: dict[str, object] = {
        "python": PythonParser(),
        "javascript": JSTSparser(),
        "typescript": JSTSparser(),
        "go": GoParser(),
        "java": JavaParser(),
        "csharp": CSharpParser(),
        "php": PHPParser(),
        "ruby": RubyParser(),
        "rust": RustParser(),
    }

    def _parse_files(self, files) -> None:
        for f in files:
            parser = self._PARSER_MAP.get(f.language)
            if parser is None:
                continue
            try:
                content = f.path.read_text(encoding="utf-8", errors="ignore")
                parsed = parser.parse(content, f.path)
                f.parsed_data = {
                    "imports": parser.extract_imports(content),
                    "functions": parser.extract_functions(content),
                    "classes": parser.extract_classes(content),
                    "tree": parsed,
                }
            except Exception:
                pass

    def _is_supported(self, language: str) -> bool:
        return language in {
            "python",
            "javascript",
            "typescript",
            "go",
            "java",
            "rust",
            "csharp",
            "php",
            "ruby",
            "kotlin",
            "swift",
            "scala",
            "sql",
            "html",
            "css",
            "yaml",
            "docker",
            "terraform",
            "perl",
            "lua",
            "r",
            "dart",
            "elixir",
            "clojure",
            "haskell",
            "erlang",
            "c",
            "cpp",
            "crystal",
            "zig",
            "nim",
        }

    def _incremental_scan(self, files) -> None:
        is_arch = self.config.arch_only
        changed_files = self.cache.get_changed_files(files)
        if not changed_files:
            logger.info("No files changed since last scan")
            return
        logger.info("Incremental scan: %d files changed", len(changed_files))

        from codesentinel.analyzers.security import SecurityAnalyzer
        from codesentinel.analyzers.shannon_arch import ShannonArchAnalyzer
        security = SecurityAnalyzer(arch_mode=is_arch)
        quality = QualityAnalyzer()
        arch = ArchitectureAnalyzer()
        secrets = SecretDetector(arch_mode=is_arch)
        shannon = ShannonArchAnalyzer(self.config.path)

        plugin_inc_findings: list[Finding] = []
        for f in changed_files:
            if self._is_supported(f.language):
                self.findings.extend(security.analyze(f))
                if not is_arch:
                    self.findings.extend(quality.analyze(f))
                arch.analyze(f)
                secrets.analyze(f)

                if not is_arch and self.plugin_manager and self.plugin_manager.plugins:
                    try:
                        cl = f.path.read_text(encoding="utf-8", errors="ignore").splitlines()
                        plugin_inc_findings.extend(self.plugin_manager.run_analyze_file(f, cl))
                    except Exception:
                        pass

        if not is_arch:
            if plugin_inc_findings:
                self.findings.extend(plugin_inc_findings)
            if self.plugin_manager and self.plugin_manager.plugins:
                self.findings.extend(self.plugin_manager.run_finalize())
        self.findings.extend(secrets.findings)

        try:
            arch_findings = shannon.run()
            self.findings.extend(arch_findings)
        except Exception as e:
            logger.debug("Shannon arch analysis error: %s", e)

        dep_auditor = DependencyAuditor(self.config.path)
        self.dependencies = dep_auditor.audit(use_osv=self.config.use_osv)
        self.findings.extend(dep_auditor.findings)

    def _build_report(
        self,
        files,
        languages: dict[str, int],
        frameworks: list[str],
    ) -> Report:
        duration = int((time.time() - self._start_time) * 1000)

        dist = SeverityDistribution()
        for f in self.findings:
            if f.severity == Severity.CRITICAL:
                dist.critical += 1
            elif f.severity == Severity.HIGH:
                dist.high += 1
            elif f.severity == Severity.MEDIUM:
                dist.medium += 1
            elif f.severity == Severity.LOW:
                dist.low += 1
            elif f.severity == Severity.INFO:
                dist.informational += 1

        file_scores: dict[str, dict] = {}
        for f in self.findings:
            if f.file not in file_scores:
                file_scores[f.file] = {"count": 0, "score": 0.0, "top": "informational"}
            file_scores[f.file]["count"] += 1
            file_scores[f.file]["score"] += f.risk_score
            if f.severity.value == "critical":
                file_scores[f.file]["top"] = "critical"
            elif f.severity.value == "high" and file_scores[f.file]["top"] != "critical":
                file_scores[f.file]["top"] = "high"

        hotspots = [
            FileHotspot(file=k, finding_count=v["count"], risk_score=v["score"], top_severity=v["top"])
            for k, v in sorted(file_scores.items(), key=lambda x: x[1]["score"], reverse=True)[:20]
        ]

        summary = ReportSummary(
            scan_id=self.scan_id,
            timestamp=datetime.now(),
            duration_ms=duration,
            files_scanned=len(files),
            dirs_scanned=len({f.path.parent for f in files}),
            total_findings=len(self.findings),
            severity_distribution=dist,
            languages=languages,
            frameworks=frameworks,
        )

        if self.config.strict:
            findings = [f for f in self.findings if f.severity in {Severity.CRITICAL, Severity.HIGH}]
        else:
            findings = self.findings

        return Report(
            summary=summary,
            findings=findings,
            file_hotspots=hotspots,
            dependencies=self.dependencies,
        )

    def fix(self, findings: Optional[list[Finding]] = None) -> list[Finding]:
        targets = findings or self.findings
        if not targets:
            logger.info("No findings to fix")
            return []

        self._init_fix_engine()
        if self._fix_engine is None:
            logger.error("Fix engine not available (no AI provider configured)")
            return []

        fixable = [f for f in targets if f.category in {
            "security", "secrets", "quality", "dependency", "architecture", "performance", "best_practice",
        }]
        if not fixable:
            logger.info("No fixable findings found")
            return []

        logger.info("Attempting fixes for %d findings", len(fixable))
        project_root = self.config.path.resolve()

        file_groups: dict[Path, list[Finding]] = {}
        for f in fixable:
            fpath = (project_root / f.file).resolve()
            try:
                fpath.relative_to(project_root)
            except ValueError:
                continue
            if not fpath.exists():
                continue
            file_groups.setdefault(fpath, []).append(f)

        fixed: list[Finding] = []
        stats = {"template": 0, "llm_batch": 0, "llm_split": 0, "failed": 0, "templates": 0}
        self._fix_results: list[dict] = []
        provider_name = self._fix_engine.ai_provider.name if self._fix_engine.ai_provider else "none"

        if self.config.interactive:
            for fpath, group in file_groups.items():
                for finding in group:
                    suggestion = self._fix_engine.generate_fix(finding, fpath)
                    if suggestion and self._interactive_fix(finding, suggestion):
                        finding.fix_code = suggestion.fix_code
                        finding.fix_validated = suggestion.validated
                        fixed.append(finding)
        else:
            max_workers = self._get_fix_concurrency(provider_name)

            def process_file(fpath: Path, group: list[Finding]) -> list[Finding]:
                template_count = sum(1 for f in group if f.title in self._fix_engine.TEMPLATES)
                llm_count = len(group) - template_count

                new_content, batch_fixed, file_stats = self._fix_engine.generate_batch_fix(fpath, group)
                if new_content:
                    bak_path = fpath.with_suffix(fpath.suffix + ".bak")
                    try:
                        shutil.copy2(fpath, bak_path)
                    except Exception:
                        pass
                    fpath.write_text(new_content, encoding="utf-8")
                    for f in batch_fixed:
                        f.fix_validated = True
                        f.fix_code = "(batch)"
                    self._fix_results.append({
                        "file": str(fpath.name),
                        "template": template_count,
                        "llm_batch": llm_count,
                        "llm_split": file_stats.get("llm_split", 0),
                        "failed": file_stats.get("failed", 0),
                        "status": "applied",
                    })
                    return batch_fixed

                file_fixed: list[Finding] = []
                # Bug 4: sort by line descending so later fixes don't shift earlier line numbers
                for finding in sorted(group, key=lambda f: f.line, reverse=True):
                    suggestion = self._fix_engine.generate_fix(finding, fpath)
                    if suggestion is None:
                        continue
                    if self._fix_engine.apply_fix(finding, suggestion.fix_code, fpath, project_root=project_root):
                        finding.fix_code = suggestion.fix_code
                        finding.fix_validated = suggestion.validated
                        file_fixed.append(finding)

                        if self.config.verbose or self.config.debug:
                            self._verify_single_fix(finding, fpath, project_root)
                self._fix_results.append({
                    "file": str(fpath.name),
                    "template": template_count,
                    "llm_batch": 0,
                    "llm_split": len(file_fixed) - template_count,
                    "failed": len(group) - len(file_fixed),
                    "status": "partial" if len(file_fixed) < len(group) else "applied",
                })
                return file_fixed

            from rich.progress import (
                BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn, TimeRemainingColumn,
            )
            console = Console()

            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                TimeRemainingColumn(),
                console=console,
                transient=True,
            ) as progress:
                total_files = len(file_groups)
                total_findings = sum(len(g) for g in file_groups.values())
                task = progress.add_task(
                    f"[cyan]Fixing {total_findings} findings in {total_files} files...",
                    total=total_files,
                )

                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
                    fut_map = {ex.submit(process_file, fp, g): fp for fp, g in file_groups.items()}
                    for future in concurrent.futures.as_completed(fut_map):
                        try:
                            fpath = fut_map[future]
                            file_fixed = future.result()
                            fixed.extend(file_fixed)

                            fstats = next(
                                (r for r in self._fix_results if r["file"] == fpath.name),
                                {},
                            )
                            bar_desc = (
                                f"[green]Fixed {len(fixed)}/{total_findings} "
                                f"(T:{fstats.get('template', 0)} "
                                f"B:{fstats.get('llm_batch', 0)} "
                                f"S:{fstats.get('llm_split', 0)}"
                                f"{' F:' + str(fstats.get('failed', 0)) if fstats.get('failed', 0) else ''}) "
                                f"[/green]| [dim]{fpath.name}[/dim]"
                            )
                            progress.update(task, description=bar_desc, advance=1)
                        except Exception as e:
                            logger.error("File fix failed: %s", e)

            total_templates = sum(r["template"] for r in self._fix_results)
            total_batch = sum(r["llm_batch"] for r in self._fix_results)
            total_split = sum(r["llm_split"] for r in self._fix_results)
            total_failed = sum(r["failed"] for r in self._fix_results)

            console.print()
            console.print(Panel(
                f"[bold]Fix Results:[/bold]\n"
                f"  [green]Fixed:  {len(fixed)} / {len(fixable)} findings[/green]\n"
                f"  Templates:   {total_templates}  [dim](instant)[/dim]\n"
                f"  LLM Batch:   {total_batch}  [dim](1 call per file)[/dim]\n"
                f"  LLM Split:   {total_split}  [dim](retry groups)[/dim]\n"
                f"  [red]Failed:     {total_failed}[/red]"
            ))

        log_fix_experiment(
            experiment_name=self.scan_id,
            findings=fixable,
            fixed_finding_ids={f.id for f in fixed},
            total_findings=len(fixable),
            metadata={"provider": provider_name if not self.config.interactive else "interactive"},
        )
        logger.info("Fixed %d / %d findings", len(fixed), len(fixable))
        return fixed

    def _get_fix_concurrency(self, provider_name: str) -> int:
        if self.config.ai_fast_provider:
            return 8
        if "ollama" in provider_name:
            return 2
        if "openai" in provider_name or "custom" in provider_name:
            return 8
        if "anthropic" in provider_name:
            return 4
        configured = self.config.threads
        if configured > 0:
            return configured
        return 4

    def _verify_single_fix(self, finding: Finding, fpath: Path, project_root: Path) -> None:
        try:
            from codesentinel.analyzers.security import SecurityAnalyzer
            content = fpath.read_text(encoding="utf-8")
            analyzer = SecurityAnalyzer()
            new_findings = analyzer.run(content)
            for nf in new_findings:
                if nf.title == finding.title and nf.line == finding.line:
                    finding.fix_validated = False
                    return
            finding.fix_validated = True
        except Exception:
            pass

    def _init_fix_engine(self) -> None:
        if self._fix_engine is not None:
            return

        from codesentinel.fix.engine import FixEngine
        from codesentinel.fix.providers import ProviderFactory

        has_ai = bool(self.config.ai_provider)
        if has_ai:
            fix_config = FixConfig(
                enabled=True,
                provider=self.config.ai_provider,
                model=self.config.ai_model or "",
                api_key=self.config.ai_api_key or "",
                base_url=self.config.ai_base_url or "",
                interactive=self.config.interactive,
                fast_provider=self.config.ai_fast_provider or "",
                fast_model=self.config.ai_fast_model or "",
            )
            provider = ProviderFactory.create(fix_config)
        else:
            fix_config = FixConfig(enabled=False)
            provider = None

        fast_provider = None
        if self.config.ai_fast_provider:
            fast_config = FixConfig(
                enabled=True,
                provider=self.config.ai_fast_provider,
                model=self.config.ai_fast_model or "",
                api_key=self.config.ai_api_key or "",
                base_url=self.config.ai_base_url or "",
            )
            fast_provider = ProviderFactory.create(fast_config)

        self._fix_engine = FixEngine(
            config=fix_config,
            ai_provider=provider,
            fast_provider=fast_provider,
            cache=self.fix_cache,
        )

    def _interactive_fix(self, finding: Finding, suggestion) -> bool:
        console.print()
        console.print(Panel(
            f"[bold]{finding.title}[/bold] in [cyan]{finding.file}:{finding.line}[/cyan]\n"
            f"[dim]{finding.description}[/dim]",
            title="Finding",
        ))
        console.print(Syntax(suggestion.fix_code, "python", theme="monokai"))

        apply = Confirm.ask("Apply this fix?", default=True)
        if not apply:
            edit = Prompt.ask("Edit fix (paste replacement or leave blank to skip)", default="")
            if edit:
                suggestion.fix_code = edit
            else:
                return False

        project_root = self.config.path.resolve()
        file_path = (project_root / finding.file).resolve()
        return self._fix_engine.apply_fix(finding, suggestion.fix_code, file_path, project_root=project_root)
