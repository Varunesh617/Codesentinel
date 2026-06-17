from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "benchmark_repos"
CODESENTINEL_CMD = os.environ.get("CODESENTINEL_CMD", "codesentinel").split()


REPO_MANIFEST: list[dict] = [
    # --- Intentionally vulnerable ---
    {"url": "https://github.com/adeyosemanputra/pygoat", "name": "pygoat", "language": "python", "type": "vuln"},
    {"url": "https://github.com/anxolerd/dvpwa", "name": "dvpwa", "language": "python", "type": "vuln"},
    {"url": "https://github.com/juice-shop/juice-shop", "name": "juice-shop", "language": "javascript", "type": "vuln"},
    {"url": "https://github.com/appsecco/dvna", "name": "dvna", "language": "javascript", "type": "vuln"},
    {"url": "https://github.com/TheHackerDev/damn-vulnerable-golang", "name": "damn-vulnerable-golang", "language": "go", "type": "vuln"},
    # --- Production ---
    {"url": "https://github.com/pallets/flask", "name": "flask", "language": "python", "type": "production"},
    {"url": "https://github.com/fastapi/fastapi", "name": "fastapi", "language": "python", "type": "production"},
    {"url": "https://github.com/expressjs/express", "name": "express", "language": "javascript", "type": "production"},
    {"url": "https://github.com/spf13/cobra", "name": "cobra", "language": "go", "type": "production"},
    {"url": "https://github.com/junegunn/fzf", "name": "fzf", "language": "go", "type": "production"},
    {"url": "https://github.com/BurntSushi/ripgrep", "name": "ripgrep", "language": "rust", "type": "production"},
    {"url": "https://github.com/sharkdp/bat", "name": "bat", "language": "rust", "type": "production"},
    {"url": "https://github.com/sharkdp/fd", "name": "fd", "language": "rust", "type": "production"},
    {"url": "https://github.com/ajeetdsouza/zoxide", "name": "zoxide", "language": "rust", "type": "production"},
]


@dataclass
class BenchResult:
    repo: str
    language: str
    repo_type: str
    status: str
    duration_s: float = 0.0
    findings: list[dict] = field(default_factory=list)
    total_findings: int = 0
    error: Optional[str] = None


def clone_or_update(repo_info: dict) -> Path:
    name = repo_info["name"]
    url = repo_info["url"]
    dest = BENCHMARK_DIR / name

    if dest.exists():
        subprocess.run(["git", "pull", "--ff-only"], cwd=dest, capture_output=True, timeout=60)
        return dest

    subprocess.run(
        ["git", "clone", "--depth", "1", url, str(dest)],
        capture_output=True, timeout=120, check=True,
    )
    return dest


def run_scan(repo_dir: Path, repo_info: dict) -> BenchResult:
    result = BenchResult(
        repo=repo_info["name"],
        language=repo_info["language"],
        repo_type=repo_info["type"],
        status="ok",
    )

    output_file = repo_dir / ".codesentinel_bench.json"
    exclude = "node_modules,__pycache__,.git,venv,.venv,.tox,dist,build,.codesentinel_cache,target"

    try:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
        if CODESENTINEL_CMD[0] == "python":
            env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)

        start = time.time()
        proc = subprocess.run(
            [*CODESENTINEL_CMD, "scan", str(repo_dir),
             "--json", "--report-dir", str(repo_dir / ".codesentinel_bench"),
             "--exclude", exclude],
            capture_output=True, text=True, timeout=300, env=env,
        )
        result.duration_s = round(time.time() - start, 2)

        if proc.returncode != 0:
            result.status = "error"
            result.error = proc.stderr[:500] if proc.stderr else proc.stdout[:500]
            return result

        findings_file = repo_dir / ".codesentinel_bench" / "findings.json"
        if findings_file.exists():
            data = json.loads(findings_file.read_text())
            result.findings = data.get("findings", [])
            result.total_findings = len(result.findings)
        else:
            result.status = "error"
            result.error = "findings.json not found"

    except subprocess.TimeoutExpired:
        result.status = "error"
        result.error = "timeout (300s)"
    except Exception as e:
        result.status = "error"
        result.error = str(e)[:500]

    return result


def summarize(results: list[BenchResult]) -> dict:
    total = len(results)
    ok = [r for r in results if r.status == "ok"]
    errors = [r for r in results if r.status == "error"]

    by_language: dict[str, list[BenchResult]] = defaultdict(list)
    by_type: dict[str, list[BenchResult]] = defaultdict(list)
    for r in ok:
        by_language[r.language].append(r)
        by_type[r.repo_type].append(r)

    detector_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    severity_counts: dict[str, int] = defaultdict(int)
    for r in ok:
        for f in r.findings:
            title = f.get("title", "Unknown")
            sev = f.get("severity", "unknown")
            detector_counts[title][sev] += 1
            severity_counts[sev] += 1

    summary = {
        "total_repos": total,
        "successful": len(ok),
        "errors": len(errors),
        "total_findings": sum(r.total_findings for r in ok),
        "avg_findings_per_repo": round(sum(r.total_findings for r in ok) / max(len(ok), 1), 1),
        "by_language": {lang: {"repos": len(repos), "findings": sum(r.total_findings for r in repos)}
                        for lang, repos in by_language.items()},
        "by_type": {t: {"repos": len(repos), "findings": sum(r.total_findings for r in repos)}
                    for t, repos in by_type.items()},
        "severity_distribution": dict(severity_counts),
        "detectors": {title: dict(sev_counts) for title, sev_counts in sorted(detector_counts.items(),
                                                                              key=lambda x: -sum(x[1].values()))},
        "error_details": [{"repo": r.repo, "error": r.error} for r in errors],
    }

    return summary


def print_summary(summary: dict) -> None:
    print("=" * 60)
    print("  CodeSentinel Benchmark Results")
    print("=" * 60)
    print(f"\n  Repos: {summary['successful']}/{summary['total_repos']} successful"
          f"  ({summary['errors']} errors)")
    print(f"  Total findings: {summary['total_findings']}")
    print(f"  Avg findings/repo: {summary['avg_findings_per_repo']}")
    print()

    print("  --- By Language ---")
    for lang, data in sorted(summary["by_language"].items()):
        print(f"    {lang:15s}  {data['repos']} repos  {data['findings']} findings")

    print("\n  --- By Type ---")
    for t, data in sorted(summary["by_type"].items()):
        print(f"    {t:15s}  {data['repos']} repos  {data['findings']} findings")

    print("\n  --- Severity Distribution ---")
    for sev, count in sorted(summary["severity_distribution"].items()):
        print(f"    {sev:15s}  {count}")

    print("\n  --- Top Detectors by Findings ---")
    for i, (detector, sev_counts) in enumerate(summary["detectors"].items()):
        total = sum(sev_counts.values())
        sev_str = ", ".join(f"{k}={v}" for k, v in sorted(sev_counts.items()))
        print(f"    {i+1:2d}. {detector:35s}  ({total})  [{sev_str}]")
        if i >= 19:
            print(f"    ... and {len(summary['detectors']) - 20} more")
            break

    if summary["error_details"]:
        print("\n  --- Errors ---")
        for e in summary["error_details"]:
            print(f"    {e['repo']}: {e['error'][:100]}")

    print()


def main() -> None:
    BENCHMARK_DIR.mkdir(parents=True, exist_ok=True)
    results: list[BenchResult] = []

    print(f"Benchmark dir: {BENCHMARK_DIR}")
    print(f"CodeSentinel command: {CODESENTINEL_CMD}")
    print(f"Repos in manifest: {len(REPO_MANIFEST)}")
    print()

    for i, repo_info in enumerate(REPO_MANIFEST, 1):
        name = repo_info["name"]
        print(f"[{i}/{len(REPO_MANIFEST)}] {name} ({repo_info['language']})... ", end="", flush=True)

        try:
            repo_dir = clone_or_update(repo_info)
            result = run_scan(repo_dir, repo_info)
            results.append(result)
            status = "OK" if result.status == "ok" else "ERROR"
            print(f"{status}  ({result.duration_s}s, {result.total_findings} findings)")
            if result.error:
                print(f"         Error: {result.error[:120]}")
        except Exception as e:
            results.append(BenchResult(
                repo=name, language=repo_info["language"],
                repo_type=repo_info["type"], status="error",
                error=str(e)[:500],
            ))
            print(f"ERROR  ({e})")

    summary = summarize(results)
    print_summary(summary)

    summary_path = BENCHMARK_DIR / "benchmark_summary.json"
    with summary_path.open("w") as f:
        json.dump(summary, f, indent=2)
    print(f"Full summary saved to: {summary_path}")

    detail_path = BENCHMARK_DIR / "benchmark_detailed.json"
    detailed = []
    for r in results:
        detailed.append({
            "repo": r.repo,
            "language": r.language,
            "type": r.repo_type,
            "status": r.status,
            "duration_s": r.duration_s,
            "total_findings": r.total_findings,
            "error": r.error,
            "findings": r.findings[:200],
        })
    with detail_path.open("w") as f:
        json.dump(detailed, f, indent=2, default=str)
    print(f"Detailed results saved to: {detail_path}")

    success = sum(1 for r in results if r.status == "ok")
    return 0 if success > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
