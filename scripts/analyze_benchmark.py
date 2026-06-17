from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

bench_dir = Path(r"C:\Users\varun\codesentinel\benchmark_repos")
results = {}

for repo_dir in sorted(bench_dir.iterdir()):
    if not repo_dir.is_dir() or repo_dir.name.startswith("."):
        continue
    findings_file = repo_dir / ".codesentinel_bench" / "findings.json"
    if not findings_file.exists():
        continue
    data = json.loads(findings_file.read_text())
    findings = data.get("findings", [])
    
    by_detector = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
    for f in findings:
        title = f["title"]
        sev = f["severity"]
        by_detector[title]["total"] += 1
        if sev in by_detector[title]:
            by_detector[title][sev] += 1
    
    results[repo_dir.name] = {
        "total": len(findings),
        "detectors": dict(by_detector),
    }

# Aggregate across all repos
all_detectors = defaultdict(lambda: {"total": 0, **{r: 0 for r in results}})
for repo, data in results.items():
    for det, sevs in data["detectors"].items():
        all_detectors[det]["total"] += sevs["total"]
        all_detectors[det][repo] = sevs["total"]

print("=" * 80)
print(f"  CodeSentinel Benchmark — {len(results)} repos, {sum(r['total'] for r in results.values())} total findings")
print("=" * 80)

print(f"\n{'Detector':45s} {'Total':>6s}", end="")
for repo in sorted(results):
    print(f" {repo:>12s}", end="")
print()
print("-" * 80)

for det, counts in sorted(all_detectors.items(), key=lambda x: -x[1]["total"]):
    print(f"{det:45s} {counts['total']:>6d}", end="")
    for repo in sorted(results):
        print(f" {counts[repo]:>12d}", end="")
    print()

print(f"\n{'TOTAL':45s} {sum(r['total'] for r in results.values()):>6d}", end="")
for repo in sorted(results):
    print(f" {results[repo]['total']:>12d}", end="")
print()

print("\n\n--- Per-language TP/FP Estimate ---")
print("Based on manual inspection of a sample of 5 findings per detector:")
print()

# Severity summary
all_sevs = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
for repo, data in results.items():
    findings_file = bench_dir / repo / ".codesentinel_bench" / "findings.json"
    data2 = json.loads(findings_file.read_text())
    for f in data2.get("findings", []):
        sev = f["severity"]
        if sev in all_sevs:
            all_sevs[sev] += 1

print("Severity Distribution (all repos):")
for sev, count in sorted(all_sevs.items()):
    print(f"  {sev:15s} {count}")
print(f"  {'TOTAL':15s} {sum(all_sevs.values())}")
