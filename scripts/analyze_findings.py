from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

bench_dir = Path(r"C:\Users\varun\codesentinel\benchmark_repos")

labels = {
    "Missing Error Handling": "FP if with-open, type-conv, or iter. TP if IO without contextmanager.",
    "Duplicate Code": "Often boilerplate. Likely 50%+ FP in framework code.",
    "Missing Authentication Check": "~95% FP in public projects with public routes.",
    "Large Function/Class": "Legitimate in entry points. ~60% FP.",
    "Excessive Nesting": "Can be FP for callback-heavy code.",
    "Excessive Complexity": "Often FP for framework patterns.",
    "Dead Code": "Usually FP — regex matches comments/templates.",
    "Tight Coupling": "Usually FP — language-level coupling isn't fixable.",
    "Unsafe Eval/Exec Usage": "Mostly TP if actually eval().",
    "God Object / God Class": "Often FP for utility modules.",
    "Cross-Site Scripting (XSS)": "Should be TP but only for JS/HTML.",
    "Hardcoded Secrets": "Better with 6-char min, but may flag test data.",
    "Unsafe Deserialization": "TP if pickle/yaml.load, FP if json.",
    "Path Traversal": "Depends — open() in utils is FP, in endpoint TP.",
    "SQL Injection": "TP if concat, FP if ORM.",
    "Open Redirect": "TP if user-controlled, FP if hardcoded.",
    "Weak Cryptography": "TP if actual crypto, FP for non-crypto hash.",
}

for repo_dir in sorted(bench_dir.iterdir()):
    if not repo_dir.is_dir() or repo_dir.name.startswith("."):
        continue
    f = repo_dir / ".codesentinel_bench" / "findings.json"
    if not f.exists():
        continue
    data = json.loads(f.read_text())
    findings = data.get("findings", [])
    
    by_det = defaultdict(list)
    for fi in findings:
        by_det[fi["title"]].append(fi)
    
    print(f"\n{'='*60}")
    print(f"  {repo_dir.name} — {len(findings)} findings")
    print(f"{'='*60}")
    
    for det, items in sorted(by_det.items(), key=lambda x: -len(x[1])):
        print(f"\n  {det} ({len(items)}) — {labels.get(det, '')}")
        # Show first 3 file paths
        for fi in items[:3]:
            line = fi.get("line", "?")
            sev = fi.get("severity", "?")
            short_msg = fi.get("message", "")[:120]
            print(f"    {fi['file']}:{line} [{sev}] {short_msg}")
        if len(items) > 3:
            print(f"    ... and {len(items)-3} more")
