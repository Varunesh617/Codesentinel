from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

repos = [
    "https://github.com/pallets/flask",
    "https://github.com/expressjs/express",
    "https://github.com/spf13/cobra",
    "https://github.com/BurntSushi/ripgrep",
    "https://github.com/sharkdp/bat",
    "https://github.com/ajeetdsouza/zoxide",
]

bench_dir = Path(r"C:\Users\varun\codesentinel\benchmark_repos")
bench_dir.mkdir(parents=True, exist_ok=True)
env = __import__("os").environ.copy()
env["PYTHONPATH"] = r"C:\Users\varun\codesentinel"
python = sys.executable

for i, url in enumerate(repos, 1):
    name = url.rstrip("/").split("/")[-1]
    dest = bench_dir / name
    print(f"\n[{i}/{len(repos)}] {name}...")

    if dest.exists():
        import shutil
        shutil.rmtree(dest, ignore_errors=True)
    rc = subprocess.run(
        ["git", "clone", "--depth", "1", url, str(dest)],
        capture_output=True, text=True, timeout=120,
    )
    if rc.returncode != 0:
        print(f"  Clone failed: {rc.stderr[:100]}")
        continue
    print(f"  Cloned OK")

    print(f"  Scanning...", end=" ", flush=True)
    start = time.time()
    proc = subprocess.run(
        [python, "-m", "codesentinel", "scan", str(dest),
         "--json", "--report-dir", str(dest / ".codesentinel_bench"),
         "--exclude", "node_modules,__pycache__,.git,venv,.venv,.tox,dist,build,.codesentinel_cache,target,test,tests,example,examples,benchmarks"],
        capture_output=True, text=True, timeout=180, env=env,
    )
    elapsed = time.time() - start

    findings_file = dest / ".codesentinel_bench" / "findings.json"
    if findings_file.exists():
        import json
        data = json.loads(findings_file.read_text())
        n = len(data.get("findings", []))
        print(f"{elapsed:.1f}s, {n} findings")
    else:
        print(f"{elapsed:.1f}s, NO OUTPUT FILE")

print("\nDone!")
