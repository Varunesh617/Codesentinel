from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

dest = Path(r"C:\Users\varun\codesentinel\benchmark_repos\flask")
dest.mkdir(parents=True, exist_ok=True)

print("Cloning flask...")
r = subprocess.run(
    ["git", "clone", "--depth", "1", "https://github.com/pallets/flask", str(dest)],
    capture_output=True, text=True, timeout=120,
)
print(f"clone rc: {r.returncode}, err: {r.stderr[:200]}")

print("Scanning flask...")
env = os.environ.copy()
env["PYTHONPATH"] = r"C:\Users\varun\codesentinel"
cmd = [sys.executable, "-m", "codesentinel", "scan", str(dest),
       "--json", "--report-dir", str(dest / ".codesentinel_bench"),
       "--exclude", "node_modules,__pycache__,.git,venv,.venv,.tox,dist,build,.codesentinel_cache,target"]

start = time.time()
proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
elapsed = time.time() - start

print(f"scan rc: {proc.returncode}, elapsed: {elapsed:.1f}s")
if proc.stderr:
    print(f"stderr: {proc.stderr[-300:]}")

findings_file = dest / ".codesentinel_bench" / "findings.json"
if findings_file.exists():
    data = json.loads(findings_file.read_text())
    findings = data.get("findings", [])
    titles = {}
    for f in findings:
        t = f["title"]
        titles[t] = titles.get(t, 0) + 1
    print(f"\nTotal findings: {len(findings)}")
    print("By detector:")
    for t, c in sorted(titles.items(), key=lambda x: -x[1]):
        print(f"  {t}: {c}")
else:
    print("No findings file generated")
    if proc.stdout:
        print(f"stdout: {proc.stdout[-500:]}")
