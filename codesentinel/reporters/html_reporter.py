from __future__ import annotations

from pathlib import Path

from codesentinel.models.finding import Severity
from codesentinel.models.report import Report
from codesentinel.reporters.base import BaseReporter


class HTMLReporter(BaseReporter):
    def generate(self) -> Path:
        output = self.output_dir / "summary.html"
        output.parent.mkdir(parents=True, exist_ok=True)

        severity_counts = {
            "critical": self.report.summary.severity_distribution.critical,
            "high": self.report.summary.severity_distribution.high,
            "medium": self.report.summary.severity_distribution.medium,
            "low": self.report.summary.severity_distribution.low,
            "info": self.report.summary.severity_distribution.informational,
        }

        findings_rows = ""
        for f in self.report.findings:
            sev_class = f.severity.value
            findings_rows += f"""
            <tr class="finding-row" data-severity="{sev_class}">
                <td><span class="severity-badge severity-{sev_class}">{f.severity.value}</span></td>
                <td>{f.title}</td>
                <td>{f.file}:{f.line}</td>
                <td>{f.confidence.value}</td>
                <td>{f.category.value}</td>
                <td><pre>{f.evidence[:100]}</pre></td>
            </tr>"""

        hotspots_rows = ""
        for h in self.report.file_hotspots[:15]:
            hotspots_rows += f"""
            <tr>
                <td>{h.file}</td>
                <td>{h.finding_count}</td>
                <td>{h.risk_score:.1f}</td>
                <td><span class="severity-badge severity-{h.top_severity}">{h.top_severity}</span></td>
            </tr>"""

        dep_rows = ""
        for d in self.report.dependencies:
            dep_rows += f"""
            <tr>
                <td>{d.get('name', '')}</td>
                <td>{d.get('version', '')}</td>
                <td>{d.get('source', '')}</td>
                <td>{'Yes' if d.get('vulnerable') else 'No'}</td>
                <td>{'Yes' if d.get('abandoned') else 'No'}</td>
            </tr>"""

        max_val = max(severity_counts.values()) or 1
        bar_critical = (severity_counts["critical"] / max_val) * 100
        bar_high = (severity_counts["high"] / max_val) * 100
        bar_medium = (severity_counts["medium"] / max_val) * 100
        bar_low = (severity_counts["low"] / max_val) * 100
        bar_info = (severity_counts["info"] / max_val) * 100

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CodeSentinel Report - {self.report.summary.scan_id}</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
.container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
.header {{ background: linear-gradient(135deg, #1f2937, #111827); padding: 30px; border-radius: 12px; margin-bottom: 24px; border: 1px solid #30363d; }}
.header h1 {{ font-size: 28px; color: #58a6ff; }}
.header .meta {{ color: #8b949e; font-size: 14px; margin-top: 8px; }}
.stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 16px; margin-bottom: 24px; }}
.stat-card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; text-align: center; }}
.stat-card .value {{ font-size: 32px; font-weight: 700; }}
.stat-card .label {{ font-size: 12px; color: #8b949e; text-transform: uppercase; }}
.critical .value {{ color: #f85149; }}
.high .value {{ color: #d29922; }}
.medium .value {{ color: #58a6ff; }}
.low .value {{ color: #3fb950; }}
.info .value {{ color: #8b949e; }}
.severity-bars {{ margin-bottom: 24px; }}
.severity-bar {{ display: flex; align-items: center; gap: 8px; margin: 4px 0; }}
.severity-bar .bar {{ flex: 1; height: 20px; background: #21262d; border-radius: 4px; overflow: hidden; }}
.severity-bar .bar-fill {{ height: 100%; border-radius: 4px; transition: width 0.5s; }}
.bar-critical .bar-fill {{ background: #f85149; }}
.bar-high .bar-fill {{ background: #d29922; }}
.bar-medium .bar-fill {{ background: #58a6ff; }}
.bar-low .bar-fill {{ background: #3fb950; }}
.bar-info .bar-fill {{ background: #8b949e; }}
table {{ width: 100%; border-collapse: collapse; margin-bottom: 24px; }}
th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #21262d; }}
th {{ background: #161b22; color: #58a6ff; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
tr:hover {{ background: #1c2128; }}
pre {{ background: #161b22; padding: 8px; border-radius: 4px; font-size: 12px; overflow-x: auto; }}
.severity-badge {{ display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 600; text-transform: uppercase; }}
.severity-critical {{ background: #f8514933; color: #f85149; }}
.severity-high {{ background: #d2992233; color: #d29922; }}
.severity-medium {{ background: #58a6ff33; color: #58a6ff; }}
.severity-low {{ background: #3fb95033; color: #3fb950; }}
.severity-informational {{ background: #8b949e33; color: #8b949e; }}
.section {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 24px; }}
.section h2 {{ color: #58a6ff; font-size: 20px; margin-bottom: 16px; }}
.filter-bar {{ margin-bottom: 16px; display: flex; gap: 8px; flex-wrap: wrap; }}
.filter-btn {{ padding: 4px 12px; border: 1px solid #30363d; border-radius: 16px; background: transparent; color: #c9d1d9; cursor: pointer; font-size: 12px; }}
.filter-btn:hover, .filter-btn.active {{ background: #1f6feb33; border-color: #58a6ff; color: #58a6ff; }}
.languages {{ display: flex; gap: 8px; flex-wrap: wrap; }}
.lang-badge {{ background: #21262d; padding: 4px 12px; border-radius: 12px; font-size: 12px; color: #8b949e; }}
.footer {{ text-align: center; color: #484f58; font-size: 12px; padding: 20px; }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>CodeSentinel Audit Report</h1>
        <div class="meta">
            Scan: {self.report.summary.scan_id} |
            Date: {self.report.summary.timestamp.strftime('%Y-%m-%d %H:%M:%S')} |
            Duration: {self.report.summary.duration_ms}ms
        </div>
    </div>

    <div class="stats-grid">
        <div class="stat-card">
            <div class="value">{self.report.summary.files_scanned}</div>
            <div class="label">Files Scanned</div>
        </div>
        <div class="stat-card critical">
            <div class="value">{severity_counts['critical']}</div>
            <div class="label">Critical</div>
        </div>
        <div class="stat-card high">
            <div class="value">{severity_counts['high']}</div>
            <div class="label">High</div>
        </div>
        <div class="stat-card medium">
            <div class="value">{severity_counts['medium']}</div>
            <div class="label">Medium</div>
        </div>
        <div class="stat-card low">
            <div class="value">{severity_counts['low']}</div>
            <div class="label">Low</div>
        </div>
        <div class="stat-card info">
            <div class="value">{severity_counts['info']}</div>
            <div class="label">Info</div>
        </div>
    </div>

    <div class="section">
        <h2>Severity Distribution</h2>
        <div class="severity-bars">
            <div class="severity-bar bar-critical">
                <span>Critical</span>
                <div class="bar"><div class="bar-fill" style="width:{bar_critical:.1f}%"></div></div>
                <span>{severity_counts['critical']}</span>
            </div>
            <div class="severity-bar bar-high">
                <span>High</span>
                <div class="bar"><div class="bar-fill" style="width:{bar_high:.1f}%"></div></div>
                <span>{severity_counts['high']}</span>
            </div>
            <div class="severity-bar bar-medium">
                <span>Medium</span>
                <div class="bar"><div class="bar-fill" style="width:{bar_medium:.1f}%"></div></div>
                <span>{severity_counts['medium']}</span>
            </div>
            <div class="severity-bar bar-low">
                <span>Low</span>
                <div class="bar"><div class="bar-fill" style="width:{bar_low:.1f}%"></div></div>
                <span>{severity_counts['low']}</span>
            </div>
            <div class="severity-bar bar-info">
                <span>Info</span>
                <div class="bar"><div class="bar-fill" style="width:{bar_info:.1f}%"></div></div>
                <span>{severity_counts['info']}</span>
            </div>
        </div>
    </div>

    <div class="section">
        <h2>Languages Detected</h2>
        <div class="languages">
"""
        for lang, count in self.report.summary.languages.items():
            html += f'            <span class="lang-badge">{lang}: {count} files</span>\n'

        html += f"""        </div>
    </div>

    <div class="section">
        <h2>Security Findings ({self.report.summary.total_findings})</h2>
        <div class="filter-bar">
            <button class="filter-btn active" onclick="filterFindings('all')">All</button>
            <button class="filter-btn" onclick="filterFindings('critical')">Critical</button>
            <button class="filter-btn" onclick="filterFindings('high')">High</button>
            <button class="filter-btn" onclick="filterFindings('medium')">Medium</button>
            <button class="filter-btn" onclick="filterFindings('low')">Low</button>
            <button class="filter-btn" onclick="filterFindings('informational')">Info</button>
        </div>
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>Title</th>
                    <th>File:Line</th>
                    <th>Confidence</th>
                    <th>Category</th>
                    <th>Evidence</th>
                </tr>
            </thead>
            <tbody>
                {findings_rows}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>File Hotspots</h2>
        <table>
            <thead>
                <tr>
                    <th>File</th>
                    <th>Findings</th>
                    <th>Risk Score</th>
                    <th>Top Severity</th>
                </tr>
            </thead>
            <tbody>
                {hotspots_rows}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>Dependencies ({len(self.report.dependencies)})</h2>
        <table>
            <thead>
                <tr>
                    <th>Package</th>
                    <th>Version</th>
                    <th>Source</th>
                    <th>Vulnerable</th>
                    <th>Abandoned</th>
                </tr>
            </thead>
            <tbody>
                {dep_rows}
            </tbody>
        </table>
    </div>

    <div class="footer">
        Generated by CodeSentinel | Local-first codebase auditor
    </div>
</div>
<script>
function filterFindings(severity) {{
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    event.target.classList.add('active');
    document.querySelectorAll('.finding-row').forEach(row => {{
        row.style.display = (severity === 'all' || row.dataset.severity === severity) ? '' : 'none';
    }});
}}
</script>
</body>
</html>"""

        output.write_text(html, encoding="utf-8")
        return output
