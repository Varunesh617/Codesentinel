from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Header, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from codesentinel.models.config import Config, ScanConfig
from codesentinel.models.finding import Finding
from codesentinel.models.report import Report
from codesentinel.server.auth import AuthDB
from codesentinel.server.history import ScanHistory
from codesentinel.server.tasks import TaskManager
from codesentinel.server.webhooks import handle_github_webhook, handle_gitlab_webhook
from codesentinel.utils.logger import logger
from codesentinel.reporters.json_reporter import JSONReporter
from codesentinel.reporters.debug_reporter import _get_root_cause, _get_impact

API_KEY = os.environ.get("CODESENTINEL_API_KEY", "")
_DEFAULT_KEY = ""
PROJECT_ROOT = Path(".").resolve()

app = FastAPI(title="CodeSentinel", description="Local-first autonomous codebase auditor")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8080", "http://localhost:8080"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization", "Cookie"],
)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(status.HTTP_429_TOO_MANY_REQUESTS, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)


def verify_token(
    request: Request,
    token: Optional[str] = Query(None, alias="token"),
    authorization: Optional[str] = Header(None),
) -> None:
    if not API_KEY and _auth.count_users() == 0:
        return

    if token and token == API_KEY:
        return

    if authorization and authorization.startswith("Bearer "):
        session_token = authorization[7:]
        session = _auth.validate_session(session_token)
        if session is not None:
            return

    cookie_token = request.cookies.get("session_token")
    if cookie_token:
        session = _auth.validate_session(cookie_token)
        if session is not None:
            return

    if API_KEY:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Login required")


task_manager = TaskManager()
_app_config = Config.load()
_history = ScanHistory(Path(_app_config.cache_dir) / "scan_history.db")
_auth = AuthDB(Path(_app_config.cache_dir) / "auth.db")


def _load_latest_report() -> None:
    app_config = Config.load()
    report_path = Path(app_config.report_dir) / "findings.json"
    if report_path.exists():
        try:
            with report_path.open(encoding="utf-8") as f:
                data = json.load(f)
            report = Report(**data)
            _history.save_scan(report)
            task_id = task_manager.create_task()
            task = task_manager.get_task(task_id)
            if task:
                task.status = "completed"
                task.result = report
            logger.info("Loaded previous scan from %s", report_path)
        except Exception as e:
            logger.warning("Could not load previous report: %s", e)


def _findings_table(report: Report, debug: bool = False) -> str:
    rows = ""
    for f in report.findings:
        sev = f.severity.value
        root_cause = _get_root_cause(f) if debug else ""
        impact = _get_impact(f) if debug else ""
        rows += f"""
        <tr class="finding-row" data-severity="{sev}">
            <td><span class="severity-badge severity-{sev}">{sev}</span></td>
            <td>{f.title}</td>
            <td>{f.file}:{f.line}</td>
            <td>{f.confidence.value}</td>
            <td>{f.category.value}</td>
            <td><pre>{f.evidence[:120]}</pre></td>
            <td>"""
        if debug:
            rows += f"""<details class="debug-details">
                <summary style="cursor:pointer;color:#58a6ff;font-size:11px">Root Cause</summary>
                <div class="debug-content">
                    <p><strong>Root Cause:</strong><br>{root_cause}</p>
                    <p><strong>Impact:</strong><br>{impact}</p>
                    <p><strong>Recommended Fix:</strong><br>{f.fix}</p>
                    {"<button class='fix-btn' data-file='" + f.file + "' data-line='" + str(f.line) + "' data-title='" + f.title + "' onclick='applyFix(this)'>Fix</button>" if f.fix else ""}
                </div>
            </details>"""
        rows += """</td>
        </tr>"""
    return rows


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CodeSentinel Dashboard</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'><text y='14' font-size='14'>&#x1f50d;</text></svg>">
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }
.container { max-width: 1200px; margin: 0 auto; padding: 20px; }
.header { background: linear-gradient(135deg, #1f2937, #111827); padding: 24px 30px; border-radius: 12px; margin-bottom: 24px; border: 1px solid #30363d; display: flex; justify-content: space-between; align-items: center; }
.header h1 { font-size: 24px; color: #58a6ff; }
.header .meta { color: #8b949e; font-size: 13px; margin-top: 4px; }
.scan-btn { background: #238636; color: #fff; border: none; padding: 8px 20px; border-radius: 6px; font-size: 14px; cursor: pointer; }
.scan-btn:hover { background: #2ea043; }
.scan-btn:disabled { background: #21262d; color: #484f58; cursor: not-allowed; }
.stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 12px; margin-bottom: 24px; }
.stat-card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; text-align: center; }
.stat-card .value { font-size: 28px; font-weight: 700; }
.stat-card .label { font-size: 11px; color: #8b949e; text-transform: uppercase; letter-spacing: 0.05em; }
.critical .value { color: #f85149; }
.high .value { color: #d29922; }
.medium .value { color: #58a6ff; }
.low .value { color: #3fb950; }
.info .value { color: #8b949e; }
.severity-bars { margin-bottom: 24px; }
.severity-bar { display: flex; align-items: center; gap: 8px; margin: 4px 0; font-size: 13px; }
.severity-bar .bar { flex: 1; height: 18px; background: #21262d; border-radius: 4px; overflow: hidden; }
.severity-bar .bar-fill { height: 100%; border-radius: 4px; transition: width 0.5s; }
.bar-critical .bar-fill { background: #f85149; }
.bar-high .bar-fill { background: #d29922; }
.bar-medium .bar-fill { background: #58a6ff; }
.bar-low .bar-fill { background: #3fb950; }
.bar-info .bar-fill { background: #8b949e; }
table { width: 100%; border-collapse: collapse; margin-bottom: 24px; }
th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #21262d; font-size: 13px; }
th { background: #161b22; color: #58a6ff; font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
tr:hover { background: #1c2128; }
pre { background: #161b22; padding: 6px; border-radius: 4px; font-size: 11px; overflow-x: auto; white-space: pre-wrap; }
.severity-badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 10px; font-weight: 600; text-transform: uppercase; }
.severity-critical { background: #f8514933; color: #f85149; }
.severity-high { background: #d2992233; color: #d29922; }
.severity-medium { background: #58a6ff33; color: #58a6ff; }
.severity-low { background: #3fb95033; color: #3fb950; }
.severity-informational { background: #8b949e33; color: #8b949e; }
.section { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 24px; }
.section h2 { color: #58a6ff; font-size: 18px; margin-bottom: 12px; }
.filter-bar { margin-bottom: 12px; display: flex; gap: 6px; flex-wrap: wrap; }
.filter-btn { padding: 4px 12px; border: 1px solid #30363d; border-radius: 16px; background: transparent; color: #c9d1d9; cursor: pointer; font-size: 11px; }
.filter-btn:hover, .filter-btn.active { background: #1f6feb33; border-color: #58a6ff; color: #58a6ff; }
.languages { display: flex; gap: 6px; flex-wrap: wrap; }
.lang-badge { background: #21262d; padding: 3px 10px; border-radius: 12px; font-size: 11px; color: #8b949e; }
.spinner { display: inline-block; width: 16px; height: 16px; border: 2px solid #30363d; border-top-color: #58a6ff; border-radius: 50%; animation: spin .6s linear infinite; margin-left: 8px; vertical-align: middle; }
@keyframes spin { to { transform: rotate(360deg); } }
.status-text { font-size: 13px; color: #8b949e; display: flex; align-items: center; gap: 6px; }
.footer { text-align: center; color: #484f58; font-size: 12px; padding: 20px; }
.debug-details { margin: 4px 0; }
.debug-details summary { font-size: 11px; padding: 2px 0; }
.debug-content { font-size: 11px; padding: 8px; background: #0d1117; border: 1px solid #30363d; border-radius: 4px; margin-top: 4px; }
.debug-content p { margin: 4px 0; }
.fix-btn { background: #238636; color: #fff; border: none; padding: 4px 12px; border-radius: 4px; font-size: 11px; cursor: pointer; margin-top: 6px; }
.fix-btn:hover { background: #2ea043; }
.fix-btn:disabled { background: #21262d; color: #484f58; cursor: not-allowed; }
.fix-result { font-size: 11px; margin-top: 4px; padding: 4px; border-radius: 4px; }
.fix-success { color: #3fb950; }
.fix-error { color: #f85149; }
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <div>
            <h1>CodeSentinel Dashboard</h1>
            <div class="meta" id="scan-meta">No scan data yet</div>
        </div>
        <div style="display:flex;align-items:center;gap:12px">
            <label style="font-size:12px;color:#8b949e;display:flex;align-items:center;gap:4px">
                <input type="checkbox" id="debug-toggle"> Debug
            </label>
            <label style="font-size:12px;color:#8b949e;display:flex;align-items:center;gap:4px">
                <input type="checkbox" id="osv-toggle"> OSV.dev
            </label>
            <input type="hidden" id="api-token" value="">
            <span class="status-text" id="status-text"><span class="spinner" id="spinner"></span><span id="status-label">Ready</span></span>
            <button class="scan-btn" id="scan-btn" onclick="runScan()">Run Scan</button>
        </div>
    </div>

    <div id="scan-status"></div>
    <div id="dashboard-content">
        <p style="color:#8b949e;text-align:center;padding:40px">Click <strong>Run Scan</strong> to analyze the repository.</p>
    </div>

    <div class="footer">CodeSentinel &middot; Local-first codebase auditor</div>
</div>

<script>
let scanRunning = false;
let pollTimer = null;
let currentTaskId = null;

function setStatus(text, busy) {
    document.getElementById('status-label').textContent = text;
    let spinner = document.getElementById('spinner');
    spinner.style.display = busy ? 'inline-block' : 'none';
}

async function runScan() {
    if (scanRunning) return;
    scanRunning = true;
    document.getElementById('scan-btn').disabled = true;
    setStatus('Starting...', true);
    document.getElementById('scan-status').innerHTML = '<div class="section"><p>Queuing scan...</p></div>';

    try {
        let debug = document.getElementById('debug-toggle').checked;
        let osv = document.getElementById('osv-toggle').checked;
        let token = document.getElementById('api-token').value;
        let auth = token ? '&token=' + token : '';
        let resp = await fetch('/api/scan/async?debug=' + debug + '&use_osv=' + osv + auth);
        let data = await resp.json();
        if (data.error) {
            document.getElementById('scan-status').innerHTML = '<div class="section"><p style="color:#f85149">Error: ' + data.error + '</p></div>';
            setStatus('Error', false);
            scanRunning = false;
            document.getElementById('scan-btn').disabled = false;
            return;
        }
        currentTaskId = data.task_id;
        pollTimer = setInterval(pollScan, 500);
    } catch (e) {
        document.getElementById('scan-status').innerHTML = '<div class="section"><p style="color:#f85149">Error: ' + e.message + '</p></div>';
        setStatus('Error', false);
        scanRunning = false;
        document.getElementById('scan-btn').disabled = false;
    }
}

async function pollScan() {
    try {
        let token = document.getElementById('api-token').value;
        let auth = token ? '&token=' + token : '';
        let tid = currentTaskId ? 'task_id=' + currentTaskId : '';
        let resp = await fetch('/api/scan/status?' + tid + auth);
        let data = await resp.json();
        if (data.scanning) {
            setStatus(data.progress || 'Scanning...', true);
        } else {
            clearInterval(pollTimer);
            scanRunning = false;
            document.getElementById('scan-btn').disabled = false;
            setStatus('Complete', false);
            document.getElementById('scan-status').innerHTML = '';
            renderDashboard(data, document.getElementById('debug-toggle').checked);
        }
    } catch (e) {
        clearInterval(pollTimer);
        scanRunning = false;
        document.getElementById('scan-btn').disabled = false;
        setStatus('Error', false);
    }
}

async function applyFix(btn) {
    let file = btn.dataset.file;
    let line = parseInt(btn.dataset.line);
    let title = btn.dataset.title;
    let token = document.getElementById('api-token').value;
    btn.disabled = true;
    btn.textContent = 'Fixing...';

    try {
        let url = '/api/fix' + (token ? '?token=' + token : '');
        let resp = await fetch(url, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({file: file, line: line, title: title})
        });
        let result = await resp.json();
        let div = document.createElement('div');
        div.className = 'fix-result ' + (result.success ? 'fix-success' : 'fix-error');
        div.textContent = result.success ? 'Fix applied successfully' : 'Error: ' + (result.error || 'unknown');
        btn.parentNode.appendChild(div);
        btn.textContent = result.success ? 'Fixed' : 'Fix Failed';
    } catch (e) {
        let div = document.createElement('div');
        div.className = 'fix-result fix-error';
        div.textContent = 'Error: ' + e.message;
        btn.parentNode.appendChild(div);
        btn.textContent = 'Error';
    }
}

function renderDashboard(data, debug) {
    let s = data.summary || {};
    let sev = s.severity_distribution || {};
    let findings = data.findings || [];
    let hotspots = data.file_hotspots || [];
    let deps = data.dependencies || [];
    let langs = s.languages || {};

    let total = (sev.critical || 0) + (sev.high || 0) + (sev.medium || 0) + (sev.low || 0) + (sev.informational || 0);

    document.getElementById('scan-meta').textContent =
        'Scan: ' + (s.scan_id || '--') +
        ' | Files: ' + (s.files_scanned || 0) +
        ' | Duration: ' + (s.duration_ms || 0) + 'ms' +
        ' | Findings: ' + total;

    let html = '';
    html += '<div class="stats-grid">';
    html += statCard('Files Scanned', s.files_scanned || 0, '');
    html += statCard('Critical', sev.critical || 0, 'critical');
    html += statCard('High', sev.high || 0, 'high');
    html += statCard('Medium', sev.medium || 0, 'medium');
    html += statCard('Low', sev.low || 0, 'low');
    html += statCard('Info', sev.informational || 0, 'info');
    html += '</div>';

    let maxVal = Math.max(sev.critical || 0, sev.high || 0, sev.medium || 0, sev.low || 0, sev.informational || 0, 1);
    html += '<div class="section"><h2>Severity Distribution</h2><div class="severity-bars">';
    html += sevBar('critical', 'Critical', sev.critical || 0, maxVal);
    html += sevBar('high', 'High', sev.high || 0, maxVal);
    html += sevBar('medium', 'Medium', sev.medium || 0, maxVal);
    html += sevBar('low', 'Low', sev.low || 0, maxVal);
    html += sevBar('info', 'Info', sev.informational || 0, maxVal);
    html += '</div></div>';

    if (Object.keys(langs).length > 0) {
        html += '<div class="section"><h2>Languages</h2><div class="languages">';
        for (let [lang, count] of Object.entries(langs)) {
            html += '<span class="lang-badge">' + lang + ': ' + count + ' files</span>';
        }
        html += '</div></div>';
    }

    let extraCol = debug ? '<th>Debug</th>' : '';
    html += '<div class="section"><h2>Findings (' + findings.length + ')</h2>';
    html += '<div class="filter-bar">';
    html += '<button class="filter-btn active" onclick="filterFindings(\'all\')">All</button>';
    html += '<button class="filter-btn" onclick="filterFindings(\'critical\')">Critical</button>';
    html += '<button class="filter-btn" onclick="filterFindings(\'high\')">High</button>';
    html += '<button class="filter-btn" onclick="filterFindings(\'medium\')">Medium</button>';
    html += '<button class="filter-btn" onclick="filterFindings(\'low\')">Low</button>';
    html += '<button class="filter-btn" onclick="filterFindings(\'informational\')">Info</button>';
    html += '</div><div style="overflow-x:auto"><table><thead><tr><th>Severity</th><th>Title</th><th>File:Line</th><th>Confidence</th><th>Category</th><th>Evidence</th>' + extraCol + '</tr></thead><tbody>';

    for (let f of findings) {
        let sevClass = f.severity || 'informational';
        let evidence = (f.evidence || '').slice(0, 120);
        html += '<tr class="finding-row" data-severity="' + sevClass + '">';
        html += '<td><span class="severity-badge severity-' + sevClass + '">' + sevClass + '</span></td>';
        html += '<td>' + (f.title || '') + '</td>';
        html += '<td>' + (f.file || '') + ':' + (f.line || '') + '</td>';
        html += '<td>' + (f.confidence || '') + '</td>';
        html += '<td>' + (f.category || '') + '</td>';
        html += '<td><pre>' + escapeHtml(evidence) + '</pre></td>';
        if (debug) {
            let rc = f.root_cause || '';
            let imp = f.impact || '';
            let fixText = f.fix || '';
            html += '<td><details class="debug-details"><summary style="cursor:pointer;color:#58a6ff;font-size:11px">Root Cause</summary>';
            html += '<div class="debug-content">';
            html += '<p><strong>Root Cause:</strong><br>' + escapeHtml(rc) + '</p>';
            html += '<p><strong>Impact:</strong><br>' + escapeHtml(imp) + '</p>';
            html += '<p><strong>Recommended Fix:</strong><br>' + escapeHtml(fixText) + '</p>';
            if (f.file && f.line) {
                html += '<button class="fix-btn" data-file="' + escapeHtml(f.file) + '" data-line="' + f.line + '" data-title="' + escapeHtml(f.title) + '" onclick="applyFix(this)">Fix</button>';
            }
            html += '</div></details></td>';
        }
        html += '</tr>';
    }
    html += '</tbody></table></div></div>';

    if (hotspots.length > 0) {
        html += '<div class="section"><h2>File Hotspots</h2><div style="overflow-x:auto"><table><thead><tr><th>File</th><th>Findings</th><th>Risk Score</th><th>Top Severity</th></tr></thead><tbody>';
        for (let h of hotspots) {
            html += '<tr><td>' + h.file + '</td><td>' + (h.finding_count || 0) + '</td><td>' + (h.risk_score || 0).toFixed(1) + '</td>';
            html += '<td><span class="severity-badge severity-' + h.top_severity + '">' + h.top_severity + '</span></td></tr>';
        }
        html += '</tbody></table></div></div>';
    }

    if (deps.length > 0) {
        html += '<div class="section"><h2>Dependencies (' + deps.length + ')</h2><div style="overflow-x:auto"><table><thead><tr><th>Package</th><th>Version</th><th>Source</th><th>Vulnerable</th><th>Abandoned</th></tr></thead><tbody>';
        for (let d of deps) {
            html += '<tr><td>' + (d.name || '') + '</td><td>' + (d.version || '') + '</td><td>' + (d.source || '') + '</td>';
            html += '<td>' + (d.vulnerable ? 'Yes' : 'No') + '</td><td>' + (d.abandoned ? 'Yes' : 'No') + '</td></tr>';
        }
        html += '</tbody></table></div></div>';
    }

    document.getElementById('dashboard-content').innerHTML = html;
}

function statCard(label, value, cls) {
    return '<div class="stat-card ' + cls + '"><div class="value">' + value + '</div><div class="label">' + label + '</div></div>';
}

function sevBar(cls, label, count, maxVal) {
    let pct = (count / maxVal) * 100;
    return '<div class="severity-bar bar-' + cls + '"><span>' + label + '</span><div class="bar"><div class="bar-fill" style="width:' + pct + '%"></div></div><span>' + count + '</span></div>';
}

function filterFindings(severity) {
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    event.target.classList.add('active');
    document.querySelectorAll('.finding-row').forEach(row => {
        row.style.display = (severity === 'all' || row.dataset.severity === severity) ? '' : 'none';
    });
}

function escapeHtml(text) {
    let d = document.createElement('div');
    d.textContent = text;
    return d.innerHTML;
}

// Load previous scan on startup
(async function() {
    try {
        let token = document.getElementById('api-token').value;
        let auth = token ? '?token=' + token : '';
        let resp = await fetch('/api/report' + auth);
        if (resp.ok) {
            let data = await resp.json();
            renderDashboard(data, false);
        }
    } catch (e) {}
})();
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
@limiter.limit("60/minute")
def dashboard(request: Request):
    html = DASHBOARD_HTML
    if API_KEY:
        html = html.replace('<input type="hidden" id="api-token" value="">', f'<input type="hidden" id="api-token" value="{API_KEY}">')
    return html


@app.post("/api/auth/register")
@limiter.limit("10/minute")
def register(request: Request, data: dict):
    if not os.environ.get("CODESENTINEL_ALLOW_REGISTRATION", "").lower() in ("1", "true", "yes"):
        return JSONResponse({"error": "Registration is disabled"}, status_code=status.HTTP_403_FORBIDDEN)
    username = data.get("username", "")
    password = data.get("password", "")
    try:
        user = _auth.register(username, password)
        return {"success": True, "username": user.username, "role": user.role}
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=status.HTTP_400_BAD_REQUEST)


@app.post("/api/auth/login")
@limiter.limit("10/minute")
def login(request: Request, data: dict):
    username = data.get("username", "")
    password = data.get("password", "")
    try:
        user, session = _auth.login(username, password)
        response = JSONResponse({"success": True, "token": session.token, "username": user.username, "role": user.role})
        response.set_cookie(
            key="session_token",
            value=session.token,
            httponly=True,
            samesite="lax",
            max_age=86400,
            secure=False,
        )
        return response
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=status.HTTP_401_UNAUTHORIZED)


@app.post("/api/auth/logout")
def logout(request: Request, data: dict):
    token = data.get("token", "")
    if not token:
        token = request.cookies.get("session_token", "")
    if token:
        _auth.logout(token)
    response = JSONResponse({"success": True})
    response.delete_cookie("session_token")
    return response


@app.get("/api/auth/me", dependencies=[Depends(verify_token)])
@limiter.limit("30/minute")
def auth_me(request: Request):
    session_token = request.cookies.get("session_token", "")
    if not session_token:
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            session_token = auth_header[7:]
    if session_token:
        session = _auth.validate_session(session_token)
        if session:
            return {"authenticated": True, "username": session.username, "role": session.role}
    if API_KEY:
        return {"authenticated": True, "username": "admin", "role": "admin", "api_key": True}
    return {"authenticated": False}


@app.get("/api/report", dependencies=[Depends(verify_token)])
@limiter.limit("60/minute")
def get_report(request: Request):
    latest = task_manager.latest_completed()
    if latest is None or latest.result is None:
        return JSONResponse({"error": "No scan data yet"}, status_code=404)
    return latest.result.to_dict()


@app.get("/api/scans", dependencies=[Depends(verify_token)])
@limiter.limit("30/minute")
def list_scans(request: Request, limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0)):
    scans = _history.list_scans(limit=limit, offset=offset)
    total = _history.count()
    return {"total": total, "scans": scans}


@app.get("/api/scans/{scan_id}", dependencies=[Depends(verify_token)])
@limiter.limit("30/minute")
def get_scan(request: Request, scan_id: str):
    report = _history.get_report(scan_id)
    if report is None:
        return JSONResponse({"error": "Scan not found"}, status_code=404)
    return report.to_dict()


@app.post("/api/webhook/github")
@limiter.limit("20/minute")
async def github_webhook(request: Request):
    return await handle_github_webhook(request, task_manager, PROJECT_ROOT)


@app.post("/api/webhook/gitlab")
@limiter.limit("20/minute")
async def gitlab_webhook(request: Request):
    return await handle_gitlab_webhook(request, task_manager, PROJECT_ROOT)


@app.get("/api/scan", dependencies=[Depends(verify_token)])
@limiter.limit("5/minute")
def run_scan_sync(
    request: Request,
    debug: bool = Query(False, description="Include root cause analysis"),
    use_osv: bool = Query(False, description="Query OSV.dev for vulnerability advisories"),
):
    task_id = task_manager.create_task(debug=debug, use_osv=use_osv)
    try:
        report = task_manager._run_sync_scan(task_id, PROJECT_ROOT)
        _history.save_scan(report)
        app_config = Config.load()
        output_dir = Path(app_config.report_dir)
        JSONReporter(report, output_dir).generate()
        result = report.to_dict()
        if debug:
            for f in result.get("findings", []):
                f["root_cause"] = _get_root_cause(Finding(**f))
                f["impact"] = _get_impact(Finding(**f))
        return result
    except RuntimeError as e:
        return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/scan/async", dependencies=[Depends(verify_token)])
@limiter.limit("5/minute")
def run_scan_async(
    request: Request,
    debug: bool = Query(False, description="Include root cause analysis"),
    use_osv: bool = Query(False, description="Query OSV.dev for vulnerability advisories"),
):
    task_id = task_manager.create_task(debug=debug, use_osv=use_osv)
    task_manager.start_task(task_id, PROJECT_ROOT)

    return {"task_id": task_id, "status": "started"}


@app.get("/api/scan/status")
@limiter.limit("60/minute")
def scan_status(request: Request, task_id: str = Query("", description="Task ID from /api/scan/async")):
    if not task_id:
        latest = task_manager.latest_task()
        if latest is None:
            return {"scanning": False, "error": "No scan data"}
        if latest.status == "running":
            return {"scanning": True, "task_id": latest.task_id, "progress": latest.progress}
        if latest.status == "completed":
            result = latest.result.to_dict() if latest.result else {}
            return {"scanning": False, "task_id": latest.task_id, **result}
        return {"scanning": False, "status": latest.status, "error": latest.error or "Unknown status"}

    task = task_manager.get_task(task_id)
    if task is None:
        return JSONResponse({"error": "Unknown task"}, status_code=404)

    if task.status == "running":
        return {"scanning": True, "task_id": task_id, "progress": task.progress}

    if task.status == "failed":
        app_config = Config.load()
        latest = task_manager.latest_completed()
        result = latest.result.to_dict() if latest and latest.result else {}
        return {"scanning": False, "task_id": task_id, "error": task.error, **result}

    _history.save_scan(task.result)
    app_config = Config.load()
    output_dir = Path(app_config.report_dir)
    JSONReporter(task.result, output_dir).generate()
    result = task.result.to_dict() if task.result else {}
    return {"scanning": False, "task_id": task_id, **result}


@app.post("/api/fix", dependencies=[Depends(verify_token)])
@limiter.limit("10/minute")
def apply_fix(request: Request, data: dict):
    from codesentinel.fix.engine import FixEngine
    from codesentinel.fix.cache import FixCache
    from codesentinel.models.finding import Finding as FindingModel
    from codesentinel.models.config import FixConfig
    from codesentinel.fix.providers import ProviderFactory

    file = data.get("file", "")
    line = data.get("line", 0)
    title = data.get("title", "")
    ai_provider = data.get("ai_provider", "")

    if not file or not line or not title:
        return {"success": False, "error": "Missing required fields: file, line, title"}

    try:
        repo_path = PROJECT_ROOT
        raw_path = repo_path / file
        file_path = raw_path.resolve()
        try:
            file_path.relative_to(repo_path.resolve())
        except ValueError:
            return {"success": False, "error": "Path traversal blocked"}
        if not file_path.exists():
            return {"success": False, "error": f"File not found: {file_path}"}

        finding = FindingModel(title=title, file=file, line=line)

        config = ScanConfig(path=repo_path, ai_provider=ai_provider or "")
        app_config = Config.load()

        fix_config = FixConfig(
            enabled=True,
            provider=config.ai_provider or "ollama",
            model=config.ai_model or "",
            api_key=config.ai_api_key or "",
            base_url=config.ai_base_url or "",
        )
        provider = ProviderFactory.create(fix_config)
        fix_cache = FixCache(Path(app_config.cache_dir))
        engine = FixEngine(config=fix_config, ai_provider=provider, cache=fix_cache)

        suggestion = engine.generate_fix(finding, file_path)
        if suggestion is None:
            return {"success": False, "error": "Could not generate fix"}

        success = engine.apply_fix(finding, suggestion.fix_code, file_path, project_root=repo_path)
        return {"success": success, "fix_code": suggestion.fix_code}
    except Exception as e:
        logger.exception("Fix failed")
        return {"success": False, "error": str(e)}


def serve(host: str = "127.0.0.1", port: int = 8080, ssl_certfile: str | None = None, ssl_keyfile: str | None = None) -> None:
    import uvicorn
    if API_KEY:
        logger.info("Server authentication enabled (CODESENTINEL_API_KEY)")
    else:
        logger.warning("No CODESENTINEL_API_KEY set — server is unauthenticated! Set CODESENTINEL_API_KEY=<key> to enable authentication")
    proto = "https" if ssl_certfile else "http"
    logger.info("Dashboard: %s://%s:%d", proto, host, port)
    uvicorn.run(app, host=host, port=port, log_level="info", ssl_certfile=ssl_certfile, ssl_keyfile=ssl_keyfile)


_load_latest_report()
