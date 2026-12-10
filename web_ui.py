import asyncio
import json
import os
import subprocess
import sys
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent import (
    analyze_with_agent,
    audit_github_repo,
    audit_local_folder,
    format_audit_markdown,
    investigate_local_error,
)
from github_oauth import (
    authenticate_and_sync_account,
    decode_session_cookie,
    encode_session_cookie,
    get_default_oauth_client_id,
    list_user_repos,
    poll_device_token,
    request_device_code,
    resolve_github_token,
)
from llm import MODEL as DEFAULT_MODEL, check_ollama_status


MAX_REQUEST_BYTES = 1_048_576
SESSION_COOKIE_NAME = "repolens_session"
SESSION_MAX_AGE = 30 * 24 * 60 * 60

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>RepoLens — Read-Only AI Code &amp; Security Advisor</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131a2e;
      --panel-2: #19223c;
      --border: #283558;
      --text: #e6ecff;
      --muted: #9aa7cc;
      --accent: #5b8cff;
      --accent-hover: #4778f5;
      --ok: #2ecc71;
      --warn: #f39c12;
      --err: #ff5c6c;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .layout {
      display: grid;
      grid-template-columns: 290px 1fr;
      min-height: 100vh;
    }
    aside {
      background: var(--panel);
      border-right: 1px solid var(--border);
      padding: 20px;
      display: flex;
      flex-direction: column;
      gap: 18px;
    }
    main {
      padding: 26px 32px;
      max-width: 1040px;
      width: 100%;
    }
    h1 { margin: 0 0 4px; font-size: 1.65rem; }
    h2 { margin: 0 0 12px; font-size: 1.1rem; }
    h3 { margin: 0 0 10px; font-size: 0.86rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
    p.subtitle { margin: 0 0 18px; color: var(--muted); font-size: 0.93rem; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 16px;
    }
    label { display: block; font-size: 0.84rem; color: var(--muted); margin-bottom: 6px; }
    input, textarea, select {
      width: 100%;
      background: var(--panel-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 11px;
      font-size: 0.92rem;
      margin-bottom: 12px;
      font-family: inherit;
    }
    textarea { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; resize: vertical; }
    button {
      background: var(--accent);
      color: #fff;
      border: 0;
      border-radius: 8px;
      padding: 10px 15px;
      font-size: 0.9rem;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover { background: var(--accent-hover); }
    button.secondary { background: var(--panel-2); border: 1px solid var(--border); color: var(--text); }
    button.secondary:hover { background: #222e4f; }
    button:disabled { opacity: 0.6; cursor: wait; }
    .tabs { display: flex; gap: 8px; margin-bottom: 18px; flex-wrap: wrap; }
    .tab-btn {
      background: var(--panel);
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 9px 16px;
      border-radius: 9px;
      cursor: pointer;
      font-weight: 600;
    }
    .tab-btn.active { background: var(--accent); border-color: var(--accent); color: #fff; }
    .tab-pane { display: none; }
    .tab-pane.active { display: block; }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 600;
    }
    .badge.ok { background: rgba(46, 204, 113, 0.16); color: var(--ok); }
    .badge.warn { background: rgba(243, 156, 18, 0.16); color: var(--warn); }
    .badge.High { background: rgba(255, 92, 108, 0.18); color: var(--err); }
    .badge.Medium { background: rgba(243, 156, 18, 0.18); color: var(--warn); }
    .badge.Low { background: rgba(91, 140, 255, 0.18); color: #92b4ff; }
    .folder-bar {
      display: flex;
      align-items: center;
      gap: 10px;
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 8px 10px;
      margin-bottom: 14px;
      flex-wrap: wrap;
    }
    .folder-path {
      flex: 1;
      min-width: 160px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.85rem;
      color: var(--text);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .account-card {
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
      margin-bottom: 10px;
    }
    .account-user {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 8px;
    }
    .account-avatar {
      width: 36px;
      height: 36px;
      border-radius: 50%;
      border: 1px solid var(--border);
      object-fit: cover;
      background: var(--panel);
    }
    .chips { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 10px; }
    .chip {
      background: var(--panel-2);
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 5px 10px;
      border-radius: 999px;
      font-size: 0.79rem;
      font-weight: 500;
      cursor: pointer;
    }
    .chip:hover { color: var(--text); border-color: var(--accent); }
    details summary {
      cursor: pointer;
      color: var(--muted);
      font-size: 0.82rem;
      user-select: none;
      margin-top: 8px;
    }
    details[open] summary { margin-bottom: 10px; }
    .metrics {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
      gap: 10px;
      margin-bottom: 14px;
    }
    .metric {
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
    }
    .metric .num { font-size: 1.45rem; font-weight: 700; }
    .metric .lbl { font-size: 0.8rem; color: var(--muted); }
    pre {
      background: #090d19;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      font-size: 0.84rem;
      white-space: pre-wrap;
    }
    .finding {
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 12px;
      margin-bottom: 10px;
    }
    .finding-head { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 6px; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; }
    .row > * { flex: 1; min-width: 180px; }
    .muted { color: var(--muted); font-size: 0.85rem; }
    @media (max-width: 860px) {
      .layout { grid-template-columns: 1fr; }
      aside { border-right: 0; border-bottom: 1px solid var(--border); }
    }
  </style>
</head>
<body>
<div class="layout">
  <aside>
    <div>
      <h3>RepoLens Account</h3>
      <div id="gh-connect-box">
        <p class="muted" style="margin:0 0 10px;">Sign in with GitHub to create your RepoLens account and auto-access all your private &amp; internal repos.</p>
        <button id="btn-gh-signin" style="width:100%;" onclick="startOAuth()">Continue with GitHub</button>
        <div id="oauth-flow-box" style="display:none;margin-top:10px;" class="account-card">
          <div id="oauth-code-info" class="muted"></div>
          <div class="row" style="margin-top:10px;">
            <button class="secondary" onclick="cancelOAuth()">Cancel</button>
          </div>
        </div>
        <details>
          <summary>Advanced: Token or Custom Client ID</summary>
          <label for="oauth-client-id">OAuth App Client ID</label>
          <input id="oauth-client-id" placeholder="Ov23li..." />
          <label for="pat-input">Read-Only GitHub Token (PAT)</label>
          <input id="pat-input" type="password" placeholder="ghp_... / github_pat_..." />
          <button class="secondary" style="width:100%;" onclick="usePat()">Sign In with Token</button>
        </details>
      </div>

      <div id="gh-connected-box" style="display:none;">
        <div class="account-card">
          <div class="account-user">
            <img id="gh-avatar" class="account-avatar" alt="" style="display:none;" />
            <div>
              <div id="gh-name" style="font-weight:600;font-size:0.95rem;">GitHub Account</div>
              <div id="gh-login" class="muted"></div>
            </div>
          </div>
          <div id="gh-repo-summary" class="badge ok">0 repos synced</div>
        </div>
        <div class="row">
          <button class="secondary" onclick="syncRepos()">Sync Repos</button>
          <button class="secondary" onclick="disconnectGitHub()">Sign Out</button>
        </div>
      </div>
    </div>

    <hr style="border-color:var(--border);width:100%;" />

    <div>
      <h3>Local AI (Ollama)</h3>
      <div id="ollama-badge" class="badge warn" style="margin-bottom:10px;">Checking Ollama...</div>
      <label for="model-select">Model</label>
      <select id="model-select"></select>
      <details>
        <summary>Advanced AI Options</summary>
        <label for="custom-model">Custom model tag</label>
        <input id="custom-model" placeholder="e.g. qwen2.5-coder:3b" />
        <button class="secondary" style="width:100%;" onclick="refreshStatus()">Refresh Status</button>
      </details>
    </div>
  </aside>

  <main>
    <h1>🔎 RepoLens</h1>
    <p class="subtitle">Read-only AI code &amp; security auditor and GitHub repository explorer.</p>

    <div class="tabs">
      <button id="tab-btn-local" class="tab-btn active" onclick="switchTab('local', this)">💻 Local Error</button>
      <button id="tab-btn-audit" class="tab-btn" onclick="switchTab('audit', this)">🛡️ Code &amp; Security Audit</button>
      <button id="tab-btn-activity" class="tab-btn" onclick="switchTab('activity', this)">📊 GitHub Activity</button>
    </div>

    <!-- TAB 1: LOCAL ERROR HELPER -->
    <section id="tab-local" class="tab-pane active">
      <div class="card">
        <h2>Explain an Error in a Local Folder</h2>
        <label>Project Folder</label>
        <div class="folder-bar">
          <button type="button" class="secondary" onclick="openFolderDialog()">📁 Open Folder...</button>
          <span id="local-folder-label" class="folder-path" title="">Loading folder...</span>
        </div>
        <label for="error-text">Error Message or Traceback</label>
        <textarea id="error-text" rows="5" placeholder="Paste your error or traceback here..."></textarea>
        <label for="error-question">Question (optional)</label>
        <input id="error-question" placeholder="How can I fix this safely?" />
        <button id="btn-local" onclick="runLocalError()">🔍 Suggest Checks</button>
      </div>
      <div id="local-output"></div>
    </section>

    <!-- TAB 2: CODE & SECURITY AUDIT -->
    <section id="tab-audit" class="tab-pane">
      <div class="card">
        <h2>Read-Only Code &amp; Security Audit</h2>
        <div id="audit-source-wrap">
          <label for="audit-source">Target</label>
          <select id="audit-source" onchange="toggleAuditSource()">
            <option value="local">Local Folder</option>
            <option value="github">GitHub Repository (Account / Public)</option>
          </select>
        </div>

        <div id="audit-local-wrap">
          <label>Project Folder</label>
          <div class="folder-bar">
            <button type="button" class="secondary" onclick="openFolderDialog()">📁 Open Folder...</button>
            <span id="audit-folder-label" class="folder-path" title="">Loading folder...</span>
          </div>
        </div>

        <div id="audit-gh-wrap" style="display:none;">
          <div id="audit-repo-picker-wrap" style="display:none;">
            <label for="audit-repo-picker">Your GitHub Repositories (Public, Private &amp; Internal)</label>
            <select id="audit-repo-picker" onchange="pickRepo('audit-repo-picker','audit-repo')"></select>
          </div>
          <label for="audit-repo">Repository (owner/repo)</label>
          <input id="audit-repo" placeholder="Select above or enter owner/repo" />
        </div>

        <label for="audit-focus">Focus (optional)</label>
        <input id="audit-focus" placeholder="e.g. Security risks and missing environment variables" />
        <button id="btn-audit" onclick="runAudit()">🛡️ Run Audit</button>
      </div>
      <div id="audit-output"></div>
    </section>

    <!-- TAB 3: GITHUB ACTIVITY -->
    <section id="tab-activity" class="tab-pane">
      <div class="card">
        <h2>GitHub Activity Investigator</h2>
        <div id="mcp-repo-picker-wrap" style="display:none;">
          <label for="mcp-repo-picker">Your GitHub Repositories (Public, Private &amp; Internal)</label>
          <select id="mcp-repo-picker" onchange="pickRepo('mcp-repo-picker','mcp-repo')"></select>
        </div>
        <label for="mcp-repo">Repository (owner/repo)</label>
        <input id="mcp-repo" placeholder="Select above or enter owner/repo" />

        <label>Quick Questions</label>
        <div class="chips">
          <button type="button" class="chip" onclick="setActivityQuestion('Which areas of this repository should be investigated first?')">Areas to check first</button>
          <button type="button" class="chip" onclick="setActivityQuestion('How many stale issues are currently present?')">Stale issues</button>
          <button type="button" class="chip" onclick="setActivityQuestion('How active is recent development?')">Recent activity</button>
          <button type="button" class="chip" onclick="setActivityQuestion('Is contributor activity concentrated?')">Contributor risk</button>
        </div>
        <label for="mcp-question">Question</label>
        <textarea id="mcp-question" rows="2">Which areas of this repository should be investigated first?</textarea>
        <button id="btn-mcp" onclick="runActivity()">🔍 Investigate Activity</button>
      </div>
      <div id="activity-output"></div>
    </section>
  </main>
</div>

<script>
let state = {
  folderPath: "",
  signedIn: false,
  repos: [],
  deviceCode: "",
  clientId: "",
  pollTimer: null,
  lastAudit: null,
  lastAuditMarkdown: ""
};

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getActiveModel() {
  const custom = document.getElementById("custom-model").value.trim();
  const selected = document.getElementById("model-select").value;
  return custom || selected || "qwen3:1.7b";
}

function setFolderPath(path) {
  state.folderPath = path || "";
  const label = state.folderPath || "No folder selected";
  ["local-folder-label", "audit-folder-label"].forEach(id => {
    const el = document.getElementById(id);
    el.textContent = label;
    el.title = label;
  });
}

async function openFolderDialog() {
  try {
    const res = await apiPost("/api/pick-folder", {initial_dir: state.folderPath});
    if (!res.cancelled && res.folder_path) {
      setFolderPath(res.folder_path);
    }
  } catch (err) {
    alert(err.message);
  }
}

function switchTab(name, btn) {
  document.querySelectorAll(".tab-pane").forEach(el => el.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach(el => el.classList.remove("active"));
  document.getElementById("tab-" + name).classList.add("active");
  btn.classList.add("active");
}

function toggleAuditSource() {
  const src = document.getElementById("audit-source").value;
  document.getElementById("audit-local-wrap").style.display = src === "local" ? "block" : "none";
  document.getElementById("audit-gh-wrap").style.display = src === "github" ? "block" : "none";
}

function setActivityQuestion(q) {
  document.getElementById("mcp-question").value = q;
}

function pickRepo(pickerId, inputId) {
  const val = document.getElementById(pickerId).value;
  if (val) document.getElementById(inputId).value = val;
}

async function apiPost(url, payload) {
  const resp = await fetch(url, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(payload || {})
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || "Request failed");
  return data;
}

function applyAccountState(account) {
  if (!account || !account.signed_in) {
    state.signedIn = false;
    state.repos = [];
    document.getElementById("gh-connect-box").style.display = "block";
    document.getElementById("gh-connected-box").style.display = "none";
    document.getElementById("audit-repo-picker-wrap").style.display = "none";
    document.getElementById("mcp-repo-picker-wrap").style.display = "none";
    return;
  }

  state.signedIn = true;
  state.repos = account.repos || [];
  document.getElementById("gh-connect-box").style.display = "none";
  document.getElementById("gh-connected-box").style.display = "block";

  const user = account.user || {};
  document.getElementById("gh-name").textContent = user.name || user.login || "GitHub Account";
  document.getElementById("gh-login").textContent = user.login ? `@${user.login}` : "";
  const avatarEl = document.getElementById("gh-avatar");
  if (user.avatar_url) {
    avatarEl.src = user.avatar_url;
    avatarEl.style.display = "block";
  } else {
    avatarEl.style.display = "none";
  }

  const privateCount = state.repos.filter(r => r.private || r.visibility === "internal").length;
  document.getElementById("gh-repo-summary").textContent =
    `${state.repos.length} repos synced (${privateCount} private/internal)`;

  const options = `<option value="">Choose a repository...</option>` +
    state.repos.map(r => {
      const vis = r.visibility && r.visibility !== "public" ? ` · ${r.visibility}` : "";
      return `<option value="${esc(r.full_name)}">${esc(r.full_name)}${esc(vis)}</option>`;
    }).join("");

  [
    ["audit-repo-picker", "audit-repo-picker-wrap", "audit-repo"],
    ["mcp-repo-picker", "mcp-repo-picker-wrap", "mcp-repo"]
  ].forEach(([selId, wrapId, inputId]) => {
    const sel = document.getElementById(selId);
    const wrap = document.getElementById(wrapId);
    const input = document.getElementById(inputId);
    sel.innerHTML = options;
    wrap.style.display = state.repos.length ? "block" : "none";
    if (state.repos.length && !input.value.trim()) {
      input.value = state.repos[0].full_name;
      sel.value = state.repos[0].full_name;
    }
  });
}

async function refreshStatus() {
  try {
    const resp = await fetch("/api/status");
    const data = await resp.json();
    const badge = document.getElementById("ollama-badge");
    if (data.ollama.running) {
      badge.className = "badge ok";
      badge.textContent = "Ollama running locally";
    } else {
      badge.className = "badge warn";
      badge.textContent = "Ollama offline (fallback active)";
    }

    const sel = document.getElementById("model-select");
    const models = data.ollama.models.length ? data.ollama.models : [data.default_model];
    if (!models.includes(data.default_model)) models.unshift(data.default_model);
    sel.innerHTML = models.map(m => `<option value="${esc(m)}">${esc(m)}</option>`).join("");

    if (!state.folderPath && data.default_folder) {
      setFolderPath(data.default_folder);
    }
    if (data.oauth_client_id && !document.getElementById("oauth-client-id").value) {
      document.getElementById("oauth-client-id").value = data.oauth_client_id;
    }
    applyAccountState(data.account);
  } catch (err) {
    console.error(err);
  }
}

function cancelOAuth() {
  if (state.pollTimer) {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
  state.deviceCode = "";
  document.getElementById("oauth-flow-box").style.display = "none";
  document.getElementById("btn-gh-signin").disabled = false;
}

async function startOAuth() {
  cancelOAuth();
  const cid = document.getElementById("oauth-client-id").value.trim();
  const btn = document.getElementById("btn-gh-signin");
  btn.disabled = true;
  try {
    const flow = await apiPost("/api/oauth/start", {client_id: cid});
    state.deviceCode = flow.device_code;
    state.clientId = cid;
    const intervalMs = Math.max(5, Number(flow.interval || 5)) * 1000;
    document.getElementById("oauth-flow-box").style.display = "block";
    document.getElementById("oauth-code-info").innerHTML =
      `1. Open <a href="${esc(flow.verification_uri)}" target="_blank" style="color:#92b4ff;">${esc(flow.verification_uri)}</a><br>` +
      `2. Enter code: <strong style="color:#fff;font-size:1.05rem;">${esc(flow.user_code)}</strong><br>` +
      `<span class="muted">Waiting automatically for GitHub approval...</span>`;
    schedulePoll(intervalMs);
  } catch (err) {
    btn.disabled = false;
    alert(err.message);
  }
}

function schedulePoll(delayMs) {
  state.pollTimer = setTimeout(async () => {
    if (!state.deviceCode) return;
    try {
      const res = await apiPost("/api/oauth/poll", {
        client_id: state.clientId,
        device_code: state.deviceCode
      });
      if (res.status === "authorized") {
        cancelOAuth();
        applyAccountState(res);
      } else if (res.status === "slow_down") {
        schedulePoll(delayMs + 5000);
      } else if (res.status === "authorization_pending") {
        schedulePoll(delayMs);
      } else {
        cancelOAuth();
        alert(res.message || "GitHub authorization failed.");
      }
    } catch (err) {
      cancelOAuth();
      alert(err.message);
    }
  }, delayMs);
}

async function usePat() {
  const pat = document.getElementById("pat-input").value.trim();
  if (!pat) return alert("Paste a token first.");
  try {
    const account = await apiPost("/api/oauth/user", {token: pat});
    document.getElementById("pat-input").value = "";
    applyAccountState(account);
  } catch (err) {
    alert(err.message);
  }
}

async function syncRepos() {
  try {
    const account = await apiPost("/api/oauth/user", {});
    applyAccountState(account);
  } catch (err) {
    alert(err.message);
  }
}

async function disconnectGitHub() {
  cancelOAuth();
  await apiPost("/api/account/logout", {});
  applyAccountState({signed_in: false});
}

async function runLocalError() {
  if (!state.folderPath) return alert("Please open a project folder first.");
  const btn = document.getElementById("btn-local");
  const out = document.getElementById("local-output");
  btn.disabled = true;
  out.innerHTML = `<div class="card">Inspecting local project files (read-only)...</div>`;
  try {
    const res = await apiPost("/api/local-error", {
      folder_path: state.folderPath,
      error_text: document.getElementById("error-text").value,
      question: document.getElementById("error-question").value,
      model: getActiveModel()
    });
    let html = `<div class="card"><h2>Suggested Checks</h2><pre>${esc(res.advice)}</pre></div>`;
    if (res.snippets && res.snippets.length) {
      html += `<div class="card"><h2>Relevant Code Snippets</h2>` +
        res.snippets.map(s => `<p><strong>${esc(s.file)}${s.line ? ":" + esc(s.line) : ""}</strong></p><pre>${esc(s.code)}</pre>`).join("") +
        `</div>`;
    }
    if (res.static_findings && res.static_findings.length) {
      html += `<div class="card"><h2>Related Static Checks</h2>` +
        res.static_findings.map(renderFinding).join("") + `</div>`;
    }
    out.innerHTML = html;
  } catch (err) {
    out.innerHTML = `<div class="card"><span class="badge High">Error</span> ${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

function renderFinding(f) {
  return `<div class="finding">
    <div class="finding-head">
      <span class="badge ${esc(f.severity)}">${esc(f.severity)}</span>
      <span class="badge Low">${esc(f.category)}</span>
      <strong>${esc(f.file)}:${esc(f.line)}</strong>
      <span>${esc(f.title)}</span>
    </div>
    <div class="muted">${esc(f.detail)}</div>
    <div style="margin-top:6px;"><strong>Check:</strong> ${esc(f.suggested_check)}</div>
  </div>`;
}

function renderFilteredFindings() {
  if (!state.lastAudit) return;
  const cat = document.getElementById("filter-cat").value;
  const sev = document.getElementById("filter-sev").value;
  const items = state.lastAudit.scan.findings.filter(f =>
    (cat === "ALL" || f.category === cat) && (sev === "ALL" || f.severity === sev)
  );
  document.getElementById("findings-list").innerHTML = items.length
    ? items.map(renderFinding).join("")
    : `<div class="muted">No findings match the current filter.</div>`;
}

function downloadMarkdown() {
  if (!state.lastAuditMarkdown) return;
  const blob = new Blob([state.lastAuditMarkdown], {type: "text/markdown"});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "repolens_audit_checklist.md";
  a.click();
}

async function runAudit() {
  const source = document.getElementById("audit-source").value;
  if (source === "local" && !state.folderPath) return alert("Please open a project folder first.");
  const btn = document.getElementById("btn-audit");
  const out = document.getElementById("audit-output");
  btn.disabled = true;
  out.innerHTML = `<div class="card">Running read-only code &amp; security audit...</div>`;
  try {
    const res = await apiPost("/api/audit", {
      source,
      folder_path: state.folderPath,
      repo_slug: document.getElementById("audit-repo").value.trim(),
      focus_question: document.getElementById("audit-focus").value,
      model: getActiveModel()
    });
    state.lastAudit = res.audit;
    state.lastAuditMarkdown = res.markdown;
    const scan = res.audit.scan;
    const cat = scan.summary.by_category;

    out.innerHTML = `
      <div class="metrics">
        <div class="metric"><div class="num">${esc(scan.files_scanned)}</div><div class="lbl">Files Scanned</div></div>
        <div class="metric"><div class="num">${esc(cat.Error || 0)}</div><div class="lbl">Errors</div></div>
        <div class="metric"><div class="num">${esc(cat["Missing Value"] || 0)}</div><div class="lbl">Missing Values</div></div>
        <div class="metric"><div class="num">${esc(cat.Ambiguity || 0)}</div><div class="lbl">Ambiguity</div></div>
        <div class="metric"><div class="num">${esc(cat.Security || 0)}</div><div class="lbl">Security</div></div>
      </div>
      <div class="card">
        <div class="row" style="align-items:center;">
          <h2 style="margin:0;">Local AI Priority Summary</h2>
          <button class="secondary" style="flex:0 0 auto;" onclick="downloadMarkdown()">⬇️ Download Markdown Checklist</button>
        </div>
        <pre style="margin-top:12px;">${esc(res.audit.ai_summary)}</pre>
      </div>
      <div class="card">
        <h2>Suggested Checks (${esc(scan.findings.length)})</h2>
        <div class="row">
          <select id="filter-cat" onchange="renderFilteredFindings()">
            <option value="ALL">All Categories</option>
            <option value="Error">Error</option>
            <option value="Missing Value">Missing Value</option>
            <option value="Ambiguity">Ambiguity</option>
            <option value="Security">Security</option>
          </select>
          <select id="filter-sev" onchange="renderFilteredFindings()">
            <option value="ALL">All Severities</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>
        <div id="findings-list"></div>
      </div>`;
    renderFilteredFindings();
  } catch (err) {
    out.innerHTML = `<div class="card"><span class="badge High">Error</span> ${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

async function runActivity() {
  const btn = document.getElementById("btn-mcp");
  const out = document.getElementById("activity-output");
  btn.disabled = true;
  out.innerHTML = `<div class="card">Investigating GitHub repository activity...</div>`;
  try {
    const res = await apiPost("/api/activity", {
      repo_slug: document.getElementById("mcp-repo").value.trim(),
      question: document.getElementById("mcp-question").value.trim(),
      model: getActiveModel()
    });
    const a = res.analysis;
    const m = a.metrics || {};
    const s = a.signals || {};
    out.innerHTML = `
      <div class="card">
        <h2>${esc(a.repository)} (${esc(a.language)})</h2>
        <div class="muted">Selected tools: ${esc((res.selected_tools || []).join(", "))} · Stars: ${esc(a.stars)} · Forks: ${esc(a.forks)}</div>
      </div>
      <div class="metrics">
        <div class="metric"><div class="num">${esc(m.open_issues_retrieved ?? 0)}</div><div class="lbl">Issues Retrieved</div></div>
        <div class="metric"><div class="num">${esc(m.open_pull_requests_retrieved ?? 0)}</div><div class="lbl">PRs Retrieved</div></div>
        <div class="metric"><div class="num">${esc(m.recent_commits_retrieved ?? 0)}</div><div class="lbl">Recent Commits</div></div>
        <div class="metric"><div class="num">${esc(m.stale_issues ?? 0)}</div><div class="lbl">Stale Issues</div></div>
      </div>
      <div class="card">
        <h2>Engineering Signals</h2>
        <div class="muted">
          Development Activity: <strong>${esc(s.development_activity)}</strong> ·
          Issue Backlog: <strong>${esc(s.issue_backlog)}</strong> ·
          PR Activity: <strong>${esc(s.pull_request_activity)}</strong> ·
          Contributor Concentration: <strong>${esc(s.contributor_concentration)}</strong> ·
          Stale Issue Level: <strong>${esc(s.stale_issue_level)}</strong>
        </div>
      </div>
      <div class="card">
        <h2>RepoLens Investigation</h2>
        <pre>${esc(res.answer)}</pre>
      </div>`;
  } catch (err) {
    out.innerHTML = `<div class="card"><span class="badge High">Error</span> ${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

refreshStatus();
</script>
</body>
</html>
"""


def _parse_repo_slug(slug: str) -> tuple[str, str]:
    parts = [p for p in slug.strip("/ ").split("/") if p]
    if len(parts) != 2:
        raise ValueError("Repository must use owner/repository format.")
    return parts[0], parts[1]


def pick_local_folder(initial_dir: str = "") -> str | None:
    """Open a native OS folder selection dialog and return the chosen folder path."""
    script = (
        "import os, sys, tkinter as tk; "
        "from tkinter import filedialog; "
        "root = tk.Tk(); "
        "root.withdraw(); "
        "root.attributes('-topmost', True); "
        "root.update(); "
        "initial = sys.argv[1] if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]) else os.getcwd(); "
        "chosen = filedialog.askdirectory(parent=root, title='Open Project Folder — RepoLens', initialdir=initial, mustexist=True); "
        "root.destroy(); "
        "print(chosen or '')"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", script, initial_dir or ""],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired as err:
        raise RuntimeError("Folder selection timed out.") from err
    except OSError as err:
        raise RuntimeError(f"Could not launch the folder picker: {err}") from err
    if proc.returncode != 0:
        err = (proc.stderr or "Folder picker is unavailable in this environment.").strip()
        raise RuntimeError(err)
    chosen = (proc.stdout or "").strip()
    return os.path.normpath(chosen) if chosen else None


def _get_status_account(session_data: dict | None) -> dict:
    """Return the current browser session's GitHub account and synced repositories."""
    if not session_data:
        return {"signed_in": False, "user": None, "repos": []}
    token = str(session_data.get("access_token", "")).strip()
    user = session_data.get("user") or {}
    if not token:
        return {"signed_in": False, "user": None, "repos": []}
    try:
        repos = list_user_repos(token)
        return {"signed_in": True, "user": user, "repos": repos}
    except Exception as err:
        return {"signed_in": True, "user": user, "repos": [], "sync_error": str(err)}


class RepoLensHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving the RepoLens Web UI and JSON API."""

    def log_message(self, format: str, *args) -> None:
        """Suppress default BaseHTTPRequestHandler stderr request logging."""
        return

    def _build_session_cookie(self, value: str, max_age: int) -> str:
        cookie = SimpleCookie()
        cookie[SESSION_COOKIE_NAME] = value
        morsel = cookie[SESSION_COOKIE_NAME]
        morsel["path"] = "/"
        morsel["httponly"] = True
        morsel["samesite"] = "Lax"
        morsel["max-age"] = str(max_age)
        return morsel.OutputString()

    def _get_session(self) -> dict | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        parsed = SimpleCookie()
        try:
            parsed.load(raw_cookie)
        except Exception:
            return None
        morsel = parsed.get(SESSION_COOKIE_NAME)
        return decode_session_cookie(morsel.value if morsel else None)

    def _send_json(self, status: int, payload: dict, set_cookie: str | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if set_cookie is not None:
                self.send_header("Set-Cookie", set_cookie)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError) as err:
            sys.stderr.write(f"[RepoLens] Client disconnected while sending JSON response: {err}\n")

    def _read_json(self) -> dict:
        raw_len = (self.headers.get("Content-Length", "0") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError as err:
            raise ValueError("Invalid Content-Length header.") from err
        if length <= 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("Invalid or oversized request body.")
        raw = self.rfile.read(length)
        try:
            decoded = raw.decode("utf-8")
            parsed = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            raise ValueError(f"Malformed JSON request body: {err}") from err
        if not isinstance(parsed, dict):
            raise ValueError("Request JSON body must be an object.")
        return parsed

    def do_GET(self) -> None:
        """Serve the RepoLens Web UI and status endpoint."""
        try:
            if self.path == "/" or self.path.startswith("/?"):
                body = HTML_PAGE.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/api/status":
                session_data = self._get_session()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ollama": check_ollama_status(),
                        "default_model": DEFAULT_MODEL,
                        "default_folder": os.getenv("REPOLENS_DEFAULT_FOLDER", os.getcwd()),
                        "oauth_client_id": get_default_oauth_client_id(),
                        "account": _get_status_account(session_data),
                    },
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        except (BrokenPipeError, ConnectionResetError) as err:
            sys.stderr.write(f"[RepoLens] Client disconnected during GET {self.path}: {err}\n")
        except Exception as err:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(err)})

    def _dispatch_post(self, payload: dict, session_data: dict | None) -> tuple[int, dict, str | None]:
        """Route a parsed POST request and return (status, json_body, optional_set_cookie)."""
        if self.path == "/api/pick-folder":
            chosen = pick_local_folder(str(payload.get("initial_dir", "") or ""))
            return HTTPStatus.OK, {"cancelled": chosen is None, "folder_path": chosen or ""}, None

        if self.path == "/api/oauth/start":
            client_id = str(payload.get("client_id", "") or "").strip() or get_default_oauth_client_id()
            return HTTPStatus.OK, request_device_code(client_id), None

        if self.path == "/api/oauth/poll":
            client_id = str(payload.get("client_id", "") or "").strip() or get_default_oauth_client_id()
            res = poll_device_token(client_id, str(payload.get("device_code", "") or ""))
            if res.get("status") != "authorized":
                return HTTPStatus.OK, res, None
            account = authenticate_and_sync_account(res["access_token"], auth_method="github_oauth")
            cookie_val = encode_session_cookie(account.pop("session_payload"))
            return HTTPStatus.OK, {"status": "authorized", **account}, self._build_session_cookie(cookie_val, SESSION_MAX_AGE)

        if self.path == "/api/oauth/user":
            explicit_token = str(payload.get("token", "") or "").strip()
            token = resolve_github_token(explicit_token, session_data=session_data)
            if not token:
                raise ValueError("No signed-in GitHub account or token found.")
            method = "github_pat" if explicit_token else (session_data or {}).get("auth_method", "github_oauth")
            account = authenticate_and_sync_account(token, auth_method=method)
            cookie_val = encode_session_cookie(account.pop("session_payload"))
            return HTTPStatus.OK, account, self._build_session_cookie(cookie_val, SESSION_MAX_AGE)

        if self.path == "/api/account/logout":
            return HTTPStatus.OK, {"signed_in": False}, self._build_session_cookie("", 0)

        if self.path == "/api/local-error":
            res = investigate_local_error(
                folder_path=str(payload.get("folder_path", "") or ""),
                error_text=str(payload.get("error_text", "") or ""),
                question=str(payload.get("question", "") or ""),
                model=payload.get("model"),
            )
            return HTTPStatus.OK, res, None

        if self.path == "/api/audit":
            source = str(payload.get("source", "local") or "local")
            focus = str(payload.get("focus_question", "") or "")
            model = payload.get("model")
            if source == "github":
                owner, repo = _parse_repo_slug(str(payload.get("repo_slug", "") or ""))
                audit = audit_github_repo(
                    owner=owner,
                    repo=repo,
                    token=resolve_github_token(str(payload.get("token", "") or ""), session_data=session_data),
                    focus_question=focus,
                    model=model,
                )
            else:
                audit = audit_local_folder(
                    folder_path=str(payload.get("folder_path", "") or ""),
                    focus_question=focus,
                    model=model,
                )
            return HTTPStatus.OK, {"audit": audit, "markdown": format_audit_markdown(audit)}, None

        if self.path == "/api/activity":
            owner, repo = _parse_repo_slug(str(payload.get("repo_slug", "") or ""))
            question = str(payload.get("question", "") or "").strip() or (
                "Identify potential engineering concerns in this repository."
            )
            res = asyncio.run(
                analyze_with_agent(
                    owner=owner,
                    repo=repo,
                    question=question,
                    token=resolve_github_token(str(payload.get("token", "") or ""), session_data=session_data),
                    model=payload.get("model"),
                )
            )
            return HTTPStatus.OK, res, None

        return HTTPStatus.NOT_FOUND, {"error": "Not found"}, None

    def do_POST(self) -> None:
        """Dispatch RepoLens JSON API actions with structured error responses."""
        try:
            payload = self._read_json()
            session_data = self._get_session()
            status, body, set_cookie = self._dispatch_post(payload, session_data)
            self._send_json(status, body, set_cookie=set_cookie)
        except (ValueError, KeyError, TypeError, FileNotFoundError, NotADirectoryError) as err:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(err)})
        except (RuntimeError, OSError) as err:
            self._send_json(HTTPStatus.BAD_GATEWAY, {"error": str(err)})
        except Exception as err:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Unexpected server error: {err}"})


def run_server() -> None:
    """Start the RepoLens HTTP server bound to the configured host and port."""
    port_raw = os.getenv("REPOLENS_PORT", "8080")
    try:
        port = int(port_raw)
    except ValueError as err:
        raise RuntimeError(f"Invalid port configuration: {port_raw!r}") from err

    host = os.getenv("REPOLENS_HOST", "127.0.0.1") or "127.0.0.1"
    try:
        server = ThreadingHTTPServer((host, port), RepoLensHandler)
    except OSError as err:
        raise RuntimeError(f"Could not bind RepoLens server on {host}:{port}: {err}") from err

    print(f"RepoLens Web UI running at http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nRepoLens Web UI shutting down.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
