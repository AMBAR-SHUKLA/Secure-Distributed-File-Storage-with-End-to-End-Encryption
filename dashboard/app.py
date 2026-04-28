#!/usr/bin/env python3
"""
Secure DFS – Web Dashboard.

A lightweight Flask web UI that talks to the API server and renders
a live dashboard of files, nodes, and anomalies.

Run:
    python dashboard/app.py [--api-url http://localhost:5000]

Then open: http://localhost:8080
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests
from flask import Flask, render_template_string, jsonify, request, redirect, url_for

app = Flask(__name__)
API_URL = os.getenv("API_URL", "http://localhost:5000")

# ─── HTML Template ────────────────────────────────────────────────────────────
TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Secure DFS Dashboard</title>
<style>
  :root {
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --muted: #8b949e; --green: #3fb950;
    --red: #f85149; --yellow: #d29922; --blue: #58a6ff;
    --purple: #bc8cff; --cyan: #39d0d8;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; min-height: 100vh; }

  /* ── Header ── */
  header { background: var(--surface); border-bottom: 1px solid var(--border); padding: 1rem 2rem; display: flex; align-items: center; gap: 1rem; }
  header h1 { font-size: 1.25rem; font-weight: 700; color: var(--blue); }
  header .badge { background: #1f2937; border: 1px solid var(--border); border-radius: 99px; padding: 0.2rem 0.75rem; font-size: 0.75rem; color: var(--muted); }
  .status-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); box-shadow: 0 0 6px var(--green); display: inline-block; margin-right: 0.4rem; }

  /* ── Layout ── */
  main { padding: 1.5rem 2rem; max-width: 1400px; margin: 0 auto; }
  .grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-bottom: 1.5rem; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-bottom: 1.5rem; }
  @media(max-width:900px) { .grid-4{grid-template-columns:1fr 1fr} .grid-2{grid-template-columns:1fr} }

  /* ── Cards ── */
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1.25rem; }
  .card h3 { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-bottom: 0.5rem; }
  .card .value { font-size: 2rem; font-weight: 700; }
  .card .sub   { font-size: 0.8rem; color: var(--muted); margin-top: 0.25rem; }
  .card.green .value { color: var(--green); }
  .card.blue  .value { color: var(--blue); }
  .card.yellow .value{ color: var(--yellow);}
  .card.red   .value { color: var(--red); }

  /* ── Section titles ── */
  .section-title { font-size: 0.9rem; font-weight: 600; color: var(--text); margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem; }
  .section-title::after { content: ''; flex: 1; height: 1px; background: var(--border); }

  /* ── Table ── */
  .tbl { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  .tbl th { text-align: left; padding: 0.6rem 0.75rem; color: var(--muted); font-weight: 600; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; border-bottom: 1px solid var(--border); }
  .tbl td { padding: 0.65rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: middle; }
  .tbl tr:last-child td { border-bottom: none; }
  .tbl tr:hover td { background: rgba(255,255,255,0.03); }
  .mono { font-family: monospace; font-size: 0.8rem; color: var(--muted); }

  /* ── Badges ── */
  .badge-green  { background: rgba(63,185,80,.15);  color: var(--green);  border-radius: 4px; padding: 0.15rem 0.5rem; font-size: 0.75rem; }
  .badge-red    { background: rgba(248,81,73,.15);  color: var(--red);    border-radius: 4px; padding: 0.15rem 0.5rem; font-size: 0.75rem; }
  .badge-yellow { background: rgba(210,153,34,.15); color: var(--yellow); border-radius: 4px; padding: 0.15rem 0.5rem; font-size: 0.75rem; }
  .badge-blue   { background: rgba(88,166,255,.15); color: var(--blue);   border-radius: 4px; padding: 0.15rem 0.5rem; font-size: 0.75rem; }

  /* ── Node grid ── */
  .node-grid { display: grid; grid-template-columns: repeat(5,1fr); gap: 0.75rem; }
  .node-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; text-align: center; }
  .node-card.online  { border-color: var(--green); }
  .node-card.offline { border-color: var(--red); opacity: 0.6; }
  .node-icon { font-size: 1.75rem; margin-bottom: 0.4rem; }
  .node-label { font-size: 0.8rem; font-weight: 600; }
  .node-url   { font-size: 0.7rem; color: var(--muted); margin-top: 0.2rem; }

  /* ── Upload zone ── */
  .upload-zone { border: 2px dashed var(--border); border-radius: 8px; padding: 2rem; text-align: center; cursor: pointer; transition: border-color .2s; }
  .upload-zone:hover, .upload-zone.drag { border-color: var(--blue); background: rgba(88,166,255,.05); }
  .upload-zone input { display: none; }
  .upload-zone .icon { font-size: 2rem; margin-bottom: 0.75rem; }
  .upload-zone p { color: var(--muted); font-size: 0.85rem; }
  .upload-zone strong { color: var(--text); }
  .btn { background: var(--blue); color: #000; border: none; padding: 0.5rem 1.25rem; border-radius: 6px; font-weight: 600; cursor: pointer; font-size: 0.85rem; margin-top: 0.75rem; }
  .btn:hover { opacity: 0.85; }
  .btn-sm { padding: 0.3rem 0.75rem; font-size: 0.75rem; border-radius: 4px; border: none; cursor: pointer; font-weight: 600; }
  .btn-red { background: rgba(248,81,73,.15); color: var(--red); }
  .btn-green { background: rgba(63,185,80,.15); color: var(--green); }

  /* ── Progress bar ── */
  .progress { height: 4px; background: var(--border); border-radius: 2px; overflow: hidden; margin-top: 0.75rem; display: none; }
  .progress-bar { height: 100%; background: var(--blue); width: 0; transition: width .3s; border-radius: 2px; }

  /* ── Toast ── */
  #toast { position: fixed; bottom: 1.5rem; right: 1.5rem; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem 1.25rem; font-size: 0.85rem; display: none; z-index: 999; box-shadow: 0 4px 20px rgba(0,0,0,.4); }
  #toast.show { display: block; animation: slideIn .2s ease; }
  @keyframes slideIn { from { transform: translateY(10px); opacity: 0; } to { transform: translateY(0); opacity: 1; } }

  /* ── Scrollbar ── */
  ::-webkit-scrollbar { width: 6px; height: 6px; }
  ::-webkit-scrollbar-track { background: var(--bg); }
  ::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }

  /* ── Refresh ── */
  .refresh-btn { background: none; border: 1px solid var(--border); color: var(--muted); padding: 0.3rem 0.75rem; border-radius: 6px; cursor: pointer; font-size: 0.8rem; margin-left: auto; }
  .refresh-btn:hover { border-color: var(--blue); color: var(--blue); }
</style>
</head>
<body>

<header>
  <span class="status-dot" id="api-dot"></span>
  <h1>🔐 Secure DFS Dashboard</h1>
  <span class="badge">AES-256-GCM</span>
  <span class="badge">Shamir SSS</span>
  <span class="badge">Reed-Solomon</span>
  <span class="badge">Merkle</span>
  <span id="api-status" style="margin-left:auto;font-size:.8rem;color:var(--muted)">Connecting…</span>
</header>

<main>

  <!-- Stats Row -->
  <div class="grid-4" id="stats-row">
    <div class="card blue"><h3>Files Stored</h3><div class="value" id="s-files">–</div><div class="sub">across all nodes</div></div>
    <div class="card green"><h3>Nodes Online</h3><div class="value" id="s-nodes">–</div><div class="sub">out of 5 total</div></div>
    <div class="card yellow"><h3>Total Data</h3><div class="value" id="s-data">–</div><div class="sub">original size</div></div>
    <div class="card red"><h3>Anomalies</h3><div class="value" id="s-anomalies">–</div><div class="sub">detected events</div></div>
  </div>

  <div class="grid-2">
    <!-- Left: File list + Upload -->
    <div>
      <div class="card" style="margin-bottom:1rem">
        <div class="section-title" style="margin-bottom:1rem">📤 Upload File</div>
        <div class="upload-zone" id="drop-zone" onclick="document.getElementById('file-input').click()">
          <div class="icon">📁</div>
          <p><strong>Click to browse</strong> or drag & drop</p>
          <p style="margin-top:.4rem;font-size:.75rem">File is encrypted locally before distribution</p>
          <input type="file" id="file-input" onchange="handleUpload(this.files[0])">
          <button class="btn" onclick="event.stopPropagation();document.getElementById('file-input').click()">Choose File</button>
          <div class="progress" id="upload-progress"><div class="progress-bar" id="upload-bar"></div></div>
        </div>
      </div>

      <div class="card">
        <div class="section-title" style="justify-content:space-between">
          <span>📋 Stored Files</span>
          <button class="refresh-btn" onclick="loadAll()">↻ Refresh</button>
        </div>
        <table class="tbl">
          <thead><tr><th>Filename</th><th>Size</th><th>Shards</th><th>Actions</th></tr></thead>
          <tbody id="files-tbody"><tr><td colspan="4" style="color:var(--muted);text-align:center;padding:2rem">Loading…</td></tr></tbody>
        </table>
      </div>
    </div>

    <!-- Right: Nodes + Anomalies -->
    <div>
      <div class="card" style="margin-bottom:1rem">
        <div class="section-title">🖥️ Storage Nodes</div>
        <div class="node-grid" id="node-grid">
          {% for i in range(1,6) %}
          <div class="node-card" id="node-{{i}}">
            <div class="node-icon">💾</div>
            <div class="node-label">Node {{i}}</div>
            <div class="node-url">:500{{i}}</div>
          </div>
          {% endfor %}
        </div>
      </div>

      <div class="card">
        <div class="section-title">⚠️ Anomaly Log</div>
        <table class="tbl">
          <thead><tr><th>Time</th><th>Type</th><th>Detail</th><th>Sev.</th></tr></thead>
          <tbody id="anomaly-tbody"><tr><td colspan="4" style="color:var(--muted);text-align:center;padding:2rem">No anomalies</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- Crypto Info -->
  <div class="card">
    <div class="section-title">🔧 Cryptographic Parameters</div>
    <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:1rem;font-size:.85rem" id="crypto-params">
      <div><div style="color:var(--muted);font-size:.75rem;margin-bottom:.3rem">ENCRYPTION</div><strong>AES-256-GCM</strong><br><span style="color:var(--muted)">Authenticated, 96-bit nonce</span></div>
      <div><div style="color:var(--muted);font-size:.75rem;margin-bottom:.3rem">KEY SPLITTING</div><strong id="p-shamir">Shamir –/–</strong><br><span style="color:var(--muted)">threshold secret sharing</span></div>
      <div><div style="color:var(--muted);font-size:.75rem;margin-bottom:.3rem">ERASURE CODING</div><strong id="p-rs">RS(–,–)</strong><br><span style="color:var(--muted)">Reed-Solomon, fault tolerant</span></div>
      <div><div style="color:var(--muted);font-size:.75rem;margin-bottom:.3rem">INTEGRITY</div><strong>Merkle Tree</strong><br><span style="color:var(--muted)">SHA-256, inclusion proofs</span></div>
    </div>
  </div>

</main>

<div id="toast"></div>

<script>
const API = "";   // same origin via proxy

function toast(msg, color="#3fb950") {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.style.color = color;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 3500);
}

function fmtSize(b) {
  if (!b) return "0 B";
  if (b < 1024) return b + " B";
  if (b < 1024*1024) return (b/1024).toFixed(1) + " KB";
  return (b/1024/1024).toFixed(2) + " MB";
}

async function loadStats() {
  try {
    const r = await fetch(API + "/api/stats");
    const d = await r.json();
    document.getElementById("s-files").textContent = d.files_stored ?? 0;
    document.getElementById("s-nodes").textContent = (d.nodes_online ?? 0) + "/" + (d.nodes_total ?? 5);
    document.getElementById("s-data").textContent  = fmtSize(d.total_bytes ?? 0);
    document.getElementById("s-anomalies").textContent = d.anomaly_count ?? 0;
    document.getElementById("p-shamir").textContent =
      `Shamir ${d.shamir_params?.k}-of-${d.shamir_params?.n}`;
    document.getElementById("p-rs").textContent =
      `RS(${d.erasure_params?.n},${d.erasure_params?.k})`;
    document.getElementById("api-status").textContent = "API Online";
    document.getElementById("api-status").style.color = "var(--green)";
    document.getElementById("api-dot").style.background = "var(--green)";
    document.getElementById("api-dot").style.boxShadow  = "0 0 6px var(--green)";
  } catch(e) {
    document.getElementById("api-status").textContent = "API Offline";
    document.getElementById("api-status").style.color = "var(--red)";
    document.getElementById("api-dot").style.background = "var(--red)";
  }
}

async function loadFiles() {
  try {
    const r = await fetch(API + "/api/files");
    const d = await r.json();
    const tbody = document.getElementById("files-tbody");
    if (!d.files?.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="color:var(--muted);text-align:center;padding:2rem">No files stored yet</td></tr>`;
      return;
    }
    tbody.innerHTML = d.files.sort((a,b)=>(b.upload_ts||"").localeCompare(a.upload_ts||"")).map(f => `
      <tr>
        <td>
          <div style="font-weight:600">${f.filename || "unnamed"}</div>
          <div class="mono">${f.file_id.substring(0,16)}…</div>
        </td>
        <td>${fmtSize(f.original_size)}</td>
        <td><span class="badge-green">${f.shards_stored}/${f.n}</span></td>
        <td style="display:flex;gap:.4rem;flex-wrap:wrap">
          <button class="btn-sm btn-green" onclick="downloadFile('${f.file_id}','${f.filename}')">⬇ Get</button>
          <button class="btn-sm btn-green" onclick="verifyFile('${f.file_id}')">✓ Verify</button>
          <button class="btn-sm btn-red"   onclick="deleteFile('${f.file_id}')">✕ Del</button>
        </td>
      </tr>`).join("");
  } catch(e) { console.error("loadFiles", e); }
}

async function loadNodes() {
  try {
    const r = await fetch(API + "/api/nodes/status");
    const d = await r.json();
    d.nodes?.forEach(n => {
      const el = document.getElementById("node-" + n.node_id);
      if (!el) return;
      el.className = "node-card " + (n.online ? "online" : "offline");
      el.querySelector(".node-icon").textContent = n.online ? "💾" : "❌";
    });
  } catch(e) { console.error("loadNodes", e); }
}

async function loadAnomalies() {
  try {
    const r = await fetch(API + "/api/anomalies?limit=10");
    const d = await r.json();
    const tbody = document.getElementById("anomaly-tbody");
    if (!d.anomalies?.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="color:var(--muted);text-align:center;padding:1.5rem">✓ No anomalies detected</td></tr>`;
      return;
    }
    const SEV = {HIGH:"badge-red", MEDIUM:"badge-yellow", LOW:"badge-blue"};
    tbody.innerHTML = [...d.anomalies].reverse().map(a => `
      <tr>
        <td class="mono">${(a.ts||"").substring(11,19)}</td>
        <td><span style="font-size:.75rem;font-weight:600;color:var(--yellow)">${a.anomaly_type}</span></td>
        <td style="font-size:.78rem;color:var(--muted)">${(a.detail||"").substring(0,55)}</td>
        <td><span class="${SEV[a.severity]||'badge-blue'}">${a.severity}</span></td>
      </tr>`).join("");
  } catch(e) {}
}

async function handleUpload(file) {
  if (!file) return;
  const progress = document.getElementById("upload-progress");
  const bar      = document.getElementById("upload-bar");
  progress.style.display = "block";
  bar.style.width = "20%";

  const fd = new FormData();
  fd.append("file", file);

  try {
    bar.style.width = "60%";
    const r = await fetch(API + "/api/upload", { method: "POST", body: fd });
    bar.style.width = "100%";
    if (r.ok) {
      const d = await r.json();
      toast(`✓ Uploaded '${d.filename}' → ${d.file_id.substring(0,12)}…`);
      setTimeout(loadAll, 500);
    } else {
      const e = await r.json();
      toast("✗ Upload failed: " + (e.error||"unknown"), "var(--red)");
    }
  } catch(e) {
    toast("✗ Upload error: " + e.message, "var(--red)");
  } finally {
    setTimeout(() => { progress.style.display = "none"; bar.style.width = "0"; }, 1200);
    document.getElementById("file-input").value = "";
  }
}

function downloadFile(fileId, filename) {
  window.location = API + "/api/download/" + fileId;
  toast("⬇ Downloading " + (filename||fileId.substring(0,12)));
}

async function verifyFile(fileId) {
  try {
    const r = await fetch(API + "/api/verify/" + fileId);
    const d = await r.json();
    if (d.ok) {
      toast("✓ All shards verified — file is intact", "var(--green)");
    } else {
      toast("✗ Integrity violation detected!", "var(--red)");
    }
  } catch(e) { toast("✗ Verify error", "var(--red)"); }
}

async function deleteFile(fileId) {
  if (!confirm("Delete file " + fileId.substring(0,16) + "…?")) return;
  try {
    const r = await fetch(API + "/api/files/" + fileId, { method: "DELETE" });
    if (r.ok) { toast("✓ Deleted", "var(--muted)"); loadAll(); }
    else { toast("✗ Delete failed", "var(--red)"); }
  } catch(e) { toast("✗ Delete error", "var(--red)"); }
}

// Drag-and-drop
const dz = document.getElementById("drop-zone");
dz.addEventListener("dragover",  e => { e.preventDefault(); dz.classList.add("drag"); });
dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
dz.addEventListener("drop", e => {
  e.preventDefault(); dz.classList.remove("drag");
  const f = e.dataTransfer?.files?.[0];
  if (f) handleUpload(f);
});

function loadAll() {
  loadStats(); loadFiles(); loadNodes(); loadAnomalies();
}

loadAll();
setInterval(loadAll, 15000);   // auto-refresh every 15 s
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(TEMPLATE)


@app.route("/api/<path:path>", methods=["GET", "POST", "DELETE"])
def proxy(path):
    """Transparent proxy to the DFS API server."""
    url = f"{API_URL}/api/{path}"
    try:
        if request.method == "GET":
            r = requests.get(url, params=request.args, timeout=30)
        elif request.method == "DELETE":
            r = requests.delete(url, timeout=10)
        else:  # POST
            if request.files:
                files = {k: (v.filename, v.stream, v.mimetype)
                         for k, v in request.files.items()}
                r = requests.post(url, files=files, timeout=60)
            else:
                r = requests.post(url, json=request.get_json(force=True, silent=True),
                                  timeout=60)

        if path.startswith("download/"):
            from flask import Response
            return Response(
                r.content,
                status=r.status_code,
                headers={
                    "Content-Disposition": r.headers.get("Content-Disposition", ""),
                    "Content-Type": r.headers.get("Content-Type", "application/octet-stream"),
                },
            )
        return jsonify(r.json()), r.status_code
    except requests.ConnectionError:
        return jsonify({"error": "API server unreachable"}), 503
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--api-url", default=API_URL)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--host", default="0.0.0.0")
    args = parser.parse_args()
    API_URL = args.api_url
    print(f"Dashboard → http://localhost:{args.port}")
    print(f"API proxy → {API_URL}")
    app.run(host=args.host, port=args.port, debug=False)
