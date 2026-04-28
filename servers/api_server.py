"""
Secure DFS – Main API Server.

Exposes a REST API that clients (CLI / browser / apps) interact with.
It orchestrates the DFSManager for all file operations and uses
AnomalyDetector to flag suspicious behaviour.

Endpoints
---------
POST   /api/upload              – upload a file
GET    /api/download/<file_id>  – download a file
GET    /api/verify/<file_id>    – verify shard integrity
GET    /api/files               – list all files
DELETE /api/files/<file_id>     – delete a file
GET    /api/nodes/status        – node health check
GET    /api/anomalies           – anomaly report
GET    /api/stats               – system statistics
"""
import io
import logging
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import Flask, jsonify, request, send_file
from flask_cors import CORS

import config.settings as cfg
from src.core.dfs_manager          import DFSManager
from src.security.anomaly_detector import AnomalyDetector, EventType

# ─── Logging ─────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [API] %(levelname)s %(message)s",
)
log = logging.getLogger("api")

# ─── Flask app ───────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)

# ─── Shared service objects ───────────────────────────────────────────────────
dfs = DFSManager(
    nodes         = cfg.NODES,
    n_shards      = cfg.N_TOTAL_SHARDS,
    k_min         = cfg.N_MIN_SHARDS,
    metadata_file = cfg.METADATA_FILE,
)
detector = AnomalyDetector(
    rate_limit_per_min   = cfg.RATE_LIMIT_PER_MIN,
    off_hours_start      = cfg.OFF_HOURS_START,
    off_hours_end        = cfg.OFF_HOURS_END,
    max_file_size_mb     = cfg.MAX_FILE_SIZE_MB,
    failed_attempt_limit = cfg.FAILED_AUTH_LIMIT,
    log_file             = cfg.ANOMALY_LOG,
)


def _client_ip() -> str:
    return request.headers.get("X-Forwarded-For", request.remote_addr) or "unknown"


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "Secure Distributed File Storage",
        "version": "1.0.0",
        "endpoints": [
            "POST   /api/upload",
            "GET    /api/download/<file_id>",
            "GET    /api/verify/<file_id>",
            "GET    /api/files",
            "DELETE /api/files/<file_id>",
            "GET    /api/nodes/status",
            "GET    /api/anomalies",
            "GET    /api/stats",
        ],
    })


# ── UPLOAD ────────────────────────────────────────────────────────────────────

@app.route("/api/upload", methods=["POST"])
def upload():
    ip = _client_ip()

    # Accept either multipart/form-data or raw binary body
    if request.files:
        uploaded = request.files.get("file")
        if not uploaded:
            return jsonify({"error": "No file provided"}), 400
        data     = uploaded.read()
        filename = uploaded.filename or "unnamed"
    else:
        data     = request.get_data()
        filename = request.headers.get("X-Filename", "unnamed")

    if not data:
        return jsonify({"error": "Empty file"}), 400

    # Anomaly: pre-check size
    detector.record(EventType.UPLOAD, ip, file_size=len(data))

    try:
        file_id = dfs.upload(data, filename)
        log.info("Uploaded '%s' → %s (%d bytes)", filename, file_id, len(data))
        return jsonify({
            "status":   "ok",
            "file_id":  file_id,
            "filename": filename,
            "size":     len(data),
        })
    except Exception as exc:
        log.error("Upload error: %s", exc)
        detector.record(EventType.FAILED_ATTEMPT, ip)
        return jsonify({"error": str(exc)}), 500


# ── DOWNLOAD ──────────────────────────────────────────────────────────────────

@app.route("/api/download/<file_id>", methods=["GET"])
def download(file_id: str):
    ip = _client_ip()
    detector.record(EventType.DOWNLOAD, ip, file_id=file_id)
    try:
        data, filename = dfs.download(file_id)
        log.info("Downloaded %s ('%s', %d bytes)", file_id, filename, len(data))
        return send_file(
            io.BytesIO(data),
            as_attachment=True,
            download_name=filename,
            mimetype="application/octet-stream",
        )
    except KeyError:
        detector.record(EventType.FAILED_ATTEMPT, ip, file_id=file_id)
        return jsonify({"error": "File not found"}), 404
    except Exception as exc:
        log.error("Download error for %s: %s", file_id, exc)
        detector.record(EventType.FAILED_ATTEMPT, ip, file_id=file_id)
        return jsonify({"error": str(exc)}), 500


# ── VERIFY ────────────────────────────────────────────────────────────────────

@app.route("/api/verify/<file_id>", methods=["GET"])
def verify(file_id: str):
    ip = _client_ip()
    detector.record(EventType.VERIFY, ip, file_id=file_id)
    try:
        report = dfs.verify(file_id)
        if not report["ok"]:
            detector.record(
                EventType.FAILED_ATTEMPT, ip, file_id=file_id,
                metadata={"integrity_fail": True}
            )
        return jsonify(report)
    except KeyError:
        return jsonify({"error": "File not found"}), 404
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


# ── LIST FILES ────────────────────────────────────────────────────────────────

@app.route("/api/files", methods=["GET"])
def list_files():
    files = dfs.list_files()
    # Strip nonce from public listing
    safe = [{k: v for k, v in f.items() if k != "nonce"} for f in files]
    return jsonify({"count": len(safe), "files": safe})


# ── DELETE ────────────────────────────────────────────────────────────────────

@app.route("/api/files/<file_id>", methods=["DELETE"])
def delete_file(file_id: str):
    ip = _client_ip()
    try:
        results = dfs.delete(file_id)
        detector.record(EventType.DELETE, ip, file_id=file_id)
        return jsonify({"status": "ok", "node_results": results})
    except KeyError:
        return jsonify({"error": "File not found"}), 404
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


# ── NODE STATUS ───────────────────────────────────────────────────────────────

@app.route("/api/nodes/status", methods=["GET"])
def node_status():
    return jsonify({"nodes": dfs.node_status()})


# ── ANOMALIES ─────────────────────────────────────────────────────────────────

@app.route("/api/anomalies", methods=["GET"])
def anomalies():
    limit = int(request.args.get("limit", 50))
    return jsonify({
        "anomalies": detector.get_anomalies(limit),
        "stats":     detector.get_stats(),
    })


# ── STATS ─────────────────────────────────────────────────────────────────────

@app.route("/api/stats", methods=["GET"])
def stats():
    files   = dfs.list_files()
    nodes   = dfs.node_status()
    online  = sum(1 for n in nodes if n["online"])
    total_b = sum(f.get("original_size", 0) for f in files)
    return jsonify({
        "files_stored":   len(files),
        "total_bytes":    total_b,
        "nodes_total":    len(nodes),
        "nodes_online":   online,
        "anomaly_count":  detector.get_stats()["total_anomalies"],
        "erasure_params": {"n": cfg.N_TOTAL_SHARDS, "k": cfg.N_MIN_SHARDS},
        "shamir_params":  {"n": cfg.SHAMIR_N, "k": cfg.SHAMIR_K},
    })


# ─── Entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    os.makedirs(os.path.dirname(cfg.METADATA_FILE), exist_ok=True)
    os.makedirs(cfg.LOG_DIR, exist_ok=True)
    log.info(
        "Starting API server on %s:%d | nodes=%d | RS(%d,%d) | Shamir(%d,%d)",
        cfg.API_HOST, cfg.API_PORT,
        len(cfg.NODES),
        cfg.N_TOTAL_SHARDS, cfg.N_MIN_SHARDS,
        cfg.SHAMIR_N, cfg.SHAMIR_K,
    )
    app.run(host=cfg.API_HOST, port=cfg.API_PORT, debug=False, threaded=True)
