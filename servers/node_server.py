"""
Storage Node Server.

Each storage node runs this Flask application.  It is responsible for:
  • Accepting and persisting encrypted shards.
  • Serving shards back to the API server.
  • Performing local Merkle-proof verification on request.
  • Maintaining an access audit log for anomaly detection.

Usage
-----
    python servers/node_server.py --node-id 1 --port 5001 [--storage-dir /data/node1]

Docker
------
    CMD ["python", "servers/node_server.py"]
    ENV NODE_ID=1 PORT=5001 STORAGE_DIR=/data/shards
"""
import argparse
import base64
import hashlib
import json
import logging
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import Flask, jsonify, request

# ─── Logging ─────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [NODE-%(name)s] %(levelname)s %(message)s",
)
log = logging.getLogger("node")

app = Flask(__name__)

# ─── Global state (set by main()) ────────────────────────────────────────────
NODE_ID    = int(os.getenv("NODE_ID",    "1"))
PORT       = int(os.getenv("PORT",       "5001"))
STORAGE    = Path(os.getenv("STORAGE_DIR", f"data/shards/node{NODE_ID}"))
AUDIT_LOG: list = []
_LOCK = threading.Lock()

# ─── Helpers ──────────────────────────────────────────────────────────────────

def _shard_path(file_id: str) -> Path:
    d = STORAGE / file_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _combine(left: str, right: str) -> str:
    return _sha256((left + right).encode())


def _verify_merkle(shard_data: bytes, index: int,
                   proof: list, root_hash: str) -> bool:
    """Local Merkle proof verification."""
    current = _sha256(shard_data)
    idx     = index
    for step in proof:
        sibling = step["hash"]
        if step["side"] == "right":
            current = _combine(current, sibling)
        else:
            current = _combine(sibling, current)
        idx //= 2
    return current == root_hash


def _audit(event_type: str, file_id: str, extra: dict | None = None) -> None:
    entry = {
        "ts":         datetime.now(timezone.utc).isoformat(),
        "node_id":    NODE_ID,
        "event":      event_type,
        "file_id":    file_id,
        "client_ip":  request.remote_addr if request else "internal",
        **(extra or {}),
    }
    with _LOCK:
        AUDIT_LOG.append(entry)
        if len(AUDIT_LOG) > 10_000:
            AUDIT_LOG.pop(0)


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status":   "ok",
        "node_id":  NODE_ID,
        "shards":   sum(1 for _ in STORAGE.glob("*/shard.bin")) if STORAGE.exists() else 0,
    })


# ── STORE ─────────────────────────────────────────────────────────────────────

@app.route("/store", methods=["POST"])
def store():
    body = request.get_json(force=True)
    required = {"file_id", "shard_index", "shard_data", "shamir_share", "merkle_proof"}
    if not required.issubset(body):
        return jsonify({"error": "Missing fields"}), 400

    file_id     = body["file_id"]
    shard_index = int(body["shard_index"])
    shard_bytes = base64.b64decode(body["shard_data"])
    share       = body["shamir_share"]
    proof       = body["merkle_proof"]

    d = _shard_path(file_id)

    # Persist shard binary
    (d / "shard.bin").write_bytes(shard_bytes)

    # Persist metadata (share + proof)
    meta = {
        "file_id":      file_id,
        "shard_index":  shard_index,
        "shard_hash":   _sha256(shard_bytes),
        "shamir_share": share,
        "merkle_proof": proof,
        "stored_ts":    datetime.now(timezone.utc).isoformat(),
        "total_shards": body.get("total_shards", 5),
    }
    (d / "meta.json").write_text(json.dumps(meta, indent=2))

    _audit("STORE", file_id, {"shard_index": shard_index, "size": len(shard_bytes)})
    log.info("Stored shard %d for file %s (%d bytes)", shard_index, file_id, len(shard_bytes))
    return jsonify({"status": "ok", "shard_index": shard_index})


# ── RETRIEVE ──────────────────────────────────────────────────────────────────

@app.route("/retrieve/<file_id>/<int:shard_index>", methods=["GET"])
def retrieve(file_id: str, shard_index: int):
    d = _shard_path(file_id)
    shard_bin  = d / "shard.bin"
    meta_file  = d / "meta.json"

    if not shard_bin.exists() or not meta_file.exists():
        _audit("RETRIEVE_FAIL", file_id, {"shard_index": shard_index})
        return jsonify({"error": "Shard not found"}), 404

    shard_bytes = shard_bin.read_bytes()
    meta        = json.loads(meta_file.read_text())

    _audit("RETRIEVE", file_id, {"shard_index": shard_index})
    return jsonify({
        "file_id":      file_id,
        "shard_index":  shard_index,
        "shard_data":   base64.b64encode(shard_bytes).decode(),
        "shamir_share": meta["shamir_share"],
        "shard_hash":   meta["shard_hash"],
    })


# ── VERIFY ────────────────────────────────────────────────────────────────────

@app.route("/verify", methods=["POST"])
def verify():
    body = request.get_json(force=True)
    file_id     = body.get("file_id")
    shard_index = int(body.get("shard_index", 0))
    root_hash   = body.get("root_hash")

    d = _shard_path(file_id)
    if not (d / "shard.bin").exists():
        return jsonify({"valid": False, "reason": "shard not found"}), 200

    shard_bytes = (d / "shard.bin").read_bytes()
    meta        = json.loads((d / "meta.json").read_text())
    proof       = meta.get("merkle_proof", [])

    valid = _verify_merkle(shard_bytes, shard_index, proof, root_hash)
    _audit("VERIFY", file_id, {"shard_index": shard_index, "valid": valid})

    if not valid:
        log.warning("INTEGRITY FAIL: shard %d file %s", shard_index, file_id)

    return jsonify({"valid": valid, "shard_hash": _sha256(shard_bytes)})


# ── DELETE ────────────────────────────────────────────────────────────────────

@app.route("/delete/<file_id>", methods=["DELETE"])
def delete(file_id: str):
    d = _shard_path(file_id)
    removed = []
    for f in d.iterdir():
        f.unlink()
        removed.append(f.name)
    d.rmdir()
    _audit("DELETE", file_id, {"removed": removed})
    log.info("Deleted %s from node %d", file_id, NODE_ID)
    return jsonify({"status": "ok", "removed": removed})


# ── LIST ──────────────────────────────────────────────────────────────────────

@app.route("/list", methods=["GET"])
def list_files():
    if not STORAGE.exists():
        return jsonify({"files": []})
    files = []
    for entry in STORAGE.iterdir():
        if entry.is_dir() and (entry / "meta.json").exists():
            m = json.loads((entry / "meta.json").read_text())
            files.append({
                "file_id":     entry.name,
                "shard_index": m.get("shard_index"),
                "stored_ts":   m.get("stored_ts"),
                "shard_hash":  m.get("shard_hash"),
            })
    return jsonify({"node_id": NODE_ID, "files": files})


# ── AUDIT ─────────────────────────────────────────────────────────────────────

@app.route("/audit", methods=["GET"])
def audit():
    limit = int(request.args.get("limit", 100))
    with _LOCK:
        return jsonify({"node_id": NODE_ID, "log": AUDIT_LOG[-limit:]})


# ─── Entry point ──────────────────────────────────────────────────────────────

def main():
    global NODE_ID, PORT, STORAGE

    parser = argparse.ArgumentParser(description="DFS Storage Node")
    parser.add_argument("--node-id",     type=int, default=NODE_ID)
    parser.add_argument("--port",        type=int, default=PORT)
    parser.add_argument("--storage-dir", type=str, default=str(STORAGE))
    args = parser.parse_args()

    NODE_ID = args.node_id
    PORT    = args.port
    STORAGE = Path(args.storage_dir)
    STORAGE.mkdir(parents=True, exist_ok=True)

    log.info("Starting node %d on port %d, storage: %s", NODE_ID, PORT, STORAGE)
    app.run(host="0.0.0.0", port=PORT, debug=False, threaded=True)


if __name__ == "__main__":
    main()
