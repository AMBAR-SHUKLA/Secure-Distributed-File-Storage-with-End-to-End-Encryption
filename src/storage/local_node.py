"""
LocalNode — an in-process storage node that stores shards on the local
filesystem.  Used by LocalDFSManager so the full pipeline can be exercised
without running HTTP servers or Docker.

Directory layout
----------------
  <root>/
    <file_id>/
      shard.bin   – raw shard bytes
      meta.json   – shard_index, shamir_share, merkle_proof, hash
"""
from __future__ import annotations
import hashlib
import json
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)


class LocalNode:
    """Persistent, filesystem-backed storage node (no HTTP)."""

    def __init__(self, node_id: int, storage_dir: str | Path):
        self.node_id = node_id
        self.root    = Path(storage_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        log.debug("LocalNode %d ready at %s", node_id, self.root)

    # ── Write ──────────────────────────────────────────────────────────
    def store(
        self,
        file_id:      str,
        shard_index:  int,
        shard_data:   bytes,
        shamir_share: dict,
        merkle_proof: list,
        total_shards: int = 5,
    ) -> bool:
        d = self.root / file_id
        d.mkdir(parents=True, exist_ok=True)
        try:
            (d / "shard.bin").write_bytes(shard_data)
            meta = {
                "file_id":      file_id,
                "shard_index":  shard_index,
                "shard_hash":   hashlib.sha256(shard_data).hexdigest(),
                "shamir_share": shamir_share,
                "merkle_proof": merkle_proof,
                "total_shards": total_shards,
            }
            (d / "meta.json").write_text(json.dumps(meta, indent=2))
            return True
        except Exception as exc:
            log.error("LocalNode %d store error: %s", self.node_id, exc)
            return False

    # ── Read ───────────────────────────────────────────────────────────
    def retrieve(self, file_id: str) -> Optional[tuple[bytes, dict, list]]:
        """Return (shard_data, shamir_share, merkle_proof) or None."""
        d = self.root / file_id
        if not (d / "shard.bin").exists():
            return None
        try:
            shard_data = (d / "shard.bin").read_bytes()
            meta       = json.loads((d / "meta.json").read_text())
            return shard_data, meta["shamir_share"], meta["merkle_proof"]
        except Exception as exc:
            log.error("LocalNode %d retrieve error: %s", self.node_id, exc)
            return None

    # ── Verify ────────────────────────────────────────────────────────
    def verify(self, file_id: str) -> Optional[tuple[bytes, list]]:
        """Return (shard_data, merkle_proof) for external verification."""
        result = self.retrieve(file_id)
        if result is None:
            return None
        shard_data, _, proof = result
        return shard_data, proof

    # ── Delete ────────────────────────────────────────────────────────
    def delete(self, file_id: str) -> bool:
        d = self.root / file_id
        if not d.exists():
            return False
        for f in d.iterdir():
            f.unlink()
        d.rmdir()
        return True

    # ── List ──────────────────────────────────────────────────────────
    def list_files(self) -> list[dict]:
        files = []
        for entry in self.root.iterdir():
            if entry.is_dir() and (entry / "meta.json").exists():
                m = json.loads((entry / "meta.json").read_text())
                files.append({
                    "file_id":    entry.name,
                    "shard_index": m.get("shard_index"),
                    "shard_hash":  m.get("shard_hash"),
                })
        return files

    # ── Health ────────────────────────────────────────────────────────
    def health(self) -> dict:
        return {
            "node_id": self.node_id,
            "online":  True,
            "storage": str(self.root),
            "shards":  len(list(self.root.glob("*/shard.bin"))),
        }

    def __repr__(self) -> str:
        return f"LocalNode(id={self.node_id}, root={self.root})"
