"""
LocalDFSManager — identical crypto pipeline to DFSManager but stores
shards directly to local filesystem via LocalNode (no HTTP, no Docker
required).  Perfect for local dev, testing, and the CLI demo mode.

This is the default manager used by the CLI when nodes are not reachable.
"""
from __future__ import annotations
import base64
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from src.crypto.aes_cipher      import AESCipher
from src.crypto.shamir           import (split_secret, reconstruct_secret,
                                          share_to_dict, dict_to_share)
from src.crypto.merkle           import MerkleTree
from src.storage.erasure_coder   import ErasureCoder
from src.storage.local_node      import LocalNode

log = logging.getLogger(__name__)


class LocalDFSManager:
    """
    Full AES-256 + Shamir + RS + Merkle pipeline backed by local filesystem.

    Args:
        storage_root:  Directory where per-node shard subdirectories are created.
        metadata_file: JSON file to persist file metadata.
        n:             Total shards (storage nodes).
        k:             Minimum shards for reconstruction.
    """

    def __init__(
        self,
        storage_root:  str | Path,
        metadata_file: str | Path,
        n: int = 5,
        k: int = 3,
    ):
        self.n    = n
        self.k    = k
        self._ec  = ErasureCoder(n, k)

        storage_root  = Path(storage_root)
        self.meta_path = Path(metadata_file)
        self.meta_path.parent.mkdir(parents=True, exist_ok=True)

        self._nodes = [
            LocalNode(i, storage_root / f"node{i}")
            for i in range(1, n + 1)
        ]
        log.info("LocalDFSManager ready: %d nodes, RS(%d,%d)", n, n, k)

    # ══════════════════════════════════════════════════════════════════
    #  UPLOAD
    # ══════════════════════════════════════════════════════════════════

    def upload(self, data: bytes, filename: str = "unnamed") -> str:
        file_id = str(uuid.uuid4())
        log.info("Uploading '%s' (%d B) → %s", filename, len(data), file_id)

        # 1. AES-256-GCM encrypt
        cipher = AESCipher()
        ciphertext, nonce = cipher.encrypt(data, aad=file_id.encode())

        # 2. Reed-Solomon encode → n shards
        shards, pad_len = self._ec.encode(ciphertext)

        # 3. Merkle tree over shards
        tree   = MerkleTree(shards)
        root   = tree.root_hash
        proofs = [tree.get_proof(i) for i in range(self.n)]

        # 4. Shamir split AES key into n shares
        key_shares = split_secret(cipher.key, n=self.n, k=self.k)

        # 5. Distribute to local nodes
        stored = 0
        for i, node in enumerate(self._nodes):
            ok = node.store(
                file_id      = file_id,
                shard_index  = i,
                shard_data   = shards[i],
                shamir_share = share_to_dict(key_shares[i]),
                merkle_proof = proofs[i],
                total_shards = self.n,
            )
            if ok:
                stored += 1
                log.debug("  Shard %d → LocalNode %d ✓", i, node.node_id)
            else:
                log.warning("  Shard %d → LocalNode %d FAILED", i, node.node_id)

        if stored < self.k:
            raise RuntimeError(
                f"Only {stored}/{self.n} shards stored (need ≥ {self.k})"
            )

        # 6. Persist metadata
        meta = {
            "file_id":        file_id,
            "filename":       filename,
            "original_size":  len(data),
            "encrypted_size": len(ciphertext),
            "nonce":          base64.b64encode(nonce).decode(),
            "merkle_root":    root,
            "pad_len":        pad_len,
            "n":              self.n,
            "k":              self.k,
            "shards_stored":  stored,
            "upload_ts":      datetime.now(timezone.utc).isoformat(),
        }
        self._save_meta(file_id, meta)
        log.info("Upload complete: %s (%d/%d nodes)", file_id, stored, self.n)
        return file_id

    # ══════════════════════════════════════════════════════════════════
    #  DOWNLOAD
    # ══════════════════════════════════════════════════════════════════

    def download(self, file_id: str) -> tuple[bytes, str]:
        meta = self._load_meta(file_id)
        log.info("Downloading '%s' (%s)", meta["filename"], file_id)

        root_hash = meta["merkle_root"]
        nonce     = base64.b64decode(meta["nonce"])
        pad_len   = meta["pad_len"]
        orig_size = meta["original_size"]
        enc_size  = meta["encrypted_size"]

        shards:     list[Optional[bytes]] = [None] * self.n
        key_shares: list                  = []

        for i, node in enumerate(self._nodes):
            result = node.retrieve(file_id)
            if result is None:
                log.warning("  Shard %d unavailable from LocalNode %d", i, node.node_id)
                continue

            shard_data, share_dict, proof = result

            # Merkle verification
            if not MerkleTree.verify_proof(shard_data, i, proof, root_hash):
                log.error("  Shard %d FAILED Merkle verification – discarded", i)
                continue

            shards[i] = shard_data
            key_shares.append(dict_to_share(share_dict))
            log.debug("  Shard %d ✓ (Merkle OK)", i)

            if sum(s is not None for s in shards) >= self.k:
                break

        available = sum(s is not None for s in shards)
        if available < self.k:
            raise RuntimeError(
                f"Only {available} valid shards; need ≥ {self.k}"
            )

        # Reconstruct AES key from k Shamir shares
        aes_key = reconstruct_secret(key_shares[:self.k], secret_len=32)

        # RS decode → ciphertext
        ciphertext = self._ec.decode(shards, pad_len, enc_size)

        # AES decrypt → plaintext
        cipher    = AESCipher(key=aes_key)
        plaintext = cipher.decrypt(ciphertext, nonce, aad=file_id.encode())
        log.info("Download complete: %d B", len(plaintext))
        return plaintext, meta["filename"]

    # ══════════════════════════════════════════════════════════════════
    #  VERIFY
    # ══════════════════════════════════════════════════════════════════

    def verify(self, file_id: str) -> dict:
        meta      = self._load_meta(file_id)
        root_hash = meta["merkle_root"]
        report    = {
            "file_id":     file_id,
            "filename":    meta["filename"],
            "merkle_root": root_hash,
            "nodes":       {},
            "ok":          True,
        }

        for i, node in enumerate(self._nodes):
            result = node.verify(file_id)
            if result is None:
                report["nodes"][node.node_id] = {
                    "shard_index": i, "reachable": False, "valid": False
                }
                report["ok"] = False
                continue

            shard_data, proof = result
            valid = MerkleTree.verify_proof(shard_data, i, proof, root_hash)
            report["nodes"][node.node_id] = {
                "shard_index": i, "reachable": True, "valid": valid
            }
            if not valid:
                report["ok"] = False
                log.warning("Integrity FAIL: shard %d node %d", i, node.node_id)

        return report

    # ══════════════════════════════════════════════════════════════════
    #  DELETE
    # ══════════════════════════════════════════════════════════════════

    def delete(self, file_id: str) -> dict:
        self._load_meta(file_id)   # raises KeyError if unknown
        results = {node.node_id: node.delete(file_id) for node in self._nodes}
        self._delete_meta(file_id)
        log.info("Deleted %s", file_id)
        return results

    # ══════════════════════════════════════════════════════════════════
    #  LISTING & STATUS
    # ══════════════════════════════════════════════════════════════════

    def list_files(self) -> list[dict]:
        return list(self._load_db().values())

    def node_status(self) -> list[dict]:
        return [n.health() for n in self._nodes]

    # ── Metadata helpers ──────────────────────────────────────────────

    def _load_db(self) -> dict:
        if not self.meta_path.exists():
            return {}
        with open(self.meta_path) as f:
            return json.load(f)

    def _save_db(self, db: dict) -> None:
        with open(self.meta_path, "w") as f:
            json.dump(db, f, indent=2)

    def _save_meta(self, fid: str, meta: dict) -> None:
        db = self._load_db()
        db[fid] = meta
        self._save_db(db)

    def _load_meta(self, fid: str) -> dict:
        db = self._load_db()
        if fid not in db:
            raise KeyError(f"File '{fid}' not found")
        return db[fid]

    def _delete_meta(self, fid: str) -> None:
        db = self._load_db()
        db.pop(fid, None)
        self._save_db(db)
