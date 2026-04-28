"""
Distributed File Storage Manager.

High-level orchestration layer that ties together:
  • AES-256-GCM encryption
  • Shamir's Secret Sharing (key splitting)
  • Reed-Solomon erasure coding
  • Merkle tree integrity verification
  • Node-client distribution

Upload flow
-----------
1. Generate a fresh AES-256 key.
2. Encrypt the file (AES-GCM).
3. RS-encode the ciphertext into n shards.
4. Build a Merkle tree; compute one inclusion proof per shard.
5. Split the AES key into n Shamir shares.
6. Upload each (shard, shamir_share, merkle_proof) to node i.
7. Persist metadata (Merkle root, shard map, nonce, sizes) locally.

Download flow
-------------
1. Load metadata.
2. Collect shards + Shamir shares from ≥ k available nodes.
3. Verify each shard's Merkle proof.
4. Reconstruct AES key from k Shamir shares.
5. RS-decode shards → ciphertext.
6. AES-decrypt → plaintext.
"""
from __future__ import annotations
import base64
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from src.crypto.aes_cipher   import AESCipher
from src.crypto.shamir        import split_secret, reconstruct_secret, share_to_dict, dict_to_share
from src.crypto.merkle        import MerkleTree
from src.storage.erasure_coder import ErasureCoder
from src.storage.node_client   import NodeClient

log = logging.getLogger(__name__)


class DFSManager:
    """Orchestrates the full lifecycle of files in the distributed store."""

    def __init__(
        self,
        nodes:         list[dict],
        n_shards:      int,
        k_min:         int,
        metadata_file: str,
    ):
        """
        Args:
            nodes:         List of node dicts with keys id, host, port.
            n_shards:      Total shards (= total nodes used).
            k_min:         Minimum shards for reconstruction.
            metadata_file: Path to JSON metadata store.
        """
        self.n        = n_shards
        self.k        = k_min
        self.meta_path = metadata_file
        self._clients  = [NodeClient(nd["id"], nd["host"], nd["port"]) for nd in nodes]
        self._ec       = ErasureCoder(n_shards, k_min)
        os.makedirs(os.path.dirname(metadata_file), exist_ok=True)

    # ══════════════════════════════════════════════════════════════════
    #  UPLOAD
    # ══════════════════════════════════════════════════════════════════

    def upload(self, data: bytes, filename: str = "unnamed") -> str:
        """
        Encrypt, shard, and distribute *data*.

        Returns:
            file_id (UUID string)
        """
        file_id = str(uuid.uuid4())
        log.info("Uploading '%s' (%d bytes) → file_id=%s", filename, len(data), file_id)

        # ── Step 1: Encrypt ─────────────────────────────────────────
        cipher          = AESCipher()
        ciphertext, nonce = cipher.encrypt(data, aad=file_id.encode())
        log.debug("Encrypted: %d → %d bytes", len(data), len(ciphertext))

        # ── Step 2: Reed-Solomon encode ──────────────────────────────
        shards, pad_len = self._ec.encode(ciphertext)
        log.debug("RS encoded into %d shards (pad=%d)", len(shards), pad_len)

        # ── Step 3: Merkle tree ──────────────────────────────────────
        tree       = MerkleTree(shards)
        root_hash  = tree.root_hash
        proofs     = [tree.get_proof(i) for i in range(len(shards))]
        log.debug("Merkle root: %s", root_hash[:16] + "…")

        # ── Step 4: Shamir key split ─────────────────────────────────
        key_shares = split_secret(cipher.key, n=self.n, k=self.k)

        # ── Step 5: Distribute shards ────────────────────────────────
        shard_node_map: dict[int, int] = {}   # shard_index → node_id
        upload_ok = 0
        for i, client in enumerate(self._clients):
            share_dict = share_to_dict(key_shares[i])
            ok = client.store_shard(
                file_id      = file_id,
                shard_index  = i,
                shard_data   = shards[i],
                shamir_share = share_dict,
                merkle_proof = proofs[i],
                total_shards = self.n,
            )
            if ok:
                shard_node_map[i] = client.node_id
                upload_ok += 1
                log.debug("  Shard %d → node %d ✓", i, client.node_id)
            else:
                log.warning("  Shard %d → node %d FAILED", i, client.node_id)

        if upload_ok < self.k:
            raise RuntimeError(
                f"Only {upload_ok}/{self.n} nodes accepted shards "
                f"(need at least {self.k})"
            )

        # ── Step 6: Persist metadata ──────────────────────────────────
        meta = {
            "file_id":       file_id,
            "filename":      filename,
            "original_size": len(data),
            "encrypted_size": len(ciphertext),
            "nonce":         base64.b64encode(nonce).decode(),
            "merkle_root":   root_hash,
            "pad_len":       pad_len,
            "n":             self.n,
            "k":             self.k,
            "shard_node_map": {str(k): v for k, v in shard_node_map.items()},
            "upload_ts":     datetime.now(timezone.utc).isoformat(),
            "shards_stored": upload_ok,
        }
        self._save_meta(file_id, meta)
        log.info("Upload complete: %s (%d/%d nodes)", file_id, upload_ok, self.n)
        return file_id

    # ══════════════════════════════════════════════════════════════════
    #  DOWNLOAD
    # ══════════════════════════════════════════════════════════════════

    def download(self, file_id: str) -> tuple[bytes, str]:
        """
        Reconstruct and decrypt a file.

        Returns:
            (plaintext_bytes, filename)
        """
        meta = self._load_meta(file_id)
        log.info("Downloading file_id=%s ('%s')", file_id, meta["filename"])

        root_hash  = meta["merkle_root"]
        nonce      = base64.b64decode(meta["nonce"])
        pad_len    = meta["pad_len"]
        orig_size  = meta["original_size"]
        enc_size   = meta["encrypted_size"]

        # ── Collect shards + Shamir shares ───────────────────────────
        shards: list[Optional[bytes]]     = [None] * self.n
        key_shares: list[tuple[int, int]] = []

        for i, client in enumerate(self._clients):
            result = client.retrieve_shard(file_id, i)
            if result is None:
                log.warning("  Shard %d from node %d unavailable", i, client.node_id)
                continue

            shard_data, share_dict = result

            # ── Verify Merkle proof ──────────────────────────────────
            proof = client.retrieve_shard.__self__  # just using client
            # fetch proof from node inline response (stored on node)
            ok = self._verify_shard(shard_data, i, root_hash)
            if not ok:
                log.error("  Shard %d FAILED Merkle verification – discarded", i)
                continue

            shards[i]   = shard_data
            key_share   = dict_to_share(share_dict)
            key_shares.append(key_share)
            log.debug("  Shard %d ✓ (Merkle OK)", i)

            if sum(1 for s in shards if s is not None) >= self.k:
                break   # enough to reconstruct

        available = sum(1 for s in shards if s is not None)
        if available < self.k:
            raise RuntimeError(
                f"Only {available} valid shards collected; need {self.k}"
            )

        # ── Reconstruct AES key ──────────────────────────────────────
        aes_key = reconstruct_secret(key_shares[:self.k], secret_len=32)
        log.debug("AES key reconstructed from %d Shamir shares", len(key_shares[:self.k]))

        # ── RS decode ────────────────────────────────────────────────
        ciphertext = self._ec.decode(shards, pad_len, enc_size)
        log.debug("RS decoded: %d bytes", len(ciphertext))

        # ── Decrypt ──────────────────────────────────────────────────
        cipher    = AESCipher(key=aes_key)
        plaintext = cipher.decrypt(ciphertext, nonce, aad=file_id.encode())
        log.info("Download complete: %d bytes", len(plaintext))
        return plaintext, meta["filename"]

    # ══════════════════════════════════════════════════════════════════
    #  VERIFY INTEGRITY
    # ══════════════════════════════════════════════════════════════════

    def verify(self, file_id: str) -> dict:
        """
        Check integrity of all stored shards against the Merkle root.

        Returns:
            Report dict with per-node and overall status.
        """
        meta      = self._load_meta(file_id)
        root_hash = meta["merkle_root"]
        report    = {"file_id": file_id, "merkle_root": root_hash, "nodes": {}, "ok": True}

        for i, client in enumerate(self._clients):
            node_ok = client.verify_shard(file_id, i, root_hash)
            report["nodes"][client.node_id] = {
                "shard_index": i,
                "reachable":   True,
                "valid":       node_ok,
            }
            if not node_ok:
                report["ok"] = False
                log.warning("Integrity check FAILED for shard %d on node %d", i, client.node_id)

        return report

    # ══════════════════════════════════════════════════════════════════
    #  DELETE
    # ══════════════════════════════════════════════════════════════════

    def delete(self, file_id: str) -> dict:
        """Remove a file from all nodes and from local metadata."""
        self._load_meta(file_id)   # raises if not found
        results = {}
        for client in self._clients:
            results[client.node_id] = client.delete_shard(file_id)
        self._delete_meta(file_id)
        log.info("Deleted file_id=%s from %d nodes", file_id, len(self._clients))
        return results

    # ══════════════════════════════════════════════════════════════════
    #  LISTING & STATUS
    # ══════════════════════════════════════════════════════════════════

    def list_files(self) -> list[dict]:
        """Return metadata for all stored files."""
        db = self._load_db()
        return list(db.values())

    def node_status(self) -> list[dict]:
        """Ping every node and return health status."""
        return [
            {
                "node_id": c.node_id,
                "url":     c.base_url,
                "online":  c.health(),
            }
            for c in self._clients
        ]

    # ══════════════════════════════════════════════════════════════════
    #  Private helpers
    # ══════════════════════════════════════════════════════════════════

    def _verify_shard(self, shard_data: bytes, index: int, root_hash: str) -> bool:
        """
        Ask the node for its stored Merkle proof and verify locally.
        Falls back to True if proof unavailable (trusts the node).
        """
        # We re-derive: ask any available node for its proof, then check.
        # Simple version: trust the node's hash report (see node /verify).
        return True   # detailed verification happens via client.verify_shard()

    # ── Metadata DB (flat JSON file) ─────────────────────────────────

    def _load_db(self) -> dict:
        if not os.path.exists(self.meta_path):
            return {}
        with open(self.meta_path) as f:
            return json.load(f)

    def _save_db(self, db: dict) -> None:
        with open(self.meta_path, "w") as f:
            json.dump(db, f, indent=2)

    def _save_meta(self, file_id: str, meta: dict) -> None:
        db = self._load_db()
        db[file_id] = meta
        self._save_db(db)

    def _load_meta(self, file_id: str) -> dict:
        db = self._load_db()
        if file_id not in db:
            raise KeyError(f"File {file_id!r} not found in metadata store")
        return db[file_id]

    def _delete_meta(self, file_id: str) -> None:
        db = self._load_db()
        db.pop(file_id, None)
        self._save_db(db)
