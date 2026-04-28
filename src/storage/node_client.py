"""
HTTP client for communicating with individual storage nodes.

Each storage node exposes a small REST API.  This module provides a typed,
error-handled wrapper so the rest of the system never needs to deal with raw
HTTP.
"""
from __future__ import annotations
import base64
import logging
from typing import Optional

import requests

log = logging.getLogger(__name__)


class NodeClient:
    """Thin HTTP client for one storage node."""

    TIMEOUT = 10  # seconds

    def __init__(self, node_id: int, host: str, port: int):
        self.node_id  = node_id
        self.base_url = f"http://{host}:{port}"

    # ------------------------------------------------------------------
    def health(self) -> bool:
        """Return True if the node is reachable."""
        try:
            r = requests.get(f"{self.base_url}/health", timeout=self.TIMEOUT)
            return r.status_code == 200
        except Exception:
            return False

    # ------------------------------------------------------------------
    def store_shard(
        self,
        file_id:      str,
        shard_index:  int,
        shard_data:   bytes,
        shamir_share: dict,
        merkle_proof: list,
        total_shards: int,
    ) -> bool:
        """
        Upload a shard to this node.

        Payload:
            file_id, shard_index, shard_data (base64), shamir_share, merkle_proof
        Returns:
            True on success.
        """
        payload = {
            "file_id":      file_id,
            "shard_index":  shard_index,
            "shard_data":   base64.b64encode(shard_data).decode(),
            "shamir_share": shamir_share,
            "merkle_proof": merkle_proof,
            "total_shards": total_shards,
        }
        try:
            r = requests.post(
                f"{self.base_url}/store",
                json=payload,
                timeout=self.TIMEOUT,
            )
            if r.status_code == 200:
                return True
            log.warning("Node %d store failed: %s", self.node_id, r.text)
            return False
        except Exception as exc:
            log.error("Node %d store error: %s", self.node_id, exc)
            return False

    # ------------------------------------------------------------------
    def retrieve_shard(
        self, file_id: str, shard_index: int
    ) -> Optional[tuple[bytes, dict]]:
        """
        Download a shard from this node.

        Returns:
            (shard_data, shamir_share) or None on failure.
        """
        try:
            r = requests.get(
                f"{self.base_url}/retrieve/{file_id}/{shard_index}",
                timeout=self.TIMEOUT,
            )
            if r.status_code == 200:
                body        = r.json()
                shard_data  = base64.b64decode(body["shard_data"])
                shamir_share = body["shamir_share"]
                return shard_data, shamir_share
            log.warning("Node %d retrieve failed: %s", self.node_id, r.text)
            return None
        except Exception as exc:
            log.error("Node %d retrieve error: %s", self.node_id, exc)
            return None

    # ------------------------------------------------------------------
    def verify_shard(self, file_id: str, shard_index: int, root_hash: str) -> bool:
        """Ask the node to verify its shard against *root_hash*."""
        try:
            r = requests.post(
                f"{self.base_url}/verify",
                json={"file_id": file_id, "shard_index": shard_index, "root_hash": root_hash},
                timeout=self.TIMEOUT,
            )
            return r.status_code == 200 and r.json().get("valid", False)
        except Exception as exc:
            log.error("Node %d verify error: %s", self.node_id, exc)
            return False

    # ------------------------------------------------------------------
    def delete_shard(self, file_id: str) -> bool:
        """Remove all shards for *file_id* from this node."""
        try:
            r = requests.delete(
                f"{self.base_url}/delete/{file_id}",
                timeout=self.TIMEOUT,
            )
            return r.status_code == 200
        except Exception as exc:
            log.error("Node %d delete error: %s", self.node_id, exc)
            return False

    # ------------------------------------------------------------------
    def list_files(self) -> list:
        """Return list of file IDs stored on this node."""
        try:
            r = requests.get(f"{self.base_url}/list", timeout=self.TIMEOUT)
            return r.json().get("files", []) if r.status_code == 200 else []
        except Exception:
            return []

    # ------------------------------------------------------------------
    def get_audit_log(self) -> list:
        """Return node access log (for anomaly detection)."""
        try:
            r = requests.get(f"{self.base_url}/audit", timeout=self.TIMEOUT)
            return r.json().get("log", []) if r.status_code == 200 else []
        except Exception:
            return []

    def __repr__(self) -> str:
        return f"NodeClient(id={self.node_id}, url={self.base_url})"
