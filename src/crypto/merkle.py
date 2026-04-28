"""
Merkle Tree implementation for tamper-evident shard integrity.

Each leaf is the SHA-256 hash of a data shard.  Internal nodes hash the
concatenation of their two children's hashes.  Odd levels duplicate the
last node to make the tree complete.

Public API
----------
MerkleTree(data_blocks)   – build tree from a list of byte-strings
  .root_hash              – hex digest of the root
  .get_proof(index)       – produce an inclusion proof for leaf *index*
  .verify_proof(...)      – class method; verify a proof without the tree

Usage
-----
    tree  = MerkleTree([shard0, shard1, shard2, shard3, shard4])
    root  = tree.root_hash                    # store in metadata
    proof = tree.get_proof(2)                 # send to node 2

    # Later – node 2 verifies its shard:
    ok = MerkleTree.verify_proof(shard2, 2, proof, root)
"""
import hashlib
from dataclasses import dataclass
from typing import List, Optional


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _combine(left: str, right: str) -> str:
    return _sha256((left + right).encode())


# ─── Internal node ───────────────────────────────────────────────────────────

@dataclass
class _Node:
    hash: str
    left:  Optional["_Node"] = None
    right: Optional["_Node"] = None


# ─── Merkle Tree ─────────────────────────────────────────────────────────────

class MerkleTree:
    """
    Binary Merkle tree with proof generation and verification.
    """

    def __init__(self, data_blocks: List[bytes]):
        if not data_blocks:
            raise ValueError("At least one data block required")
        self._leaves: List[_Node] = [_Node(hash=_sha256(b)) for b in data_blocks]
        self._root: _Node = self._build(list(self._leaves))

    # ------------------------------------------------------------------
    @property
    def root_hash(self) -> str:
        return self._root.hash

    # ------------------------------------------------------------------
    def get_proof(self, index: int) -> List[dict]:
        """
        Return an inclusion proof for the leaf at *index*.

        The proof is a list of {"hash": ..., "side": "left"|"right"} dicts
        that can be used by *verify_proof* to re-derive the root.
        """
        if index < 0 or index >= len(self._leaves):
            raise IndexError(f"Leaf index {index} out of range")

        proof: List[dict] = []
        nodes = list(self._leaves)
        idx   = index

        while len(nodes) > 1:
            # Duplicate last node if odd length
            if len(nodes) % 2 == 1:
                nodes.append(nodes[-1])

            if idx % 2 == 0:
                sibling_idx = idx + 1
                side        = "right"
            else:
                sibling_idx = idx - 1
                side        = "left"

            proof.append({"hash": nodes[sibling_idx].hash, "side": side})

            # Build next level
            next_level: List[_Node] = []
            for i in range(0, len(nodes), 2):
                parent = _Node(
                    hash  = _combine(nodes[i].hash, nodes[i + 1].hash),
                    left  = nodes[i],
                    right = nodes[i + 1],
                )
                next_level.append(parent)
            nodes = next_level
            idx   = idx // 2

        return proof

    # ------------------------------------------------------------------
    @staticmethod
    def verify_proof(data: bytes, index: int,
                     proof: List[dict], root_hash: str) -> bool:
        """
        Verify that *data* at *index* is included in the tree with *root_hash*.

        Args:
            data:       The raw shard bytes.
            index:      Leaf position (0-based).
            proof:      Proof list from *get_proof*.
            root_hash:  Expected Merkle root.

        Returns:
            True if the shard is authentic, False otherwise.
        """
        current = _sha256(data)
        idx     = index

        for step in proof:
            sibling = step["hash"]
            if step["side"] == "right":
                current = _combine(current, sibling)
            else:
                current = _combine(sibling, current)
            idx //= 2

        return current == root_hash

    # ------------------------------------------------------------------
    def verify_all(self, data_blocks: List[bytes]) -> bool:
        """Re-build tree from *data_blocks* and compare roots."""
        try:
            new_tree = MerkleTree(data_blocks)
            return new_tree.root_hash == self.root_hash
        except Exception:
            return False

    # ------------------------------------------------------------------
    # Private helpers
    def _build(self, nodes: List[_Node]) -> _Node:
        if len(nodes) == 1:
            return nodes[0]
        if len(nodes) % 2 == 1:
            nodes.append(nodes[-1])
        next_level = [
            _Node(
                hash  = _combine(nodes[i].hash, nodes[i + 1].hash),
                left  = nodes[i],
                right = nodes[i + 1],
            )
            for i in range(0, len(nodes), 2)
        ]
        return self._build(next_level)
