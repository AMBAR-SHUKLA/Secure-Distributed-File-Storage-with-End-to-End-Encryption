"""
Integration tests – full upload/download pipeline without HTTP.

These tests exercise the complete crypto + storage stack
(AES → Shamir → RS → Merkle) using a mock that bypasses HTTP nodes,
keeping the CI fast while still covering the end-to-end flow.
"""
import sys, os, json, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
import hashlib

from src.crypto.aes_cipher     import AESCipher
from src.crypto.shamir          import split_secret, reconstruct_secret
from src.crypto.merkle          import MerkleTree
from src.storage.erasure_coder  import ErasureCoder


# ─── Helpers ──────────────────────────────────────────────────────────────────

def full_pipeline(plaintext: bytes, n: int = 5, k: int = 3,
                  drop_indices: list | None = None) -> bytes:
    """
    Run the complete pipeline in-memory and return the recovered plaintext.

    drop_indices: shard indices to simulate as lost/offline nodes.
    """
    # Encrypt
    cipher = AESCipher()
    ciphertext, nonce = cipher.encrypt(plaintext, aad=b"test-file-id")

    # RS encode
    ec = ErasureCoder(n=n, k=k)
    shards, pad_len = ec.encode(ciphertext)

    # Merkle tree
    tree     = MerkleTree(shards)
    root     = tree.root_hash
    proofs   = [tree.get_proof(i) for i in range(n)]

    # Shamir split
    shares = split_secret(cipher.key, n=n, k=k)

    # Simulate node storage
    stored = {i: {"shard": shards[i], "share": shares[i], "proof": proofs[i]}
              for i in range(n)}

    # Simulate retrieval with optional node failures
    lost = set(drop_indices or [])
    retrieved_shards: list = [None] * n
    retrieved_shares = []

    for i in range(n):
        if i in lost:
            continue
        node_data = stored[i]
        # Verify Merkle proof
        assert MerkleTree.verify_proof(
            node_data["shard"], i, node_data["proof"], root
        ), f"Merkle proof failed for shard {i}"
        retrieved_shards[i] = node_data["shard"]
        retrieved_shares.append(node_data["share"])
        if sum(1 for s in retrieved_shards if s is not None) >= k:
            break

    # RS decode
    recovered_ct = ec.decode(retrieved_shards, pad_len, len(ciphertext))

    # Reconstruct key
    recovered_key = reconstruct_secret(retrieved_shares[:k], secret_len=32)

    # Decrypt
    recovered_cipher = AESCipher(key=recovered_key)
    return recovered_cipher.decrypt(recovered_ct, nonce, aad=b"test-file-id")


# ─── Tests ────────────────────────────────────────────────────────────────────

class TestFullPipeline:
    def test_small_file(self):
        data = b"Top secret document!"
        assert full_pipeline(data) == data

    def test_medium_file(self):
        import secrets
        data = secrets.token_bytes(50_000)
        assert full_pipeline(data) == data

    def test_large_file(self):
        import secrets
        data = secrets.token_bytes(1_000_000)   # 1 MB
        assert full_pipeline(data) == data

    def test_survive_one_failure(self):
        data = b"Resilient data"
        assert full_pipeline(data, drop_indices=[2]) == data

    def test_survive_two_failures(self):
        data = b"Still here after two node failures"
        assert full_pipeline(data, drop_indices=[0, 3]) == data

    def test_survive_first_two_nodes(self):
        data = b"First two nodes are down"
        assert full_pipeline(data, drop_indices=[0, 1]) == data

    def test_survive_last_two_nodes(self):
        data = b"Last two nodes offline"
        assert full_pipeline(data, drop_indices=[3, 4]) == data

    def test_binary_data(self):
        import secrets
        data = bytes(range(256)) * 100
        assert full_pipeline(data) == data

    def test_empty_ish_data(self):
        data = b"\x00"
        assert full_pipeline(data) == data

    def test_hash_preserved(self):
        import secrets
        data = secrets.token_bytes(8192)
        original_hash  = hashlib.sha256(data).hexdigest()
        recovered      = full_pipeline(data, drop_indices=[1, 4])
        recovered_hash = hashlib.sha256(recovered).hexdigest()
        assert original_hash == recovered_hash


class TestTamperDetection:
    def test_tampered_shard_fails_merkle(self):
        import secrets
        plaintext  = secrets.token_bytes(256)
        cipher     = AESCipher()
        ct, _      = cipher.encrypt(plaintext)
        ec         = ErasureCoder(n=5, k=3)
        shards, _  = ec.encode(ct)
        tree       = MerkleTree(shards)
        root       = tree.root_hash
        proofs     = [tree.get_proof(i) for i in range(5)]

        # Tamper with shard 2
        bad_shard = bytes([b ^ 0x55 for b in shards[2]])
        assert not MerkleTree.verify_proof(bad_shard, 2, proofs[2], root)

    def test_swapped_shards_fail_merkle(self):
        import secrets
        data = secrets.token_bytes(256)
        ec   = ErasureCoder(n=5, k=3)
        shards, _ = ec.encode(data)
        tree  = MerkleTree(shards)
        root  = tree.root_hash
        proof = tree.get_proof(0)
        # Shard 0's proof should not verify shard 1's data
        assert not MerkleTree.verify_proof(shards[1], 0, proof, root)

    def test_correct_shard_passes_merkle(self):
        import secrets
        data = secrets.token_bytes(256)
        ec   = ErasureCoder(n=5, k=3)
        shards, _ = ec.encode(data)
        tree = MerkleTree(shards)
        root = tree.root_hash
        for i, s in enumerate(shards):
            proof = tree.get_proof(i)
            assert MerkleTree.verify_proof(s, i, proof, root)


class TestMetadataPersistence:
    def test_metadata_json_roundtrip(self):
        import secrets, base64
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            meta_path = f.name

        try:
            file_id   = "test-uuid-1234"
            key       = secrets.token_bytes(32)
            nonce     = secrets.token_bytes(12)
            meta = {
                "file_id":       file_id,
                "filename":      "secret.txt",
                "original_size": 1024,
                "nonce":         base64.b64encode(nonce).decode(),
                "merkle_root":   "abcdef" * 10,
                "pad_len":       2,
                "n": 5, "k": 3,
            }
            with open(meta_path, "w") as f:
                json.dump({file_id: meta}, f)
            with open(meta_path) as f:
                loaded = json.load(f)
            assert loaded[file_id]["filename"] == "secret.txt"
            assert base64.b64decode(loaded[file_id]["nonce"]) == nonce
        finally:
            os.unlink(meta_path)
