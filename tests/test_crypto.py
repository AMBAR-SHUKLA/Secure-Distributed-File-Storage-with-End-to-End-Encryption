"""Unit tests for cryptographic modules."""
import pytest
import secrets
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.crypto.aes_cipher import AESCipher
from src.crypto.shamir     import split_secret, reconstruct_secret, share_to_dict, dict_to_share
from src.crypto.merkle     import MerkleTree


# ─── AES Cipher ──────────────────────────────────────────────────────────────

class TestAESCipher:
    def test_encrypt_decrypt_roundtrip(self):
        plaintext = b"Hello, Secret World!"
        c = AESCipher()
        ct, nonce = c.encrypt(plaintext)
        assert c.decrypt(ct, nonce) == plaintext

    def test_different_nonces_each_call(self):
        c = AESCipher()
        _, n1 = c.encrypt(b"data")
        _, n2 = c.encrypt(b"data")
        assert n1 != n2   # nonces must never repeat

    def test_wrong_key_fails(self):
        from cryptography.exceptions import InvalidTag
        c1 = AESCipher()
        c2 = AESCipher()
        ct, nonce = c1.encrypt(b"secret")
        with pytest.raises(InvalidTag):
            c2.decrypt(ct, nonce)

    def test_aad_mismatch_fails(self):
        from cryptography.exceptions import InvalidTag
        c  = AESCipher()
        ct, nonce = c.encrypt(b"secret", aad=b"file-id-1")
        with pytest.raises(InvalidTag):
            c.decrypt(ct, nonce, aad=b"file-id-2")

    def test_tampered_ciphertext_fails(self):
        from cryptography.exceptions import InvalidTag
        c  = AESCipher()
        ct, nonce = c.encrypt(b"secret")
        tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
        with pytest.raises(InvalidTag):
            c.decrypt(tampered, nonce)

    def test_generate_key_length(self):
        key = AESCipher.generate_key()
        assert len(key) == 32

    def test_custom_key(self):
        key = secrets.token_bytes(32)
        c   = AESCipher(key=key)
        assert c.key == key

    def test_invalid_key_size_raises(self):
        with pytest.raises(ValueError):
            AESCipher(key=b"short")

    def test_large_file(self):
        data = secrets.token_bytes(10 * 1024 * 1024)  # 10 MB
        c    = AESCipher()
        ct, nonce = c.encrypt(data)
        assert c.decrypt(ct, nonce) == data


# ─── Shamir's Secret Sharing ──────────────────────────────────────────────────

class TestShamir:
    SECRET = secrets.token_bytes(32)

    def test_basic_3of5(self):
        shares = split_secret(self.SECRET, n=5, k=3)
        assert len(shares) == 5
        result = reconstruct_secret(shares[:3], 32)
        assert result == self.SECRET

    def test_any_k_shares(self):
        shares = split_secret(self.SECRET, n=5, k=3)
        for combo in [(0,1,2), (0,1,3), (0,1,4), (1,2,3), (2,3,4)]:
            subset = [shares[i] for i in combo]
            assert reconstruct_secret(subset, 32) == self.SECRET

    def test_all_n_shares(self):
        shares = split_secret(self.SECRET, n=5, k=3)
        assert reconstruct_secret(shares, 32) == self.SECRET

    def test_2of2_threshold(self):
        shares = split_secret(self.SECRET, n=2, k=2)
        assert reconstruct_secret(shares, 32) == self.SECRET

    def test_shares_look_random(self):
        shares1 = split_secret(self.SECRET, n=5, k=3)
        shares2 = split_secret(self.SECRET, n=5, k=3)
        # Different randomness → different y-values
        assert shares1[0][1] != shares2[0][1]

    def test_serialise_deserialise(self):
        shares = split_secret(self.SECRET, n=3, k=2)
        dicts  = [share_to_dict(s) for s in shares]
        back   = [dict_to_share(d) for d in dicts]
        assert reconstruct_secret(back[:2], 32) == self.SECRET

    def test_invalid_threshold(self):
        with pytest.raises(ValueError):
            split_secret(self.SECRET, n=3, k=5)  # k > n


# ─── Merkle Tree ─────────────────────────────────────────────────────────────

class TestMerkleTree:
    BLOCKS = [b"shard0", b"shard1", b"shard2", b"shard3", b"shard4"]

    def test_root_is_deterministic(self):
        t1 = MerkleTree(self.BLOCKS)
        t2 = MerkleTree(self.BLOCKS)
        assert t1.root_hash == t2.root_hash

    def test_different_data_different_root(self):
        t1 = MerkleTree(self.BLOCKS)
        t2 = MerkleTree(self.BLOCKS[:-1] + [b"tampered"])
        assert t1.root_hash != t2.root_hash

    def test_proof_valid_for_all_leaves(self):
        tree = MerkleTree(self.BLOCKS)
        for i, block in enumerate(self.BLOCKS):
            proof = tree.get_proof(i)
            assert MerkleTree.verify_proof(block, i, proof, tree.root_hash)

    def test_proof_invalid_for_tampered_data(self):
        tree  = MerkleTree(self.BLOCKS)
        proof = tree.get_proof(2)
        tampered = b"TAMPERED_DATA"
        assert not MerkleTree.verify_proof(tampered, 2, proof, tree.root_hash)

    def test_single_block(self):
        tree  = MerkleTree([b"only"])
        proof = tree.get_proof(0)
        assert MerkleTree.verify_proof(b"only", 0, proof, tree.root_hash)

    def test_two_blocks(self):
        blocks = [b"a", b"b"]
        tree   = MerkleTree(blocks)
        for i, b in enumerate(blocks):
            proof = tree.get_proof(i)
            assert MerkleTree.verify_proof(b, i, proof, tree.root_hash)

    def test_verify_all_valid(self):
        tree = MerkleTree(self.BLOCKS)
        assert tree.verify_all(self.BLOCKS)

    def test_verify_all_invalid(self):
        tree    = MerkleTree(self.BLOCKS)
        corrupt = list(self.BLOCKS)
        corrupt[1] = b"bad"
        assert not tree.verify_all(corrupt)

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            MerkleTree([])
