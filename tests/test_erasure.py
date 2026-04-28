"""Unit tests for Reed-Solomon Erasure Coder."""
import pytest
import secrets
import sys, os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.storage.erasure_coder import ErasureCoder


class TestErasureCoder:
    EC = ErasureCoder(n=5, k=3)

    def _roundtrip(self, data, missing_indices=None):
        shards, pad_len = self.EC.encode(data)
        shard_list = list(shards)
        for i in (missing_indices or []):
            shard_list[i] = None
        return self.EC.decode(shard_list, pad_len, len(data))

    # ── Encode / Decode ────────────────────────────────────────────────
    def test_perfect_roundtrip(self):
        data = b"Hello Reed-Solomon!"
        assert self._roundtrip(data) == data

    def test_lose_two_shards(self):
        data = secrets.token_bytes(512)
        assert self._roundtrip(data, missing_indices=[1, 3]) == data

    def test_lose_first_and_last(self):
        data = secrets.token_bytes(1024)
        assert self._roundtrip(data, missing_indices=[0, 4]) == data

    def test_large_data(self):
        data = secrets.token_bytes(64 * 1024)   # 64 KB
        assert self._roundtrip(data, missing_indices=[2, 4]) == data

    def test_single_byte(self):
        data = b"\xAB"
        assert self._roundtrip(data) == data

    def test_all_shards_available(self):
        data = b"full recovery"
        assert self._roundtrip(data, missing_indices=[]) == data

    # ── Shard properties ───────────────────────────────────────────────
    def test_shards_equal_size(self):
        data   = secrets.token_bytes(300)
        shards, _ = self.EC.encode(data)
        assert len(set(len(s) for s in shards)) == 1   # all same size

    def test_shard_count(self):
        shards, _ = self.EC.encode(b"x" * 100)
        assert len(shards) == 5

    def test_shards_differ(self):
        data   = secrets.token_bytes(128)
        shards, _ = self.EC.encode(data)
        assert len(set(shards)) > 1  # they shouldn't all be identical

    # ── Threshold errors ───────────────────────────────────────────────
    def test_too_few_shards_raises(self):
        data   = secrets.token_bytes(128)
        shards, pad_len = self.EC.encode(data)
        too_few = [None, None, None, shards[3], None]   # only 1 available
        with pytest.raises(ValueError, match="Need at least"):
            self.EC.decode(too_few, pad_len, len(data))

    def test_can_reconstruct_true(self):
        shards, _ = self.EC.encode(b"data")
        shard_list = list(shards)
        shard_list[0] = None
        shard_list[4] = None
        assert self.EC.can_reconstruct(shard_list) is True

    def test_can_reconstruct_false(self):
        shards, _ = self.EC.encode(b"data")
        shard_list = [None, None, None, shards[3], None]
        assert self.EC.can_reconstruct(shard_list) is False

    # ── Constructor validation ─────────────────────────────────────────
    def test_k_must_be_less_than_n(self):
        with pytest.raises(ValueError):
            ErasureCoder(n=3, k=3)

    def test_different_n_k(self):
        ec   = ErasureCoder(n=7, k=4)
        data = secrets.token_bytes(256)
        shards, pad_len = ec.encode(data)
        # Drop 3 shards (7-4=3 parity)
        shard_list = list(shards)
        shard_list[0] = None
        shard_list[2] = None
        shard_list[5] = None
        assert ec.decode(shard_list, pad_len, len(data)) == data
