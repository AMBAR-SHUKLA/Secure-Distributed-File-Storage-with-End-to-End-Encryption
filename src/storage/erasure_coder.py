"""
Reed-Solomon Erasure Coding for fault-tolerant shard distribution.

Architecture
------------
Given *n* storage nodes and a minimum reconstruction threshold *k*:

  encode(data)  →  n equal-size shards  (k data + (n-k) parity)
  decode(shards, pad_len, original_size) →  original data

The column-by-column approach is used so that each shard is the same size:

  For every byte position *p* in [0, chunk_size):
    col_data = [shard_j[p] for j in 0..k-1]          # k bytes
    col_enc  = RSCodec(n-k).encode(col_data)           # n bytes (k data + (n-k) ECC)
    parity_shard_i[p] = col_enc[k + i]                # store parity bytes

Reconstruction
--------------
When ≥ k shards are available, the RS decoder repairs any missing byte
positions using the stored parity, then the k data shards are reassembled
to reproduce the encrypted file.

The caller must persist *pad_len* and *original_size* in file metadata.
"""
from __future__ import annotations
from typing import List, Optional

from reedsolo import RSCodec


class ErasureCoder:
    """(n, k) Reed-Solomon erasure coder."""

    def __init__(self, n: int, k: int):
        """
        Args:
            n: Total shards (data + parity).
            k: Minimum shards required for reconstruction (data shards).
        """
        if k >= n:
            raise ValueError("k must be strictly less than n")
        if n > 255 or k < 1:
            raise ValueError("n must be ≤ 255 and k ≥ 1")
        self.n = n
        self.k = k
        self._nsym = n - k
        self._rsc  = RSCodec(self._nsym)

    # ------------------------------------------------------------------
    def encode(self, data: bytes) -> tuple[List[bytes], int]:
        """
        Encode *data* into *n* equal-size shards.

        Returns:
            (shards, pad_len)
            - shards   : list of n byte-strings, each the same length
            - pad_len  : bytes appended to make len(data) divisible by k
        """
        # Pad so that len(padded) % k == 0
        pad_len = (-len(data)) % self.k
        padded  = data + bytes(pad_len)
        chunk_size = len(padded) // self.k

        # k data shards
        data_shards: List[bytearray] = [
            bytearray(padded[i * chunk_size:(i + 1) * chunk_size])
            for i in range(self.k)
        ]
        # n-k parity shards (empty initially)
        parity_shards: List[bytearray] = [bytearray(chunk_size) for _ in range(self._nsym)]

        # Encode column by column
        for byte_pos in range(chunk_size):
            col_data = bytes(data_shards[j][byte_pos] for j in range(self.k))
            col_enc  = bytes(self._rsc.encode(col_data))
            for pi in range(self._nsym):
                parity_shards[pi][byte_pos] = col_enc[self.k + pi]

        shards = [bytes(s) for s in data_shards] + [bytes(p) for p in parity_shards]
        return shards, pad_len

    # ------------------------------------------------------------------
    def decode(self,
               shards:        List[Optional[bytes]],
               pad_len:       int,
               original_size: int) -> bytes:
        """
        Reconstruct original data from ≥ k available shards.

        Args:
            shards:        List of n shard byte-strings or *None* for missing shards.
            pad_len:       Padding added during encode (stored in metadata).
            original_size: Size of the original data (pre-padding).

        Returns:
            Original data bytes.

        Raises:
            ValueError  – fewer than k shards are available.
            RSCodecError – RS decoding failure (too many erasures).
        """
        available = [s for s in shards if s is not None]
        if len(available) < self.k:
            raise ValueError(
                f"Need at least {self.k} shards to reconstruct; "
                f"only {len(available)} available"
            )

        # Find chunk size from any available shard
        chunk_size = len(available[0])
        missing    = [i for i, s in enumerate(shards) if s is None]

        # Fill missing shards with zeros (erasure positions)
        filled: List[bytes] = [
            s if s is not None else bytes(chunk_size)
            for s in shards
        ]

        # Reconstruct data shards column by column
        result_shards: List[bytearray] = [bytearray() for _ in range(self.k)]

        for byte_pos in range(chunk_size):
            col = bytes(filled[j][byte_pos] for j in range(self.n))
            decoded, _, _ = self._rsc.decode(
                bytearray(col),
                erase_pos=missing,
                only_erasures=bool(missing),
            )
            decoded_bytes = bytes(decoded)
            for j in range(self.k):
                result_shards[j].append(decoded_bytes[j])

        # Reassemble
        reconstructed = b"".join(bytes(s) for s in result_shards)

        # Remove padding and return
        if pad_len:
            reconstructed = reconstructed[:-pad_len]
        return reconstructed[:original_size]

    # ------------------------------------------------------------------
    def can_reconstruct(self, shards: List[Optional[bytes]]) -> bool:
        """Return True if enough shards are available."""
        return sum(1 for s in shards if s is not None) >= self.k
