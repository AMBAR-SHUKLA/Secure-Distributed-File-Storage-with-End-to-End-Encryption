"""
AES-256-GCM authenticated encryption / decryption.

Every encrypt call generates a fresh 96-bit nonce; the nonce is returned
alongside the ciphertext so callers can store it in metadata and pass it
back when decrypting.  The GCM authentication tag is appended to the
ciphertext by the cryptography library automatically.
"""
import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESCipher:
    """AES-256-GCM symmetric cipher wrapper."""

    KEY_SIZE   = 32   # 256 bits
    NONCE_SIZE = 12   # 96-bit GCM nonce (NIST recommended)
    TAG_SIZE   = 16   # 128-bit authentication tag

    # ------------------------------------------------------------------
    def __init__(self, key: bytes | None = None):
        """
        Args:
            key: 32-byte AES key.  If *None* a fresh key is generated.
        """
        if key is not None and len(key) != self.KEY_SIZE:
            raise ValueError(f"AES key must be {self.KEY_SIZE} bytes, got {len(key)}")
        self._key = key or secrets.token_bytes(self.KEY_SIZE)

    # ------------------------------------------------------------------
    @property
    def key(self) -> bytes:
        return self._key

    # ------------------------------------------------------------------
    @classmethod
    def generate_key(cls) -> bytes:
        """Return a cryptographically-random 256-bit key."""
        return secrets.token_bytes(cls.KEY_SIZE)

    # ------------------------------------------------------------------
    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
        """
        Encrypt *plaintext* and optionally authenticate *aad* (additional
        authenticated data, e.g. file-id or metadata).

        Returns:
            (ciphertext_with_tag, nonce)
        """
        nonce = os.urandom(self.NONCE_SIZE)
        aesgcm = AESGCM(self._key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad or None)
        return ciphertext, nonce

    # ------------------------------------------------------------------
    def decrypt(self, ciphertext: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
        """
        Decrypt and verify *ciphertext*.

        Raises:
            cryptography.exceptions.InvalidTag  – if the tag is wrong
                (data tampered, wrong key, or wrong nonce).
        """
        if len(nonce) != self.NONCE_SIZE:
            raise ValueError(f"Nonce must be {self.NONCE_SIZE} bytes")
        aesgcm = AESGCM(self._key)
        return aesgcm.decrypt(nonce, ciphertext, aad or None)
