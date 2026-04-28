"""
Shamir's Secret Sharing (SSS) over a prime field.

A (k, n) threshold scheme is used:
  - split_secret(secret, n, k)  →  n shares
  - reconstruct_secret(shares, secret_len)  →  original secret

The prime used is the 521-bit Mersenne prime  2^521 − 1  so that any
32-byte (256-bit) AES key fits without overflow.

All arithmetic is done in GF(p) using Python's built-in arbitrary-precision
integers.  Fermat's little theorem supplies modular inverses: x⁻¹ ≡ x^(p-2) mod p.
"""
import secrets
import base64
from typing import List, Tuple

# 521-bit Mersenne prime  (p = 2^521 - 1 is prime)
_PRIME: int = (1 << 521) - 1


# ─── Private helpers ─────────────────────────────────────────────────────────

def _mod_inv(a: int, p: int = _PRIME) -> int:
    """Modular multiplicative inverse via Fermat's little theorem."""
    return pow(a, p - 2, p)


def _eval_poly(coeffs: List[int], x: int, p: int = _PRIME) -> int:
    """Evaluate polynomial with Horner's method mod p."""
    result = 0
    for c in reversed(coeffs):
        result = (result * x + c) % p
    return result


def _lagrange_at_zero(shares: List[Tuple[int, int]], p: int = _PRIME) -> int:
    """Lagrange interpolation at x=0 to recover the secret."""
    xs = [s[0] for s in shares]
    ys = [s[1] for s in shares]
    k  = len(shares)
    secret = 0
    for i in range(k):
        num = ys[i]
        den = 1
        for j in range(k):
            if i == j:
                continue
            num = (num * (-xs[j])) % p
            den = (den * (xs[i] - xs[j])) % p
        secret = (secret + num * _mod_inv(den, p)) % p
    return secret


# ─── Public API ───────────────────────────────────────────────────────────────

def split_secret(secret: bytes, n: int, k: int) -> List[Tuple[int, int]]:
    """
    Split *secret* into *n* shares; any *k* reconstruct it.

    Args:
        secret:  The byte-string to protect (e.g. a 32-byte AES key).
        n:       Total number of shares to produce.
        k:       Reconstruction threshold  (k ≤ n).

    Returns:
        List of (x, y) integer tuples.  x values are 1 … n.
    """
    if k > n:
        raise ValueError("Threshold k must be ≤ n")
    if not secret:
        raise ValueError("Secret must be non-empty")

    secret_int = int.from_bytes(secret, "big")
    if secret_int >= _PRIME:
        raise ValueError("Secret too large for the chosen prime field")

    # Random degree-(k-1) polynomial with secret as the constant term
    coeffs = [secret_int] + [secrets.randbelow(_PRIME) for _ in range(k - 1)]

    return [(x, _eval_poly(coeffs, x)) for x in range(1, n + 1)]


def reconstruct_secret(shares: List[Tuple[int, int]], secret_len: int) -> bytes:
    """
    Recover the secret from *k* or more shares.

    Args:
        shares:      List of (x, y) tuples.
        secret_len:  Length (bytes) of the original secret.

    Returns:
        Reconstructed secret as bytes.
    """
    if not shares:
        raise ValueError("At least one share required")
    secret_int = _lagrange_at_zero(shares)
    return secret_int.to_bytes(secret_len, "big")


# ─── Serialisation helpers (base64) ──────────────────────────────────────────

def share_to_dict(share: Tuple[int, int]) -> dict:
    """Encode a (x, y) share to a JSON-serialisable dict."""
    x, y = share
    byte_len = (_PRIME.bit_length() + 7) // 8
    return {
        "x": x,
        "y": base64.b64encode(y.to_bytes(byte_len, "big")).decode(),
        "y_len": byte_len,
    }


def dict_to_share(d: dict) -> Tuple[int, int]:
    """Decode a dict back to a (x, y) share tuple."""
    y_bytes = base64.b64decode(d["y"])
    return (d["x"], int.from_bytes(y_bytes, "big"))
