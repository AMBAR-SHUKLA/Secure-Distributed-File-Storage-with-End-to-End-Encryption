"""
Global configuration for Secure Distributed File Storage System.
All settings can be overridden via environment variables.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# ─── Storage Nodes ───────────────────────────────────────────────────────────
NODES = [
    {"id": i, "host": os.getenv(f"NODE{i}_HOST", "localhost"),
     "port": int(os.getenv(f"NODE{i}_PORT", str(5000 + i)))}
    for i in range(1, 6)
]

# ─── Reed-Solomon / Erasure Coding ───────────────────────────────────────────
N_TOTAL_SHARDS = int(os.getenv("N_TOTAL_SHARDS", "5"))   # Total shards distributed
N_MIN_SHARDS   = int(os.getenv("N_MIN_SHARDS",   "3"))   # Minimum shards to reconstruct

# ─── Shamir's Secret Sharing ──────────────────────────────────────────────────
SHAMIR_N = int(os.getenv("SHAMIR_N", "5"))   # Total key-shares produced
SHAMIR_K = int(os.getenv("SHAMIR_K", "3"))   # Minimum shares to recover key

# ─── Encryption ──────────────────────────────────────────────────────────────
AES_KEY_SIZE = 32    # AES-256 → 32 bytes
AES_NONCE_SIZE = 12  # GCM nonce → 96 bits

# ─── API Server ───────────────────────────────────────────────────────────────
API_HOST = os.getenv("API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("API_PORT", "5000"))
API_SECRET = os.getenv("API_SECRET", "dev-secret-change-in-prod")

# ─── Storage Paths ────────────────────────────────────────────────────────────
METADATA_FILE   = os.getenv("METADATA_FILE",  str(BASE_DIR / "metadata" / "files.json"))
NODE_STORAGE_DIR = os.getenv("NODE_STORAGE_DIR", str(BASE_DIR / "data" / "shards"))
LOG_DIR         = os.getenv("LOG_DIR",         str(BASE_DIR / "logs"))
ANOMALY_LOG     = os.getenv("ANOMALY_LOG",     str(BASE_DIR / "logs" / "anomalies.json"))

# ─── Anomaly Detection ───────────────────────────────────────────────────────
RATE_LIMIT_PER_MIN   = int(os.getenv("RATE_LIMIT_PER_MIN",   "30"))
RATE_LIMIT_PER_HOUR  = int(os.getenv("RATE_LIMIT_PER_HOUR",  "200"))
OFF_HOURS_START      = int(os.getenv("OFF_HOURS_START",       "1"))   # 1 AM
OFF_HOURS_END        = int(os.getenv("OFF_HOURS_END",         "5"))   # 5 AM
MAX_FILE_SIZE_MB     = int(os.getenv("MAX_FILE_SIZE_MB",      "100"))
FAILED_AUTH_LIMIT    = int(os.getenv("FAILED_AUTH_LIMIT",     "5"))
