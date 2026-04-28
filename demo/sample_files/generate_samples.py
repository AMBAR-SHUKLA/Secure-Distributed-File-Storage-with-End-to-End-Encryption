#!/usr/bin/env python3
"""Generate sample binary and text files for demo/testing."""
import json, os, secrets
from pathlib import Path

OUT = Path(__file__).parent

def write(name, data):
    (OUT / name).write_bytes(data if isinstance(data, bytes) else data.encode())
    print(f"  Created {name} ({len(data):,} bytes)")

print("Generating sample files…")

# 1 KB random binary
write("random_1kb.bin", secrets.token_bytes(1024))

# 10 KB JSON-like data
records = [{"id": i, "value": secrets.token_hex(16), "score": i * 3.14}
           for i in range(200)]
write("records_10kb.json", json.dumps(records, indent=2))

# Small text file
write("hello.txt", "Hello from Secure DFS!\nThis file is encrypted with AES-256-GCM.\n")

# 100 KB synthetic "binary" (repeating patterns)
write("data_100kb.bin", (secrets.token_bytes(512) * 200)[:102400])

print("Done.")
