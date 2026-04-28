# 🔐 Secure Distributed File Storage

**End-to-End Encrypted, Fault-Tolerant Distributed Storage System**

> AES-256-GCM · Shamir's Secret Sharing · Reed-Solomon Codes · Merkle Trees · Docker

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                         CLIENT (CLI / Web UI)                        │
└───────────────────────────────┬─────────────────────────────────────┘
                                 │  REST API
                                 ▼
┌─────────────────────────────────────────────────────────────────────┐
│                          API SERVER (:5000)                          │
│                                                                      │
│  ┌──────────────┐   ┌──────────────────┐   ┌──────────────────────┐ │
│  │ AES-256-GCM  │   │ Shamir Secret    │   │  Anomaly Detector    │ │
│  │  Encrypt /   │   │ Sharing (3-of-5) │   │  Rate limit / Off-   │ │
│  │  Decrypt     │   │  Key Split/Join  │   │  hours / Bulk / Fail │ │
│  └──────────────┘   └──────────────────┘   └──────────────────────┘ │
│                                                                      │
│  ┌──────────────────────────┐  ┌────────────────────────────────┐   │
│  │  Reed-Solomon Encoder    │  │  Merkle Tree Builder           │   │
│  │  n=5 shards, k=3 data    │  │  SHA-256 inclusion proofs      │   │
│  └──────────────────────────┘  └────────────────────────────────┘   │
└───────┬───────┬───────┬───────┬───────┬──────────────────────────────┘
        │       │       │       │       │  Shard + Share + Proof
        ▼       ▼       ▼       ▼       ▼
    ┌──────┐┌──────┐┌──────┐┌──────┐┌──────┐
    │Node 1││Node 2││Node 3││Node 4││Node 5│   Storage Nodes
    │:5001 ││:5002 ││:5003 ││:5004 ││:5005 │   (Flask + filesystem)
    └──────┘└──────┘└──────┘└──────┘└──────┘
```

### Upload Flow
1. **AES-256-GCM** encrypts the file with a fresh random key + 96-bit nonce
2. **Reed-Solomon** (n=5, k=3) encodes ciphertext → 3 data + 2 parity shards
3. **Merkle Tree** is built over all 5 shards; one inclusion proof per shard
4. **Shamir's Secret Sharing** (3-of-5) splits the AES key into 5 shares
5. Each node receives: `(shard, shamir_share, merkle_proof)`
6. Metadata (Merkle root, nonce, sizes) persisted locally — **never the key**

### Download Flow
1. Collect shards + Shamir shares from **any ≥ 3 nodes**
2. Verify each shard's **Merkle inclusion proof** → reject tampered shards
3. **Reconstruct AES key** from any 3 Shamir shares via Lagrange interpolation
4. **RS-decode** shards → ciphertext (tolerates 2 missing/corrupt shards)
5. **AES-decrypt** → original plaintext

---

## Security Properties

| Property | Mechanism |
|----------|-----------|
| Confidentiality | AES-256-GCM authenticated encryption |
| Key security | Shamir SSS — no single node holds the key |
| Availability | RS(5,3) — survive any 2 node failures |
| Integrity | Merkle tree — O(log n) tamper-evident proofs |
| Monitoring | Behavioral anomaly detection engine |

---

## Quick Start

### Option A — Local Mode (No Docker, No Server)

```bash
# Install dependencies
pip install -r requirements.txt

# Run the in-process demo (no servers needed)
python demo/demo.py

# Use the standalone CLI
python cli/local_cli.py upload  path/to/file.txt
python cli/local_cli.py list
python cli/local_cli.py download <file_id>
python cli/local_cli.py verify   <file_id>
python cli/local_cli.py nodes
python cli/local_cli.py stress   --files 10 --size 64
```

### Option B — Local Servers (5 nodes + API)

```bash
# Start all processes (Python, no Docker)
bash scripts/start_local.sh

# Use the HTTP CLI
python cli/dfs_cli.py upload   path/to/file.txt
python cli/dfs_cli.py list
python cli/dfs_cli.py download <file_id>
python cli/dfs_cli.py verify   <file_id>
python cli/dfs_cli.py anomalies
python cli/dfs_cli.py stats

# Stop
bash scripts/stop_local.sh
```

### Option C — Docker Compose (Full Production Stack)

```bash
# Build and start
docker-compose up -d

# Follow logs
docker-compose logs -f api

# Run smoke tests
bash scripts/docker_demo.sh

# Open web dashboard
open http://localhost:8080   # after starting dashboard/app.py

# Stop and clean up
docker-compose down -v
```

### Option D — Web Dashboard

```bash
# Start the local servers first (Option B), then:
python dashboard/app.py

# Open http://localhost:8080
```

---

## CLI Reference

### `local_cli.py` (standalone, no server needed)

```
python cli/local_cli.py upload   <file> [--n 5] [--k 3]
python cli/local_cli.py download <file_id> [--out DIR]
python cli/local_cli.py verify   <file_id>
python cli/local_cli.py list
python cli/local_cli.py delete   <file_id> [--yes]
python cli/local_cli.py nodes
python cli/local_cli.py stress   [--files N] [--size KB] [--n 5] [--k 3]
```

### `dfs_cli.py` (HTTP client, requires running API server)

```
python cli/dfs_cli.py --api-url http://localhost:5000 <command>

Commands:
  upload      <file>
  download    <file_id> [--out DIR]
  verify      <file_id>
  list
  delete      <file_id>
  nodes
  anomalies   [--limit N]
  stats
```

---

## REST API

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/upload` | Upload file (multipart or raw body) |
| `GET`  | `/api/download/<file_id>` | Download & decrypt file |
| `GET`  | `/api/verify/<file_id>` | Merkle integrity check |
| `GET`  | `/api/files` | List all stored files |
| `DELETE` | `/api/files/<file_id>` | Delete from all nodes |
| `GET`  | `/api/nodes/status` | Node health check |
| `GET`  | `/api/anomalies` | Anomaly detection log |
| `GET`  | `/api/stats` | System statistics |

---

## Running Tests

```bash
# All tests with coverage
bash scripts/run_tests.sh

# Or directly
python -m pytest tests/ -v --cov=src

# Individual test modules
python -m pytest tests/test_crypto.py       # AES, Shamir, Merkle
python -m pytest tests/test_erasure.py     # Reed-Solomon
python -m pytest tests/test_anomaly.py     # Anomaly detection
python -m pytest tests/test_integration.py # Full pipeline
```

**Test coverage:** 65 tests covering all subsystems.

---

## Project Structure

```
secure-dfs/
├── src/
│   ├── crypto/
│   │   ├── aes_cipher.py        # AES-256-GCM encrypt/decrypt
│   │   ├── shamir.py            # Shamir's Secret Sharing over GF(2^521-1)
│   │   └── merkle.py            # Binary Merkle tree, proof gen/verify
│   ├── storage/
│   │   ├── erasure_coder.py     # Reed-Solomon (n,k) encode/decode
│   │   ├── local_node.py        # Filesystem-backed node (no HTTP)
│   │   └── node_client.py       # HTTP client for remote nodes
│   ├── security/
│   │   └── anomaly_detector.py  # Behavioral anomaly detection
│   └── core/
│       ├── dfs_manager.py       # HTTP-based orchestrator
│       └── local_dfs_manager.py # Local filesystem orchestrator
├── servers/
│   ├── api_server.py            # Main REST API (Flask)
│   └── node_server.py           # Storage node server (Flask)
├── cli/
│   ├── local_cli.py             # Standalone CLI (no server needed)
│   └── dfs_cli.py               # HTTP CLI (requires API server)
├── dashboard/
│   └── app.py                   # Web dashboard (proxy + UI)
├── demo/
│   ├── demo.py                  # In-process end-to-end demonstration
│   └── sample_files/            # Test files
├── tests/
│   ├── test_crypto.py           # Unit tests: AES, Shamir, Merkle
│   ├── test_erasure.py          # Unit tests: Reed-Solomon
│   ├── test_anomaly.py          # Unit tests: anomaly detector
│   └── test_integration.py      # Integration: full pipeline
├── scripts/
│   ├── start_local.sh           # Start all local processes
│   ├── stop_local.sh            # Stop all local processes
│   ├── run_tests.sh             # Run test suite with coverage
│   └── docker_demo.sh           # Docker smoke-test demo
├── config/
│   └── settings.py              # Centralised configuration
├── Dockerfile.api               # API server image
├── Dockerfile.node              # Storage node image
├── docker-compose.yml           # Full 6-container stack
├── requirements.txt
└── README.md
```

---

## Configuration

Copy `.env.example` to `.env` and adjust:

```bash
cp .env.example .env
```

Key parameters:

| Variable | Default | Description |
|----------|---------|-------------|
| `N_TOTAL_SHARDS` | `5` | Total RS shards / nodes |
| `N_MIN_SHARDS` | `3` | Minimum shards to reconstruct |
| `SHAMIR_N` | `5` | Total Shamir shares |
| `SHAMIR_K` | `3` | Reconstruction threshold |
| `MAX_FILE_SIZE_MB` | `100` | Upload size limit |
| `RATE_LIMIT_PER_MIN` | `30` | Max requests/min per IP |
| `OFF_HOURS_START` | `1` | Off-hours window start (hour) |
| `OFF_HOURS_END` | `5` | Off-hours window end (hour) |
| `FAILED_AUTH_LIMIT` | `5` | Failures before anomaly flag |

---

## Anomaly Detection

The `AnomalyDetector` monitors access patterns and flags:

| Type | Trigger |
|------|---------|
| `RATE_EXCEEDED` | > 30 requests/minute from one IP |
| `OFF_HOURS_ACCESS` | Access between 01:00–05:00 UTC |
| `BULK_DOWNLOAD` | > 10 distinct files in one session |
| `REPEATED_FAIL` | ≥ 5 consecutive failed attempts |
| `LARGE_UPLOAD` | Upload > 100 MB |
| `INTEGRITY_BREACH` | Merkle proof verification failure |

All anomalies are logged to `logs/anomalies.json` and viewable via
`/api/anomalies` or the web dashboard.

---

## Cryptographic Details

### AES-256-GCM
- Key: 256-bit random per file
- Nonce: 96-bit random per encryption (never reused)
- Tag: 128-bit authentication tag (detects tampering)
- AAD: file ID bound into the tag

### Shamir's Secret Sharing
- Field: GF(2^521 − 1) — 521-bit Mersenne prime
- Polynomial: degree k−1 with secret as constant term
- Property: any k−1 shares reveal **zero information** about the secret
- Serialisation: base64-encoded y-coordinates in JSON

### Reed-Solomon
- Codec: `reedsolo` library (GF(2^8))
- Column-by-column byte encoding for uniform shard sizes
- Parity shards: n−k = 2 (with default config)
- Tolerates erasure of any 2 shards

### Merkle Tree
- Hash: SHA-256
- Structure: binary, duplicates last node on odd-length levels
- Proof: list of `{hash, side}` sibling hashes up to root
- Verification: O(log n) — recompute root from leaf and proof

---

## License

MIT License. See [LICENSE](LICENSE) for details.
