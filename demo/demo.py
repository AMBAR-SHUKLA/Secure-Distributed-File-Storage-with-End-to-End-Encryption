#!/usr/bin/env python3
"""
End-to-End Demo: Secure Distributed File Storage System.

Runs the entire stack in-process (no HTTP) for quick demonstration:
  1. AES-256-GCM encryption
  2. Shamir's Secret Sharing (3-of-5)
  3. Reed-Solomon erasure coding (5 shards, reconstruct from any 3)
  4. Merkle tree integrity verification
  5. Fault simulation: drop 2 of 5 shards → still reconstructs
  6. Tampering simulation: modify a shard → Merkle proof fails

Run with:
    python demo/demo.py
"""
import sys
import os
import hashlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from rich         import box

from src.crypto.aes_cipher    import AESCipher
from src.crypto.shamir        import split_secret, reconstruct_secret, share_to_dict, dict_to_share
from src.crypto.merkle        import MerkleTree
from src.storage.erasure_coder import ErasureCoder

console = Console()

BANNER = """
╔══════════════════════════════════════════════════════════════╗
║   SECURE DISTRIBUTED FILE STORAGE — END-TO-END DEMO         ║
║   AES-256-GCM · Shamir SSS (3-of-5) · RS Codes · Merkle     ║
╚══════════════════════════════════════════════════════════════╝
"""

N, K = 5, 3   # RS parameters
SHAMIR_N, SHAMIR_K = 5, 3


def section(title: str) -> None:
    console.print(f"\n[bold cyan]{'─'*60}[/bold cyan]")
    console.print(f"[bold white on blue]  {title}  [/bold white on blue]")
    console.print(f"[bold cyan]{'─'*60}[/bold cyan]")


def ok(msg: str) -> None:
    console.print(f"  [bold green]✓[/bold green] {msg}")


def info(msg: str) -> None:
    console.print(f"  [dim]→[/dim] {msg}")


def warn(msg: str) -> None:
    console.print(f"  [bold yellow]⚠[/bold yellow] {msg}")


def fail(msg: str) -> None:
    console.print(f"  [bold red]✗[/bold red] {msg}")


# ─────────────────────────────────────────────────────────────────────────────

def run_demo():
    console.print(Panel(BANNER.strip(), style="bold cyan"))

    # ─── The secret document ─────────────────────────────────────────────
    section("1 · The Secret Document")
    plaintext = b"""CLASSIFIED: Project Nightingale
Objective : Deploy autonomous satellite constellation.
Launch date: 2025-07-04
Budget     : $4.2B
Encryption : AES-256-GCM + Shamir SSS + Reed-Solomon
"""
    info(f"Document size : {len(plaintext)} bytes")
    info(f"SHA-256       : {hashlib.sha256(plaintext).hexdigest()[:32]}…")
    console.print(f"\n[italic dim]{plaintext.decode()[:200]}[/italic dim]")

    # ─── AES-256-GCM Encryption ──────────────────────────────────────────
    section("2 · AES-256-GCM Encryption")
    cipher = AESCipher()
    ciphertext, nonce = cipher.encrypt(plaintext, aad=b"demo-file-id")
    ok(f"Key (hex)  : {cipher.key.hex()[:32]}…")
    ok(f"Nonce      : {nonce.hex()}")
    ok(f"Ciphertext : {len(ciphertext)} bytes (includes 16-byte GCM tag)")

    # ─── Shamir's Secret Sharing ─────────────────────────────────────────
    section("3 · Shamir's Secret Sharing  (k=3, n=5)")
    shares = split_secret(cipher.key, n=SHAMIR_N, k=SHAMIR_K)
    table = Table(box=box.SIMPLE, header_style="bold magenta")
    table.add_column("Share #", justify="center")
    table.add_column("x",       justify="center")
    table.add_column("y (truncated)", style="dim")
    for i, (x, y) in enumerate(shares):
        table.add_row(str(i + 1), str(x), str(y)[:40] + "…")
    console.print(table)
    info("Any 3 of these 5 shares reconstruct the AES key.")
    info("No individual share reveals anything about the key.")

    # Verify reconstruction from shares 1, 3, 5
    chosen = [shares[0], shares[2], shares[4]]
    recovered_key = reconstruct_secret(chosen, secret_len=32)
    assert recovered_key == cipher.key
    ok(f"Key reconstructed from shares {{1, 3, 5}} → matches original key ✓")

    # Verify reconstruction from shares 2, 3, 4
    chosen2 = [shares[1], shares[2], shares[3]]
    recovered_key2 = reconstruct_secret(chosen2, secret_len=32)
    assert recovered_key2 == cipher.key
    ok(f"Key reconstructed from shares {{2, 3, 4}} → matches original key ✓")

    # ─── Reed-Solomon Erasure Coding ─────────────────────────────────────
    section("4 · Reed-Solomon Erasure Coding  (n=5, k=3)")
    ec = ErasureCoder(n=N, k=K)
    shards, pad_len = ec.encode(ciphertext)
    info(f"Encrypted data  : {len(ciphertext)} bytes")
    info(f"Shard count     : {len(shards)} (3 data + 2 parity)")
    info(f"Shard size      : {len(shards[0])} bytes each")
    info(f"Padding applied : {pad_len} bytes")

    s_table = Table(box=box.SIMPLE, header_style="bold blue")
    s_table.add_column("Shard", justify="center")
    s_table.add_column("Type", justify="center")
    s_table.add_column("Hash (SHA-256)", style="dim")
    for i, s in enumerate(shards):
        kind = "[green]data[/green]" if i < K else "[yellow]parity[/yellow]"
        s_table.add_row(str(i), kind, hashlib.sha256(s).hexdigest()[:32] + "…")
    console.print(s_table)

    # ─── Merkle Tree ─────────────────────────────────────────────────────
    section("5 · Merkle Tree Integrity Verification")
    tree = MerkleTree(shards)
    ok(f"Merkle root: {tree.root_hash[:32]}…")

    # Verify each shard
    all_ok = True
    for i, s in enumerate(shards):
        proof = tree.get_proof(i)
        valid = MerkleTree.verify_proof(s, i, proof, tree.root_hash)
        if valid:
            info(f"Shard {i} proof: {len(proof)} steps → [green]valid[/green]")
        else:
            fail(f"Shard {i} proof: [red]INVALID[/red]")
            all_ok = False
    if all_ok:
        ok("All 5 shard Merkle proofs verified ✓")

    # ─── Fault Tolerance Test ────────────────────────────────────────────
    section("6 · Fault Tolerance — 2 Nodes Offline")
    shards_with_gaps = list(shards)
    shards_with_gaps[1] = None   # node 2 offline
    shards_with_gaps[3] = None   # node 4 offline
    warn(f"Shards 1 and 3 are unavailable (node failures / network partitions)")

    available = sum(1 for s in shards_with_gaps if s is not None)
    info(f"Available shards: {available}/{N}  (need ≥ {K})")

    reconstructed_ct = ec.decode(shards_with_gaps, pad_len, len(ciphertext))
    assert reconstructed_ct == ciphertext
    ok("Ciphertext fully reconstructed from 3 remaining shards ✓")

    # Reconstruct key from any 3 Shamir shares
    recovered_key3 = reconstruct_secret([shares[0], shares[2], shares[4]], secret_len=32)
    recovered_cipher = AESCipher(key=recovered_key3)
    recovered_plain  = recovered_cipher.decrypt(reconstructed_ct, nonce, aad=b"demo-file-id")
    assert recovered_plain == plaintext
    ok("Original document fully recovered ✓")
    ok(f"Recovered SHA-256: {hashlib.sha256(recovered_plain).hexdigest()[:32]}… ✓")

    # ─── Tamper Detection Test ────────────────────────────────────────────
    section("7 · Tamper Detection via Merkle Tree")
    tampered_shards = list(shards)
    original_shard2 = shards[2]
    tampered_shard2 = bytes([b ^ 0xFF for b in shards[2][:10]]) + shards[2][10:]
    tampered_shards[2] = tampered_shard2
    warn("Simulating unauthorized modification to shard 2…")

    proof2 = tree.get_proof(2)
    is_valid = MerkleTree.verify_proof(tampered_shard2, 2, proof2, tree.root_hash)
    if not is_valid:
        ok("Tampered shard detected by Merkle proof verification ✓")
        info("System would reject this shard and use parity to reconstruct")
    else:
        fail("Tamper detection FAILED!")

    # ─── Summary ─────────────────────────────────────────────────────────
    section("Summary")
    console.print(Panel(
        "[bold green]All subsystems working correctly:[/bold green]\n\n"
        "  [green]✓[/green] AES-256-GCM encryption/decryption\n"
        "  [green]✓[/green] Shamir's Secret Sharing (3-of-5 threshold)\n"
        "  [green]✓[/green] Reed-Solomon erasure coding (5 shards, k=3)\n"
        "  [green]✓[/green] Merkle tree integrity verification\n"
        "  [green]✓[/green] Fault tolerance (survive 2 node failures)\n"
        "  [green]✓[/green] Tamper detection (unauthorized modification caught)\n\n"
        "[dim]Start the full system with: docker-compose up -d[/dim]",
        style="green",
        title="✔ Demo Complete",
    ))


if __name__ == "__main__":
    run_demo()
