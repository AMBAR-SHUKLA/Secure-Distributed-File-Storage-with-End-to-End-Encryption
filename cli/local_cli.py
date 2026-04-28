#!/usr/bin/env python3
"""
Secure DFS – Standalone Local CLI.

Works WITHOUT running any servers or Docker.
All crypto, sharding, and storage happen in-process.

Usage
-----
    python cli/local_cli.py upload   <file>
    python cli/local_cli.py download <file_id> [--out DIR]
    python cli/local_cli.py verify   <file_id>
    python cli/local_cli.py list
    python cli/local_cli.py delete   <file_id>
    python cli/local_cli.py nodes
    python cli/local_cli.py stress   [--files N] [--size KB]
"""
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import click
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich         import box

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.core.local_dfs_manager import LocalDFSManager

console = Console()

# ── Defaults ──────────────────────────────────────────────────────────────────
DEFAULT_STORAGE  = str(Path(__file__).parent.parent / "data"     / "shards")
DEFAULT_METADATA = str(Path(__file__).parent.parent / "metadata" / "files.json")

BANNER = """[bold cyan]
 ╔══════════════════════════════════════════════════════╗
 ║   Secure Distributed File Storage  –  Local Mode    ║
 ║   AES-256-GCM · Shamir SSS · RS Codes · Merkle      ║
 ╚══════════════════════════════════════════════════════╝[/bold cyan]"""


def _mgr(n=5, k=3) -> LocalDFSManager:
    return LocalDFSManager(
        storage_root  = DEFAULT_STORAGE,
        metadata_file = DEFAULT_METADATA,
        n=n, k=k,
    )


def _ok(msg):  console.print(f"  [bold green]✓[/bold green] {msg}")
def _info(msg): console.print(f"  [dim]→[/dim] {msg}")
def _warn(msg): console.print(f"  [bold yellow]⚠[/bold yellow] {msg}")
def _err(msg):  console.print(f"  [bold red]✗[/bold red] {msg}"); sys.exit(1)


# ─── CLI Group ────────────────────────────────────────────────────────────────

@click.group()
def cli():
    """Secure DFS – local mode (no server required)."""
    pass


# ── UPLOAD ────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("filepath", type=click.Path(exists=True))
@click.option("--n", "n_shards", default=5, show_default=True, help="Total shards")
@click.option("--k", "k_min",    default=3, show_default=True, help="Min shards to recover")
def upload(filepath: str, n_shards: int, k_min: int):
    """Encrypt and shard a file across local storage nodes."""
    console.print(BANNER)
    path = Path(filepath)
    data = path.read_bytes()

    console.print(f"\n[cyan]File:[/cyan]  [bold]{path.name}[/bold]")
    console.print(f"[cyan]Size:[/cyan]  {len(data):,} bytes")
    console.print(f"[cyan]Mode:[/cyan]  RS({n_shards},{k_min}) · Shamir({n_shards},{k_min})\n")

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  TimeElapsedColumn(), console=console) as prog:
        t = prog.add_task("Encrypting & distributing…", total=None)
        mgr = _mgr(n_shards, k_min)
        try:
            file_id = mgr.upload(data, path.name)
        except Exception as e:
            _err(str(e))

    _ok(f"Upload complete!")
    console.print()
    console.print_json(json.dumps({
        "file_id":  file_id,
        "filename": path.name,
        "size_bytes": len(data),
        "shards": f"{n_shards} (recover from any {k_min})",
    }))
    console.print(f"\n[dim]Save your file_id → [bold yellow]{file_id}[/bold yellow][/dim]")


# ── DOWNLOAD ─────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("file_id")
@click.option("--out", "-o", default=".", help="Output directory")
def download(file_id: str, out: str):
    """Reconstruct and decrypt a file."""
    out_dir = Path(out)
    out_dir.mkdir(parents=True, exist_ok=True)

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  TimeElapsedColumn(), console=console) as prog:
        prog.add_task(f"Reconstructing {file_id[:12]}…", total=None)
        mgr = _mgr()
        try:
            data, filename = mgr.download(file_id)
        except KeyError:
            _err("File not found in metadata store")
        except Exception as e:
            _err(str(e))

    dest = out_dir / filename
    dest.write_bytes(data)
    _ok(f"Saved → [bold]{dest}[/bold]  ({len(data):,} bytes)")
    _info(f"SHA-256: {hashlib.sha256(data).hexdigest()}")


# ── VERIFY ────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("file_id")
def verify(file_id: str):
    """Verify Merkle-tree integrity of all shards."""
    mgr = _mgr()
    try:
        report = mgr.verify(file_id)
    except KeyError:
        _err("File not found")

    console.print(f"\n[bold]Merkle Root:[/bold] {report['merkle_root'][:40]}…\n")

    table = Table(box=box.ROUNDED, header_style="bold magenta", show_header=True)
    table.add_column("Node", justify="center")
    table.add_column("Shard", justify="center")
    table.add_column("Reachable", justify="center")
    table.add_column("Valid", justify="center")

    for node_id, info in report["nodes"].items():
        reach  = "[green]Yes[/green]" if info["reachable"] else "[red]No[/red]"
        valid  = "[green]✓ OK[/green]" if info["valid"]    else "[red]✗ FAIL[/red]"
        table.add_row(str(node_id), str(info["shard_index"]), reach, valid)

    console.print(table)
    if report["ok"]:
        _ok("All shards pass Merkle verification – file is intact")
    else:
        console.print("\n[bold red]✗ INTEGRITY VIOLATION DETECTED on one or more shards![/bold red]")


# ── LIST ──────────────────────────────────────────────────────────────────────

@cli.command(name="list")
def list_files():
    """List all stored files."""
    mgr   = _mgr()
    files = mgr.list_files()

    if not files:
        console.print("[dim]No files stored yet.[/dim]")
        return

    table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan")
    table.add_column("File ID",  style="dim")
    table.add_column("Filename", style="bold")
    table.add_column("Size",     justify="right")
    table.add_column("Shards",   justify="center")
    table.add_column("Uploaded", style="dim")

    for f in sorted(files, key=lambda x: x.get("upload_ts", ""), reverse=True):
        sz = f.get("original_size", 0)
        sz_str = (f"{sz} B" if sz < 1024
                  else (f"{sz/1024:.1f} KB" if sz < 1024**2 else f"{sz/1024**2:.2f} MB"))
        table.add_row(
            f["file_id"][:12] + "…",
            f.get("filename", "?"),
            sz_str,
            f"{f.get('shards_stored','?')}/{f.get('n','?')}",
            f.get("upload_ts","")[:19].replace("T", " "),
        )

    console.print(table)
    console.print(f"\n[dim]{len(files)} file(s) stored[/dim]")


# ── DELETE ────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("file_id")
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation prompt")
def delete(file_id: str, yes: bool):
    """Delete a file from all local nodes."""
    if not yes:
        click.confirm(f"Delete {file_id[:12]}…?", abort=True)
    mgr = _mgr()
    try:
        results = mgr.delete(file_id)
        _ok(f"Deleted from {sum(results.values())}/{len(results)} nodes")
    except KeyError:
        _err("File not found")


# ── NODES ─────────────────────────────────────────────────────────────────────

@cli.command()
def nodes():
    """Show local node storage status."""
    mgr = _mgr()
    statuses = mgr.node_status()

    table = Table(box=box.ROUNDED, header_style="bold blue")
    table.add_column("Node ID", justify="center")
    table.add_column("Storage Path")
    table.add_column("Shards", justify="center")
    table.add_column("Status", justify="center")

    for s in statuses:
        table.add_row(
            str(s["node_id"]),
            s["storage"],
            str(s["shards"]),
            "[green]● Online[/green]" if s["online"] else "[red]○ Offline[/red]",
        )
    console.print(table)


# ── STRESS TEST ───────────────────────────────────────────────────────────────

@cli.command()
@click.option("--files", default=5,   show_default=True, help="Number of files to upload")
@click.option("--size",  default=64,  show_default=True, help="File size in KB")
@click.option("--n",     default=5,   show_default=True, help="Total shards")
@click.option("--k",     default=3,   show_default=True, help="Min shards")
def stress(files: int, size: int, n: int, k: int):
    """
    Stress-test: upload N random files, download each, verify hash.
    Simulates node failures on every other file.
    """
    import secrets as _sec
    console.print(Panel(
        f"[bold]Stress Test[/bold]\n\n"
        f"Files : {files}  ×  {size} KB\n"
        f"RS    : n={n}, k={k}\n"
        f"Mode  : alternating 2-node failure simulation",
        style="cyan",
    ))

    mgr    = _mgr(n, k)
    passed = 0
    failed = 0
    times_up: list[float] = []
    times_dn: list[float] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[cyan]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as prog:
        task = prog.add_task("Running…", total=files)

        for i in range(files):
            data      = _sec.token_bytes(size * 1024)
            orig_hash = hashlib.sha256(data).hexdigest()
            fname     = f"stress_{i:04d}.bin"

            # Upload
            t0 = time.perf_counter()
            try:
                fid = mgr.upload(data, fname)
            except Exception as e:
                console.print(f"  [red]Upload {i} failed: {e}[/red]")
                failed += 1
                prog.advance(task)
                continue
            times_up.append(time.perf_counter() - t0)

            # Simulate node failures by temporarily renaming shard dirs
            # (every other file loses 2 nodes)
            deleted_backups: list[tuple[Path, bytes]] = []
            if i % 2 == 1:
                storage_root = Path(DEFAULT_STORAGE)
                for drop_node in [1, 3]:   # node IDs to "fail"
                    shard_dir = storage_root / f"node{drop_node}" / fid
                    shard_bin = shard_dir / "shard.bin"
                    if shard_bin.exists():
                        bak = shard_bin.read_bytes()
                        shard_bin.unlink()
                        deleted_backups.append((shard_bin, bak))

            # Download
            t0 = time.perf_counter()
            try:
                recovered, _ = mgr.download(fid)
                times_dn.append(time.perf_counter() - t0)
            except Exception as e:
                console.print(f"  [red]Download {i} failed: {e}[/red]")
                failed += 1
                prog.advance(task)
                continue
            finally:
                # Restore any deleted shards
                for path, content in deleted_backups:
                    path.write_bytes(content)

            # Verify hash
            if hashlib.sha256(recovered).hexdigest() == orig_hash:
                passed += 1
            else:
                console.print(f"  [red]Hash mismatch for file {i}![/red]")
                failed += 1

            prog.advance(task)

    # Report
    total = passed + failed
    avg_up = sum(times_up) / len(times_up) if times_up else 0
    avg_dn = sum(times_dn) / len(times_dn) if times_dn else 0

    console.print(Panel(
        f"[bold green]Passed:[/bold green] {passed}/{total}\n"
        f"[bold red]Failed:[/bold red] {failed}/{total}\n\n"
        f"Avg upload time  : {avg_up*1000:.1f} ms\n"
        f"Avg download time: {avg_dn*1000:.1f} ms\n"
        f"Throughput (up)  : {(size/avg_up if avg_up else 0):.1f} KB/s",
        title="Stress Test Results",
        style="green" if failed == 0 else "yellow",
    ))


# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    cli()
