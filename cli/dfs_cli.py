#!/usr/bin/env python3
"""
Secure DFS – Command-Line Interface.

Usage
-----
    python cli/dfs_cli.py upload  path/to/file.txt
    python cli/dfs_cli.py download <file_id> [--out path/]
    python cli/dfs_cli.py verify   <file_id>
    python cli/dfs_cli.py list
    python cli/dfs_cli.py delete   <file_id>
    python cli/dfs_cli.py nodes
    python cli/dfs_cli.py anomalies

Options
-------
    --api-url  Base URL of the API server (default: http://localhost:5000)
"""
import json
import os
import sys
from pathlib import Path

import click
import requests
from rich.console import Console
from rich.table   import Table
from rich         import box
from rich.panel   import Panel
from rich.text    import Text

API_URL_ENV  = os.getenv("DFS_API_URL", "http://localhost:5000")
console      = Console()

BANNER = """
 ┌─────────────────────────────────────────────┐
 │   Secure Distributed File Storage  v1.0     │
 │   AES-256 · Shamir SSS · RS Codes · Merkle  │
 └─────────────────────────────────────────────┘
"""


# ─── Main group ──────────────────────────────────────────────────────────────

@click.group()
@click.option("--api-url", default=API_URL_ENV, show_default=True,
              envvar="DFS_API_URL", help="API server base URL")
@click.pass_context
def cli(ctx: click.Context, api_url: str):
    """Secure Distributed File Storage CLI."""
    ctx.ensure_object(dict)
    ctx.obj["api_url"] = api_url.rstrip("/")


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _get(ctx, path: str, **kwargs) -> requests.Response:
    return requests.get(f"{ctx.obj['api_url']}{path}", **kwargs)


def _post(ctx, path: str, **kwargs) -> requests.Response:
    return requests.post(f"{ctx.obj['api_url']}{path}", **kwargs)


def _delete(ctx, path: str, **kwargs) -> requests.Response:
    return requests.delete(f"{ctx.obj['api_url']}{path}", **kwargs)


def _abort(msg: str) -> None:
    console.print(f"[bold red]✗ {msg}[/bold red]")
    sys.exit(1)


def _ok(msg: str) -> None:
    console.print(f"[bold green]✓ {msg}[/bold green]")


# ─── UPLOAD ──────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("filepath", type=click.Path(exists=True))
@click.pass_context
def upload(ctx, filepath: str):
    """Encrypt and distribute a file across storage nodes."""
    path = Path(filepath)
    console.print(Panel(BANNER.strip(), style="cyan"))
    console.print(f"[cyan]Uploading:[/cyan] [bold]{path.name}[/bold] ({path.stat().st_size:,} bytes)")

    with open(path, "rb") as f:
        data = f.read()

    with console.status("[bold cyan]Encrypting & distributing…"):
        try:
            r = _post(ctx, "/api/upload",
                      files={"file": (path.name, data, "application/octet-stream")},
                      timeout=60)
        except requests.ConnectionError:
            _abort(f"Cannot reach API server at {ctx.obj['api_url']}")

    if r.status_code != 200:
        _abort(f"Upload failed: {r.text}")

    body = r.json()
    _ok(f"Upload complete!")
    console.print_json(json.dumps({
        "file_id":  body["file_id"],
        "filename": body["filename"],
        "size":     f"{body['size']:,} bytes",
    }))
    console.print(f"\n[dim]Save your file_id: [bold]{body['file_id']}[/bold][/dim]")


# ─── DOWNLOAD ────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("file_id")
@click.option("--out", "-o", default=".", show_default=True,
              help="Output directory")
@click.pass_context
def download(ctx, file_id: str, out: str):
    """Download and decrypt a file by its ID."""
    out_dir = Path(out)
    out_dir.mkdir(parents=True, exist_ok=True)

    with console.status(f"[bold cyan]Reconstructing {file_id[:8]}……"):
        try:
            r = _get(ctx, f"/api/download/{file_id}", timeout=60)
        except requests.ConnectionError:
            _abort(f"Cannot reach API server at {ctx.obj['api_url']}")

    if r.status_code == 404:
        _abort("File not found")
    if r.status_code != 200:
        _abort(f"Download failed: {r.text}")

    # Determine filename from Content-Disposition header
    cd  = r.headers.get("Content-Disposition", "")
    fname = "download"
    if "filename=" in cd:
        fname = cd.split("filename=")[-1].strip('"')

    out_path = out_dir / fname
    out_path.write_bytes(r.content)
    _ok(f"Saved → {out_path}  ({len(r.content):,} bytes)")


# ─── VERIFY ──────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("file_id")
@click.pass_context
def verify(ctx, file_id: str):
    """Verify Merkle-tree integrity of all shards."""
    with console.status("[bold cyan]Verifying shards…"):
        try:
            r = _get(ctx, f"/api/verify/{file_id}", timeout=30)
        except requests.ConnectionError:
            _abort(f"Cannot reach API server")

    if r.status_code == 404:
        _abort("File not found")

    report = r.json()
    overall = report.get("ok", False)

    console.print(f"\n[bold]Merkle Root:[/bold] {report.get('merkle_root', '')[:32]}…")

    table = Table(box=box.ROUNDED, show_header=True, header_style="bold magenta")
    table.add_column("Node", justify="center")
    table.add_column("Shard", justify="center")
    table.add_column("Status", justify="center")

    for node_id, info in report.get("nodes", {}).items():
        status = "[green]✓ OK[/green]" if info.get("valid") else "[red]✗ FAIL[/red]"
        table.add_row(str(node_id), str(info.get("shard_index", "?")), status)

    console.print(table)
    if overall:
        _ok("All shards verified – file is intact")
    else:
        console.print("[bold red]✗ INTEGRITY VIOLATION DETECTED[/bold red]")


# ─── LIST ─────────────────────────────────────────────────────────────────────

@cli.command(name="list")
@click.pass_context
def list_files(ctx):
    """List all stored files."""
    try:
        r = _get(ctx, "/api/files", timeout=15)
    except requests.ConnectionError:
        _abort(f"Cannot reach API server")

    body  = r.json()
    files = body.get("files", [])

    if not files:
        console.print("[dim]No files stored.[/dim]")
        return

    table = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold cyan")
    table.add_column("File ID",   style="dim")
    table.add_column("Filename",  style="bold")
    table.add_column("Size",      justify="right")
    table.add_column("Shards",    justify="center")
    table.add_column("Uploaded",  style="dim")

    for f in files:
        size  = f.get("original_size", 0)
        size_str = (f"{size:,} B" if size < 1024
                    else (f"{size/1024:.1f} KB" if size < 1024**2
                          else f"{size/1024**2:.1f} MB"))
        table.add_row(
            f["file_id"][:12] + "…",
            f.get("filename", "?"),
            size_str,
            f"{f.get('shards_stored','?')}/{f.get('n','?')}",
            f.get("upload_ts", "")[:19].replace("T", " "),
        )

    console.print(table)
    console.print(f"\n[dim]{len(files)} file(s) stored[/dim]")


# ─── DELETE ──────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("file_id")
@click.option("--yes", "-y", is_flag=True, help="Skip confirmation")
@click.pass_context
def delete(ctx, file_id: str, yes: bool):
    """Delete a file from all nodes."""
    if not yes:
        click.confirm(f"Delete {file_id[:12]}…?", abort=True)
    try:
        r = _delete(ctx, f"/api/files/{file_id}", timeout=15)
    except requests.ConnectionError:
        _abort(f"Cannot reach API server")
    if r.status_code == 404:
        _abort("File not found")
    if r.status_code != 200:
        _abort(f"Delete failed: {r.text}")
    _ok(f"Deleted {file_id}")


# ─── NODES ───────────────────────────────────────────────────────────────────

@cli.command()
@click.pass_context
def nodes(ctx):
    """Show storage node health status."""
    try:
        r = _get(ctx, "/api/nodes/status", timeout=15)
    except requests.ConnectionError:
        _abort(f"Cannot reach API server")

    table = Table(box=box.ROUNDED, header_style="bold blue")
    table.add_column("Node ID", justify="center")
    table.add_column("URL")
    table.add_column("Status", justify="center")

    for nd in r.json().get("nodes", []):
        status = "[green]● Online[/green]" if nd["online"] else "[red]○ Offline[/red]"
        table.add_row(str(nd["node_id"]), nd["url"], status)

    console.print(table)


# ─── ANOMALIES ───────────────────────────────────────────────────────────────

@cli.command()
@click.option("--limit", "-n", default=20, show_default=True)
@click.pass_context
def anomalies(ctx, limit: int):
    """Show recent anomaly detections."""
    try:
        r = _get(ctx, f"/api/anomalies?limit={limit}", timeout=15)
    except requests.ConnectionError:
        _abort(f"Cannot reach API server")

    body   = r.json()
    items  = body.get("anomalies", [])
    s_info = body.get("stats", {})

    if not items:
        _ok("No anomalies detected")
        return

    SEV_STYLE = {"HIGH": "bold red", "MEDIUM": "yellow", "LOW": "dim"}
    table = Table(box=box.SIMPLE_HEAD, header_style="bold red")
    table.add_column("Time")
    table.add_column("Type")
    table.add_column("IP")
    table.add_column("Detail")
    table.add_column("Sev", justify="center")

    for a in items:
        sev   = a.get("severity", "LOW")
        style = SEV_STYLE.get(sev, "")
        table.add_row(
            a["ts"][:19].replace("T", " "),
            f"[{style}]{a['anomaly_type']}[/{style}]",
            a.get("client_ip", "?"),
            a.get("detail", "")[:60],
            f"[{style}]{sev}[/{style}]",
        )

    console.print(table)
    console.print(f"\n[dim]Total anomalies: {s_info.get('total_anomalies', 0)}[/dim]")


# ─── STATS ────────────────────────────────────────────────────────────────────

@cli.command()
@click.pass_context
def stats(ctx):
    """Display system statistics."""
    try:
        r = _get(ctx, "/api/stats", timeout=10)
    except requests.ConnectionError:
        _abort(f"Cannot reach API server")

    d = r.json()
    total_mb = d.get("total_bytes", 0) / 1024 / 1024
    console.print(Panel(
        f"[bold]Files:[/bold]       {d.get('files_stored', 0)}\n"
        f"[bold]Total Data:[/bold]  {total_mb:.2f} MB\n"
        f"[bold]Nodes:[/bold]       {d.get('nodes_online', 0)}/{d.get('nodes_total', 0)} online\n"
        f"[bold]RS params:[/bold]   n={d['erasure_params']['n']}, k={d['erasure_params']['k']}\n"
        f"[bold]Shamir:[/bold]      n={d['shamir_params']['n']}, k={d['shamir_params']['k']}\n"
        f"[bold]Anomalies:[/bold]   {d.get('anomaly_count', 0)}",
        title="System Stats",
        style="cyan",
    ))


# ─── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    cli(obj={})
