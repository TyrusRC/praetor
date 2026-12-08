"""AV / scanner lab helpers -- LOCAL LAB ONLY.

Produces hash-mutated variants of a sample on the operator's own file system
and scans each with a LOCAL AV engine (ClamAV via `clamscan`, Windows Defender
via `MpCmdRun.exe -Scan`). The sample never leaves the lab host.

Both tools refuse to run unless:
  * `operator_confirms_lab=True`
  * the host (resolved via `platform.node()`) is listed in
    `.burp-intel/_lab_hosts.txt`
"""

from __future__ import annotations

import hashlib
import math
import os
import platform
import secrets
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ._common import dry_run_result, lab_ok, log_evasion


MUTATIONS = ("nop_sled", "section_pad", "timestamp", "resource_swap")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _mutate_nop_sled(data: bytes) -> bytes:
    # Append 32 bytes of 0x90 -- harmless for a non-executable file, hash-changing.
    return data + b"\x90" * 32


def _mutate_section_pad(data: bytes) -> bytes:
    return data + secrets.token_bytes(64)


def _mutate_timestamp(data: bytes) -> bytes:
    # Replace 4 random bytes at offset 8 with random timestamp -- shifts PE-style
    # TimeDateStamp when the sample is a PE, and otherwise still mutates the hash.
    if len(data) < 16:
        return data + struct.pack("<I", secrets.randbits(32))
    ts = struct.pack("<I", secrets.randbits(32))
    return data[:8] + ts + data[12:]


def _mutate_resource_swap(data: bytes) -> bytes:
    # Deterministic byte-rotation of the last 128 bytes (or whatever exists).
    tail_len = min(128, len(data))
    head = data[:-tail_len] if tail_len else data
    tail = bytes((b ^ 0xA5) for b in data[-tail_len:]) if tail_len else b""
    return head + tail


_MUTATORS = {
    "nop_sled": _mutate_nop_sled,
    "section_pad": _mutate_section_pad,
    "timestamp": _mutate_timestamp,
    "resource_swap": _mutate_resource_swap,
}


def _entropy(block: bytes) -> float:
    if not block:
        return 0.0
    counts: dict[int, int] = {}
    for b in block:
        counts[b] = counts.get(b, 0) + 1
    total = len(block)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _scan_local(path: Path) -> dict[str, Any]:
    """Run whatever local AV is on PATH. Returns per-engine verdict."""
    out: dict[str, Any] = {}
    if shutil.which("clamscan"):
        try:
            r = subprocess.run(
                ["clamscan", "--no-summary", "--infected", str(path)],
                capture_output=True, text=True, timeout=120, check=False,
            )
            out["clamav"] = {
                "returncode": r.returncode,
                "flagged": r.returncode == 1,
                "stdout": r.stdout[:512],
            }
        except subprocess.TimeoutExpired:
            out["clamav"] = {"returncode": -1, "flagged": None, "stdout": "timeout"}
    if shutil.which("MpCmdRun.exe"):
        try:
            r = subprocess.run(
                ["MpCmdRun.exe", "-Scan", "-ScanType", "3", "-File", str(path)],
                capture_output=True, text=True, timeout=120, check=False,
            )
            out["defender"] = {
                "returncode": r.returncode,
                "flagged": r.returncode != 0,
                "stdout": r.stdout[:512],
            }
        except subprocess.TimeoutExpired:
            out["defender"] = {"returncode": -1, "flagged": None, "stdout": "timeout"}
    if not out:
        out["unavailable"] = "no local AV (clamscan / MpCmdRun.exe) on PATH"
    return out


def register(mcp: FastMCP) -> None:

    @mcp.tool()
    async def av_hash_mutate(
        domain: str,
        file_path: str,
        mutations: list[str] | None = None,
        operator_confirms_lab: bool = False,
        output_dir: str | None = None,
        dry_run: bool = False,
    ) -> dict:
        """Produce hash-mutated variants and scan each with a local AV engine.

        Writes variants under `output_dir` (default: alongside the sample) with
        name `<stem>.<mutation>.<shortsha>.<ext>`. Rejects unknown mutations.
        """
        host = platform.node() or "unknown"
        src = Path(file_path)
        if not src.is_file():
            return {"error": f"file not found: {file_path}"}
        ms = mutations or list(MUTATIONS)
        unknown = [m for m in ms if m not in _MUTATORS]
        if unknown:
            return {"error": f"unknown mutation(s): {unknown}"}
        ok, reason = lab_ok(host, operator_confirms_lab)
        if not ok:
            return {"error": reason}
        out_dir = Path(output_dir) if output_dir else src.parent
        plan = {
            "host": host,
            "source": str(src),
            "mutations": ms,
            "output_dir": str(out_dir),
        }
        if dry_run:
            return dry_run_result("av_hash_mutate", plan)
        data = src.read_bytes()
        out_dir.mkdir(parents=True, exist_ok=True)
        variants: list[dict[str, Any]] = []
        for m in ms:
            mutated = _MUTATORS[m](data)
            h = _sha256(mutated)
            dest = out_dir / f"{src.stem}.{m}.{h[:10]}{src.suffix}"
            dest.write_bytes(mutated)
            scan = _scan_local(dest)
            variants.append({
                "mutation": m, "path": str(dest), "sha256": h,
                "size": len(mutated), "scan": scan,
            })
        op_id = log_evasion(
            domain=domain,
            tool="av_hash_mutate",
            command=f"mutate+scan {src.name} on {host}",
            description=f"{len(variants)} variants",
            target=host,
            tags=["ttp:T1027", "av"],
        )
        return {
            "tool": "av_hash_mutate",
            "host": host,
            "source_sha256": _sha256(data),
            "variants": variants,
            "operator_log_id": op_id,
        }

    @mcp.tool()
    async def av_entropy_profile(
        domain: str,
        file_path: str,
        operator_confirms_lab: bool = False,
        block_size: int = 4096,
        pack_threshold: float = 7.2,
        dry_run: bool = False,
    ) -> dict:
        """Compute per-block entropy of a sample to flag packing.

        A block whose entropy >= `pack_threshold` bits is treated as 'packed-looking'.
        """
        host = platform.node() or "unknown"
        src = Path(file_path)
        if not src.is_file():
            return {"error": f"file not found: {file_path}"}
        ok, reason = lab_ok(host, operator_confirms_lab)
        if not ok:
            return {"error": reason}
        plan = {"host": host, "file": str(src), "block_size": block_size,
                "pack_threshold": pack_threshold}
        if dry_run:
            return dry_run_result("av_entropy_profile", plan)
        data = src.read_bytes()
        blocks: list[dict[str, Any]] = []
        packed_blocks = 0
        for i in range(0, len(data), block_size):
            e = _entropy(data[i:i + block_size])
            packed = e >= pack_threshold
            blocks.append({"offset": i, "entropy": round(e, 3), "packed": packed})
            if packed:
                packed_blocks += 1
        op_id = log_evasion(
            domain=domain,
            tool="av_entropy_profile",
            command=f"entropy {src.name}",
            description=f"{packed_blocks}/{len(blocks)} blocks >= {pack_threshold}",
            target=host,
            tags=["ttp:T1027.002", "av"],
        )
        return {
            "tool": "av_entropy_profile",
            "host": host,
            "file": str(src),
            "size": len(data),
            "blocks": blocks,
            "packed_blocks": packed_blocks,
            "operator_log_id": op_id,
        }
