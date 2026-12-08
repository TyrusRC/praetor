"""Shared tesseract CLI primitives.

Three tools shell out to the same `tesseract` binary — plain-text mode for
screenshot OCR, TSV mode for redaction box generation and mobile locate.
Each used to carry its own `_tesseract_available` check and subprocess
wrapper, with slightly different return shapes on failure (`""`, `None`,
`[]`). This module centralises the spawn + parse; callers post-process
TSV rows into whatever shape they need.

Everything here is pure Python (stdlib only — no pytesseract / Pillow).
Call from an async path via `asyncio.to_thread(...)` — `subprocess.run`
blocks.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


def available() -> bool:
    """True when the tesseract binary resolves on PATH."""
    return shutil.which("tesseract") is not None


def run_text(path: str | Path) -> str | None:
    """Plain-text OCR. Returns:
    None when the binary cannot be spawned (not on PATH / crashed);
    an empty string when tesseract ran cleanly but the image has no text;
    the stripped text otherwise.

    Never raises.
    """
    if not available():
        return None
    try:
        proc = subprocess.run(
            ["tesseract", str(path), "stdout", "--psm", "11"],
            capture_output=True, text=True, timeout=90,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.strip()


def run_tsv_rows(path: str | Path) -> list[dict] | None:
    """TSV-mode OCR → list of raw row dicts, one per word.

    Each row carries every TSV column the callers care about:
    `{level, left, top, width, height, conf, text, line_id}`
    (level 5 = word-level; lower levels = page/block/paragraph headers).

    Returns:
        None when the tesseract binary cannot be spawned (unavailable /
        OSError / timeout), so the caller can distinguish "install
        tesseract" from "image has no text";
        [] when tesseract ran cleanly but produced no parseable word rows.
    """
    if not available():
        return None
    try:
        proc = subprocess.run(
            ["tesseract", str(path), "stdout", "--psm", "11", "tsv"],
            capture_output=True, text=True, timeout=90,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out: list[dict] = []
    for line in proc.stdout.splitlines()[1:]:  # skip header row
        f = line.split("\t")
        if len(f) < 12:
            continue
        try:
            level = int(f[0])
            left, top, width, height = int(f[6]), int(f[7]), int(f[8]), int(f[9])
            conf = float(f[10])
        except ValueError:
            continue
        text = f[11]
        out.append({
            "level": level,
            "left": left,
            "top": top,
            "width": width,
            "height": height,
            "conf": conf,
            "text": text,
            "line_id": f"{f[2]}-{f[3]}-{f[4]}",
        })
    return out
