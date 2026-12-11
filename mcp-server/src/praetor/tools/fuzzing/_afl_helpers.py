"""AFL++ helpers: process spawning, format detection, seed materialisation,
crash collection, server-side confirm bridge. Imported by `afl.py::register`.

Split from `afl.py` so the register() body reads top-down without 250 lines
of helpers in front of it. No FastMCP coupling, no tool registration, no
loot persistence — the register body still owns those.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path

from praetor.tools.recon._common import _check_tool, _run_cmd
from . import _seeds


# afl-tmin can time out on a slow harness; keep per-crash minimize bounded.
_TMIN_TIMEOUT = 60
_TRIAGE_RUN_TIMEOUT = 30
_SAMPLE_CAP = 25          # paths returned in a response (rest are on disk/loot)
_LOOT_CAP = 100           # crash files copied into the loot store per run
_EXCERPT_MAX = 1500       # sanitizer excerpt length stored per unique crash

# afl-fuzz / afl-cmin / afl-tmin env that keeps them non-interactive and from
# hard-aborting on WSL/CI hosts (no free CPU-governor / affinity / core files).
_AFL_RUN_ENV = {
    "AFL_NO_UI": "1", "AFL_SKIP_CPUFREQ": "1", "AFL_NO_AFFINITY": "1",
    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1", "AFL_FAST_CAL": "1",
}

_CPP_EXT = (".cc", ".cpp", ".cxx", ".c++", ".cp")
# base compiler -> its C++ driver (used when the source is C++).
_CXX_DRIVER = {
    "afl-clang-fast": "afl-clang-fast++",
    "afl-cc": "afl-c++",
    "afl-gcc": "afl-g++",
}


# ── subprocess helper: reuse _run_cmd but inject AFL/sanitizer env ────────────
# _run_cmd() has no env parameter (it builds its own from os.environ). AFL reads
# its knobs (AFL_USE_ASAN, AFL_LLVM_CMPLOG, AFL_NO_UI, ...) only from the process
# env, so we patch os.environ around the call and restore it.
# NOTE (known ceiling): a global-env patch is not concurrency-safe. The fuzz lane
# is 1-per-host (AGENTS.md fuzz-agent), so AFL calls don't overlap; if that ever
# changes, give this its own env-passing subprocess call instead.
async def _run_afl(cmd: list[str], timeout: int,
                   env: dict[str, str] | None = None) -> tuple[str, str, int]:
    saved: dict[str, str] = {}
    added: list[str] = []
    if env:
        for k, v in env.items():
            if k in os.environ:
                saved[k] = os.environ[k]
            else:
                added.append(k)
            os.environ[k] = str(v)
    try:
        return await _run_cmd(cmd, timeout=timeout, bypass_proxy=True)
    finally:
        for k, v in saved.items():
            os.environ[k] = v
        for k in added:
            os.environ.pop(k, None)


def _tail(text: str, n: int = 1500) -> str:
    return (text or "")[-n:].strip()


def _sanitizer_env_flags(sanitizer: str) -> dict[str, str]:
    """Map an 'asan+ubsan'-style spec to AFL_USE_* build env vars."""
    s = (sanitizer or "").lower()
    env = {"AFL_QUIET": "1"}
    if "asan" in s or "address" in s:
        env["AFL_USE_ASAN"] = "1"
    if "ubsan" in s or "undefined" in s:
        env["AFL_USE_UBSAN"] = "1"
    if "msan" in s or "memory" in s:
        env["AFL_USE_MSAN"] = "1"
    if "cfisan" in s or "cfi" in s:
        env["AFL_USE_CFISAN"] = "1"
    if "tsan" in s or "thread" in s:
        env["AFL_USE_TSAN"] = "1"
    return env


def _pick_compiler(is_cpp: bool) -> str:
    """First available AFL compiler (afl-clang-fast > afl-cc > afl-gcc), C++ aware."""
    for base in ("afl-clang-fast", "afl-cc", "afl-gcc"):
        if _check_tool(base):
            if is_cpp:
                cxx = _CXX_DRIVER[base]
                return cxx if _check_tool(cxx) else base
            return base
    return ""


# ── AFL dictionary + seed materialisation (from _seeds) ──────────────────────
def _write_afl_dict(fmt: str, path: Path) -> bool:
    """Write an AFL dictionary from the _seeds format dictionary. False if none."""
    toks = _seeds._DICTS.get((fmt or "").lower())
    if not toks:
        return False
    lines = []
    for i, tok in enumerate(toks):
        esc = "".join(f"\\x{b:02x}" for b in tok)  # every byte escaped => always valid
        lines.append(f'{fmt}_{i}="{esc}"')
    try:
        path.write_text("\n".join(lines) + "\n")
    except Exception:
        return False
    return True


def _materialize_seeds(fmt: str, seed_root: Path) -> str:
    """Write one built-in valid seed for `fmt` into a fresh dir. Returns the dir."""
    seed_root.mkdir(parents=True, exist_ok=True)
    key = (fmt or "png").lower()
    try:
        data = _seeds.seed_for(key)
    except ValueError:
        data = _seeds.seed_for("png")
        key = "png"
    ext = {"jpeg": "jpg"}.get(key, key)
    (seed_root / f"seed0.{ext}").write_bytes(data)
    return str(seed_root)


def _collect_crashes(out_dir: Path) -> tuple[list[Path], list[Path]]:
    """(crashes, hangs) from an afl-fuzz output dir (single-instance 'default')."""
    for base in (out_dir / "default", out_dir):
        cdir, hdir = base / "crashes", base / "hangs"
        crashes = ([p for p in sorted(cdir.iterdir())
                    if p.is_file() and p.name != "README.txt"]
                   if cdir.is_dir() else [])
        hangs = ([p for p in sorted(hdir.iterdir())
                  if p.is_file() and p.name != "README.txt"]
                 if hdir.is_dir() else [])
        if crashes or hangs or cdir.is_dir():
            return crashes, hangs
    return [], []




# ── crash -> upload bridge (reuses upload.py's upload-through-Burp core) ──────
async def _server_side_confirm(upload_endpoint: str, unique: list[dict],
                               parameter: str = "file") -> dict:
    """Upload each unique crashing input to the server parser and classify vs a
    clean baseline. Reuses upload.py's `_upload` + `_classify` cores (Burp),
    returning citable proxy_history_index anomalies — the web-lane confirm."""
    from urllib.parse import urlsplit
    from .upload import _upload, _classify, _default_ct, _default_name, _MAX_SEED_BYTES

    parts = urlsplit(upload_endpoint if "://" in upload_endpoint
                     else "https://" + upload_endpoint)
    host = parts.hostname
    if not host:
        return {"error": f"could not parse host from upload_endpoint: {upload_endpoint!r}"}
    https = parts.scheme != "http"
    port = parts.port or (443 if https else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    # Format + clean baseline from the first crashing input's magic bytes.
    try:
        first = Path(unique[0]["input"]).read_bytes()
    except Exception as e:
        return {"error": f"could not read crash input for baseline: {e}"}
    fmt = _seeds.detect_fmt(first) or "png"
    ct, name = _default_ct(fmt), _default_name(fmt)

    base = await _upload(host, port, https, path, parameter, name, ct, _seeds.seed_for(fmt))
    if "error" in base:
        return {"error": f"baseline (clean) upload failed — cannot confirm: {base['error']}"}
    baseline = {"status": base["status"], "length": base["length"],
                "elapsed_ms": base["elapsed_ms"], "body": base["body"]}

    confirms = []
    for rec in unique:
        try:
            data = Path(rec["input"]).read_bytes()
        except Exception:
            continue
        if not data or len(data) > _MAX_SEED_BYTES:
            continue
        r = await _upload(host, port, https, path, parameter, name, ct, data)
        if "error" in r:
            continue
        cls, marker = _classify(baseline, r, 10000)
        confirms.append({
            "input": rec["input"],
            "triage_class": rec["class"],
            "server_class": cls or "none",
            "proxy_history_index": r["index"],
            "status": r["status"],
            "marker": marker,
        })
    return {
        "endpoint": upload_endpoint,
        "fmt": fmt,
        "baseline": {"status": baseline["status"], "length": baseline["length"],
                     "elapsed_ms": baseline["elapsed_ms"]},
        "confirms": confirms,
        "anomaly_count": sum(1 for c in confirms if c["server_class"] != "none"),
    }


