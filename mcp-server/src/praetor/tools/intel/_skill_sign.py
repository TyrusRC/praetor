"""Skill / KB checksum signing.

Verify SHA-256 of a skill or knowledge file against a manifest on disk.
Manifest path defaults to `.claude/skills/_manifest.sha256` at the project root.
The file is JSON: ``{"<relative/path>": "<sha256-hex>", ...}``.

The manifest is optional. A missing manifest returns ``status="missing"`` so
callers (``get_skill`` / ``get_knowledge``) can flag it without hard-failing.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_manifest(manifest_path: Path) -> dict | None:
    if not manifest_path.exists():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def verify_file_checksum(path: str | Path, manifest_path: str | Path) -> dict:
    """Return the signing status of one file against the manifest.

    Status values:
      - ``ok``        — file hash matches the manifest entry.
      - ``mismatch``  — file exists, manifest entry exists, hashes differ.
      - ``missing``   — manifest absent, or manifest has no entry for this file.
      - ``absent``    — the file to verify does not exist on disk.
      - ``error``     — read or hash failed.
    """
    file_path = Path(path)
    mpath = Path(manifest_path)

    if not file_path.exists():
        return {"status": "absent", "path": str(file_path), "expected": None, "actual": None}

    try:
        actual = _sha256_file(file_path)
    except OSError as exc:
        return {"status": "error", "path": str(file_path), "error": str(exc),
                "expected": None, "actual": None}

    manifest = _load_manifest(mpath)
    if manifest is None:
        return {"status": "missing", "path": str(file_path),
                "expected": None, "actual": actual,
                "reason": "manifest absent or unreadable"}

    # Try several lookup keys so a manifest can use either full or relative paths.
    candidates = [
        str(file_path),
        file_path.name,
    ]
    try:
        candidates.append(str(file_path.resolve()))
    except OSError:
        pass
    try:
        candidates.append(str(file_path.relative_to(mpath.parent)))
    except ValueError:
        pass

    expected = None
    for key in candidates:
        if key in manifest:
            expected = manifest[key]
            break

    if expected is None:
        return {"status": "missing", "path": str(file_path),
                "expected": None, "actual": actual,
                "reason": "file not listed in manifest"}

    if expected.lower() == actual.lower():
        return {"status": "ok", "path": str(file_path),
                "expected": expected, "actual": actual}
    return {"status": "mismatch", "path": str(file_path),
            "expected": expected, "actual": actual}


def build_manifest(skill_dir: str | Path,
                   extensions: tuple[str, ...] = (".md", ".json", ".py")) -> dict:
    """Walk ``skill_dir`` and return a manifest ``{relative_path: sha256}``.

    Only files with an extension in ``extensions`` are hashed. The relative
    path is POSIX-style for cross-platform stability.
    """
    root = Path(skill_dir)
    if not root.exists() or not root.is_dir():
        return {}

    manifest: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if extensions and p.suffix.lower() not in extensions:
            continue
        try:
            rel = p.relative_to(root).as_posix()
            manifest[rel] = _sha256_file(p)
        except (OSError, ValueError):
            continue
    return manifest


def write_manifest(skill_dir: str | Path, manifest_path: str | Path,
                   extensions: tuple[str, ...] = (".md", ".json", ".py")) -> dict:
    """Build a manifest for ``skill_dir`` and write it to ``manifest_path``.

    Returns the manifest written.
    """
    manifest = build_manifest(skill_dir, extensions=extensions)
    mpath = Path(manifest_path)
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return manifest
