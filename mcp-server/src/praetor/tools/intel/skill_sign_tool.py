"""MCP tool wrappers for skill / KB checksum signing.

Exposes two tools:
  - ``verify_skill_integrity(skill_name)`` — hash a skill file and compare it
    to the manifest; return the per-file status.
  - ``rebuild_skill_manifest()`` — walk the skill directory and write a new
    manifest to ``.claude/skills/_manifest.sha256``.
"""

from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import FastMCP

from ._skill_sign import build_manifest, verify_file_checksum, write_manifest


def _project_root() -> Path:
    # tools/intel/skill_sign_tool.py -> praetor/ -> src/ -> mcp-server/ -> repo root.
    return Path(__file__).resolve().parents[5]


def _skills_dir() -> Path:
    return _project_root() / ".claude" / "skills"


def _manifest_path() -> Path:
    return _skills_dir() / "_manifest.sha256"


def _resolve_skill_path(skill_name: str) -> Path | None:
    name = skill_name.strip()
    if not name:
        return None
    sdir = _skills_dir()
    # Accept bare name, name.md, or a subpath.
    candidates = [
        sdir / name,
        sdir / f"{name}.md",
        sdir / f"{name}.json",
    ]
    for c in candidates:
        if c.exists() and c.is_file():
            return c
    return None


def register(mcp: FastMCP):

    @mcp.tool()
    async def verify_skill_integrity(skill_name: str) -> dict:
        """Verify a skill or KB file against the manifest.

        Returns ``{status, path, expected, actual}``. ``status`` is one of
        ``ok`` / ``mismatch`` / ``missing`` / ``absent`` / ``error``. A
        ``mismatch`` result MUST be surfaced to the operator — the file has
        drifted from the signed version. ``missing`` means the manifest is
        not present or does not list this file, which is non-fatal.

        Args:
            skill_name: Skill filename (with or without extension) or a path
                relative to ``.claude/skills/``.
        """
        path = _resolve_skill_path(skill_name)
        if path is None:
            return {"status": "absent", "path": skill_name,
                    "expected": None, "actual": None,
                    "reason": "skill not found under .claude/skills/"}
        return verify_file_checksum(path, _manifest_path())

    @mcp.tool()
    async def rebuild_skill_manifest() -> dict:
        """Rebuild the skill manifest and write it to disk.

        Walks ``.claude/skills/`` and writes SHA-256 digests to
        ``.claude/skills/_manifest.sha256``. Returns a summary
        ``{manifest_path, entry_count, entries}``.
        """
        sdir = _skills_dir()
        if not sdir.exists():
            return {"error": f"skills dir missing: {sdir}"}
        mpath = _manifest_path()
        manifest = write_manifest(sdir, mpath)
        return {
            "manifest_path": str(mpath),
            "entry_count": len(manifest),
            "entries": manifest,
        }

    # Also export the raw helpers for unit tests.
    verify_skill_integrity._build_manifest = build_manifest  # type: ignore[attr-defined]
    verify_skill_integrity._verify = verify_file_checksum  # type: ignore[attr-defined]
