"""Safe project discovery: bounded, symlink-aware, binary-aware file reading."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "dist", "build", "__pycache__", ".venv", "venv",
    "vendor", ".next", ".nuxt", "coverage", ".tox", ".mypy_cache", ".pytest_cache",
    "target", "out", ".idea", ".vscode",
}
TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".html", ".htm",
    ".css", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".md", ".txt",
    ".sh", ".php", ".rb", ".go", ".java", ".cs", ".env", ".example", ".sample",
}
TEXT_NAMES = {".env", ".gitignore", "Dockerfile", "docker-compose.yml", "wrangler.toml"}
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 5_000
MAX_TOTAL_BYTES = 64_000_000


@dataclass(frozen=True)
class SourceFile:
    path: Path          # absolute
    rel: str            # posix-style, relative to scan root
    text: str
    lines: tuple[str, ...]


@dataclass
class Discovery:
    files: list[SourceFile]
    skipped: int = 0
    total_bytes: int = 0


def _is_text_candidate(path: Path) -> bool:
    name = path.name
    if name in TEXT_NAMES or name.startswith(".env"):
        return True
    return path.suffix.lower() in TEXT_SUFFIXES


def _read_text(path: Path) -> str | None:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_FILE_BYTES or b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def discover(root: Path) -> Discovery:
    """Walk *root* without following directory symlinks or escaping the root."""
    root = root.resolve()
    result = Discovery(files=[])
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not (current / d).is_symlink()
        )
        for name in sorted(filenames):
            if len(result.files) >= MAX_FILES or result.total_bytes >= MAX_TOTAL_BYTES:
                result.skipped += 1
                continue
            path = current / name
            if not _is_text_candidate(path):
                result.skipped += 1
                continue
            if path.is_symlink():
                try:
                    resolved = path.resolve(strict=True)
                except OSError:
                    result.skipped += 1
                    continue
                if root not in resolved.parents and resolved != root:
                    result.skipped += 1  # symlink escaping the project: never read
                    continue
                path = resolved
            text = _read_text(path)
            if text is None:
                result.skipped += 1
                continue
            rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else name
            result.files.append(
                SourceFile(path=path, rel=rel, text=text, lines=tuple(text.splitlines()))
            )
            result.total_bytes += len(text.encode("utf-8", "ignore"))
    return result


def git_tracked_files(root: Path) -> set[str] | None:
    """Return git-tracked relative paths, or None when git/repo is unavailable.

    Argument list only — never a shell — with a hard timeout.
    """
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return {p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p}
