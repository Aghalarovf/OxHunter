#!/usr/bin/env python3
"""
OxHunter Project Zipper (zipper.py)

Packages the OxHunter repository cleanly into a portable ZIP archive using
Python 3 standard library only, automatically excluding caches, build outputs,
dependencies, secret .env files, local SQLite databases, and existing ZIPs.

Usage:
    python zipper.py
    python zipper.py --timestamp
    python zipper.py --dry-run
    python zipper.py -o /tmp/oxhunter-release.zip --exclude "*.md"
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
import fnmatch
import os
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode = True

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_ARCHIVE_NAME = "OxHunter.zip"

# Directories pruned immediately during traversal (never descended into).
IGNORED_DIR_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".cache",
        "node_modules",
        ".next",
        ".turbo",
        ".nuxt",
        ".git",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        "out",
        "coverage",
        "htmlcov",
        ".idea",
        ".vscode",
        "graphify-out",
    }
)

IGNORED_DIR_GLOBS: tuple[str, ...] = (
    "*.egg-info",
)

# Files always preserved even if a broad pattern might otherwise look similar.
PROTECTED_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".env.example",
    }
)

# Exact filenames (matched case-insensitively) to exclude.
IGNORED_FILE_NAMES_LOWER: frozenset[str] = frozenset(
    {
        ".coverage",
        ".ds_store",
        "thumbs.db",
        "desktop.ini",
        ".env",
        ".env.local",
    }
)

# Filename globs (matched case-insensitively) to exclude.
IGNORED_FILE_GLOBS_LOWER: tuple[str, ...] = (
    "*.pyc",
    "*.pyo",
    "*.pyd",
    "*.egg-info",
    ".coverage.*",
    "*.log",
    "*.tmp",
    "*.bak",
    "*.swp",
    "*.swo",
    ".env.*.local",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.zip",
    "*.tsbuildinfo",
)


@dataclass
class ZipSummary:
    output_path: Path
    files_archived: int
    skipped_dirs: int
    skipped_files: int
    raw_bytes: int
    zip_bytes: int
    dry_run: bool


def _matches_extra_exclude(name: str, rel_posix: str, extra_excludes: tuple[str, ...]) -> bool:
    for pattern in extra_excludes:
        pat = pattern.strip().replace("\\", "/").strip("/")
        if not pat:
            continue
        if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat):
            return True
        if fnmatch.fnmatch(name.lower(), pat.lower()) or fnmatch.fnmatch(rel_posix.lower(), pat.lower()):
            return True
    return False


def should_skip_dir(dir_name: str, rel_posix: str, extra_excludes: tuple[str, ...] = ()) -> bool:
    if dir_name in IGNORED_DIR_NAMES:
        return True
    if any(fnmatch.fnmatch(dir_name, g) for g in IGNORED_DIR_GLOBS):
        return True
    if extra_excludes and _matches_extra_exclude(dir_name, rel_posix, extra_excludes):
        return True
    return False


def should_skip_file(
    file_path: Path,
    rel_posix: str,
    dest_resolved: Path,
    extra_excludes: tuple[str, ...] = (),
) -> bool:
    # Always exclude the output archive itself to prevent recursion.
    try:
        if file_path.resolve() == dest_resolved:
            return True
    except OSError:
        pass

    name = file_path.name
    name_lower = name.lower()

    # User-supplied --exclude overrides everything.
    if extra_excludes and _matches_extra_exclude(name, rel_posix, extra_excludes):
        return True

    # Protect template files like .env.example from default secret rules.
    if name in PROTECTED_FILE_NAMES:
        return False

    if name_lower in IGNORED_FILE_NAMES_LOWER:
        return True

    if any(fnmatch.fnmatch(name_lower, glob) for glob in IGNORED_FILE_GLOBS_LOWER):
        return True

    return False


def resolve_output_path(
    root: Path,
    output: Path | None,
    use_timestamp: bool,
) -> Path:
    base = output if output is not None else (root / DEFAULT_ARCHIVE_NAME)
    if not base.is_absolute():
        base = (Path.cwd() / base)
    if use_timestamp:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        suffix = base.suffix or ".zip"
        base = base.with_name(f"{base.stem}_{stamp}{suffix}")
    return base.resolve()


def create_project_zip(
    *,
    root: Path = PROJECT_ROOT,
    output: Path | None = None,
    use_timestamp: bool = False,
    dry_run: bool = False,
    extra_excludes: tuple[str, ...] = (),
    prefix: str | None = None,
    verbose: bool = False,
) -> ZipSummary:
    root_resolved = root.resolve()
    dest = resolve_output_path(root_resolved, output, use_timestamp)
    effective_prefix = root_resolved.name if prefix is None else prefix
    clean_prefix = effective_prefix.strip().strip("/\\")

    files_to_archive: list[tuple[Path, str]] = []
    skipped_dirs = 0
    skipped_files = 0
    raw_bytes = 0

    for current_dir, dirnames, filenames in os.walk(root_resolved, topdown=True):
        current_path = Path(current_dir)
        kept_dirs: list[str] = []

        for dname in sorted(dirnames):
            rel_dir = (current_path / dname).relative_to(root_resolved).as_posix()
            if should_skip_dir(dname, rel_dir, extra_excludes):
                skipped_dirs += 1
                if verbose:
                    print(f"  [skip dir ] {rel_dir}/")
            else:
                kept_dirs.append(dname)

        # Mutate dirnames in-place so os.walk prunes skipped subtrees immediately.
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_path / fname
            rel_posix = fpath.relative_to(root_resolved).as_posix()
            if should_skip_file(fpath, rel_posix, dest, extra_excludes):
                skipped_files += 1
                if verbose:
                    print(f"  [skip file] {rel_posix}")
                continue

            arcname = f"{clean_prefix}/{rel_posix}" if clean_prefix else rel_posix
            files_to_archive.append((fpath, arcname))
            try:
                raw_bytes += fpath.stat().st_size
            except OSError:
                pass

    zip_bytes = 0
    if not dry_run:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for fpath, arcname in files_to_archive:
                zf.write(fpath, arcname=arcname)
        zip_bytes = dest.stat().st_size

    return ZipSummary(
        output_path=dest,
        files_archived=len(files_to_archive),
        skipped_dirs=skipped_dirs,
        skipped_files=skipped_files,
        raw_bytes=raw_bytes,
        zip_bytes=zip_bytes,
        dry_run=dry_run,
    )


def _format_mb(num_bytes: int) -> str:
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def print_summary(summary: ZipSummary) -> None:
    if summary.dry_run:
        print("[DRY-RUN] OxHunter archive preview (no file written)")
        print(f"  Target output : {summary.output_path}")
        print(f"  Would archive : {summary.files_archived} files ({_format_mb(summary.raw_bytes)} uncompressed)")
        print(f"  Skipped       : {summary.skipped_dirs} dirs, {summary.skipped_files} files")
        return

    ratio = (1.0 - (summary.zip_bytes / summary.raw_bytes)) * 100.0 if summary.raw_bytes > 0 else 0.0
    print("[OK] OxHunter project archive created successfully")
    print(f"  Output path   : {summary.output_path}")
    print(f"  Files archived: {summary.files_archived}")
    print(f"  Skipped       : {summary.skipped_dirs} dirs, {summary.skipped_files} files")
    print(f"  Archive size  : {_format_mb(summary.zip_bytes)} (from {_format_mb(summary.raw_bytes)}, {ratio:.1f}% saved)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cleanly package the OxHunter project into a ZIP archive while ignoring caches, build artifacts, and secrets."
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help=f"Output ZIP path (default: <project_root>/{DEFAULT_ARCHIVE_NAME})",
    )
    parser.add_argument(
        "--timestamp",
        action="store_true",
        help="Append a YYYYMMDD_HHMMSS timestamp to the output filename.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview included and skipped counts without creating the ZIP archive.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Additional directory name, filename, or glob pattern to exclude (repeatable).",
    )
    parser.add_argument(
        "--prefix",
        default=None,
        help='Top-level folder prefix inside the ZIP archive (default: project folder name, e.g. "OxHunter"; pass "" for flat).',
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print every skipped directory and file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    summary = create_project_zip(
        root=PROJECT_ROOT,
        output=args.output,
        use_timestamp=args.timestamp,
        dry_run=args.dry_run,
        extra_excludes=tuple(args.exclude),
        prefix=args.prefix,
        verbose=args.verbose,
    )
    print_summary(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
