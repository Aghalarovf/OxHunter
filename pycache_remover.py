from pathlib import Path
import os
import shutil
import stat


ROOT = Path(__file__).resolve().parent
OXSKILL_ROOT = ROOT / "OxSkill"

CACHE_DIRECTORY_NAMES = {
    "__pycache__",
    "pycache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".tox",
    ".nox",
    "htmlcov",
}

OXSKILL_EXTRA_DIRECTORY_NAMES = {
    "build",
    "dist",
    "tmp",
    ".tmp",
    "oxskill.egg-info",
}

PROTECTED_DIRECTORY_NAMES = {".git", ".venv", "venv", "node_modules", "engagements"}
JUNK_FILE_EXACT = {".coverage", ".ds_store", "thumbs.db"}
JUNK_FILE_SUFFIXES = (".pyc", ".pyo", "$py.class")
OXSKILL_EXTRA_FILE_SUFFIXES = (".tmp", ".bak", ".log")


def remove_read_only(func, path, _exc_info):
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _is_protected(path: Path) -> bool:
    rel_parts = [part.casefold() for part in path.relative_to(ROOT).parts]
    return any(part in PROTECTED_DIRECTORY_NAMES for part in rel_parts)


def _is_inside_oxskill(path: Path) -> bool:
    try:
        path.relative_to(OXSKILL_ROOT)
        return True
    except ValueError:
        return False


def remove_unnecessary_artifacts() -> tuple[int, int]:
    removed_dirs = 0
    removed_files = 0

    candidates = sorted(ROOT.rglob("*"), key=lambda p: len(p.parts), reverse=True)
    for path in candidates:
        if not path.exists() or _is_protected(path):
            continue
        name_lower = path.name.casefold()
        in_oxskill = _is_inside_oxskill(path)

        if path.is_dir():
            target_dirs = CACHE_DIRECTORY_NAMES | (OXSKILL_EXTRA_DIRECTORY_NAMES if in_oxskill else set())
            if name_lower in target_dirs:
                shutil.rmtree(path, onerror=remove_read_only)
                removed_dirs += 1
        elif path.is_file():
            is_junk = (
                name_lower in JUNK_FILE_EXACT
                or name_lower.startswith(".coverage.")
                or name_lower.endswith(JUNK_FILE_SUFFIXES)
                or (in_oxskill and name_lower.endswith(OXSKILL_EXTRA_FILE_SUFFIXES))
            )
            if is_junk:
                try:
                    os.chmod(path, stat.S_IWRITE)
                    path.unlink()
                    removed_files += 1
                except FileNotFoundError:
                    pass

    return removed_dirs, removed_files


if __name__ == "__main__":
    dirs_count, files_count = remove_unnecessary_artifacts()
    print(f"Removed {dirs_count} cache/build directorie(s) and {files_count} unnecessary file(s).")
