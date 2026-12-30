"""V1.1-grade atomic backup-before-write engine (UTF-8 without BOM) with locked retention pruning (R2-M5).

Guarantees:
1. Refuses to overwrite a directory.
2. When overwriting an existing file, ALWAYS creates a verified backup under
   <root>/.backups/<yyyyMMdd-HHmmss-ffffff-NNNNNN>/<rel_path> BEFORE touching the target.
3. Thread-locked atomic os.mkdir snapshot reservation with 6-digit integer counter eliminates
   same-second collisions, concurrency races, and lexicographical infinite-loop edge cases.
4. Any backup creation or copy failure blocks the overwrite completely.
5. Writes UTF-8 without BOM via temp file + atomic os.replace().
6. Prunes oldest backup snapshots beyond max_backups to prevent disk exhaustion.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

_BACKUP_LOCK = threading.Lock()
_LAST_SEQ_BY_ROOT: dict[str, int] = {}


class BackupWriteError(RuntimeError):
    """Raised when backup or atomic write invariants cannot be satisfied."""


@dataclass(frozen=True)
class WriteResult:
    abs_path: Path
    rel_posix: str
    bytes_written: int
    backed_up: bool
    backup_path: Path | None


def _is_under_dir(candidate: Path, base_dir: Path) -> bool:
    real_base = os.path.normcase(os.path.abspath(str(base_dir)))
    real_cand = os.path.normcase(os.path.abspath(str(candidate)))
    try:
        return os.path.commonpath([real_base, real_cand]) == real_base
    except ValueError:
        return False


def _parse_existing_max_seq(backups_base: Path) -> int:
    max_seq = 0
    if not backups_base.is_dir():
        return 0
    for p in backups_base.iterdir():
        if not p.is_dir():
            continue
        tail = p.name.rsplit("-", 1)[-1]
        if tail.isdigit():
            val = int(tail)
            if val > max_seq:
                max_seq = val
    return max_seq


def create_unique_backup_root(root_abs: Path) -> Path:
    """Atomically reserve and create a unique monotonic directory under <root_abs>/.backups/."""
    backups_base = root_abs / ".backups"
    root_key = os.path.normcase(os.path.abspath(str(root_abs)))

    with _BACKUP_LOCK:
        if backups_base.exists() and not backups_base.is_dir():
            raise BackupWriteError(f"Cannot create backup directory because a file exists at: '{backups_base}'")
        backups_base.mkdir(parents=True, exist_ok=True)
        if not backups_base.is_dir():
            raise BackupWriteError(f"Backup base directory verification failed: '{backups_base}'")

        seq = max(_LAST_SEQ_BY_ROOT.get(root_key, 0), _parse_existing_max_seq(backups_base))
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")

        for _ in range(10000):
            seq += 1
            candidate = backups_base / f"{stamp}-{seq:06d}"
            try:
                os.mkdir(str(candidate))
            except FileExistsError:
                continue
            except OSError as exc:
                raise BackupWriteError(f"Failed to create backup snapshot directory '{candidate}': {exc}") from exc
            _LAST_SEQ_BY_ROOT[root_key] = seq
            return candidate

        raise BackupWriteError("Could not allocate unique backup snapshot directory after 10000 attempts.")


# Backward-compatible alias
resolve_unique_backup_root = create_unique_backup_root


def _snapshot_sort_key(p: Path) -> tuple[int, str]:
    tail = p.name.rsplit("-", 1)[-1]
    return (int(tail) if tail.isdigit() else 0, p.name)


def prune_old_backups(root_abs: Path, max_backups: int) -> None:
    """Keep at most max_backups newest snapshot directories under <root_abs>/.backups/."""
    if max_backups <= 0:
        return
    backups_base = root_abs / ".backups"
    with _BACKUP_LOCK:
        if not backups_base.is_dir():
            return
        snapshots = sorted([p for p in backups_base.iterdir() if p.is_dir()], key=_snapshot_sort_key)
        excess = len(snapshots) - max_backups
        for old_dir in snapshots[: max(0, excess)]:
            shutil.rmtree(str(old_dir), ignore_errors=True)


def safe_write_utf8_file(
    *,
    root_abs: Path,
    target_abs: Path,
    rel_posix: str,
    content: str,
    max_write_bytes: int = 1048576,
    max_backups: int = 50,
) -> WriteResult:
    """Safely write UTF-8 (no BOM) text with mandatory verified backup on overwrite."""
    if not rel_posix or rel_posix.startswith("/") or ".." in rel_posix.split("/"):
        raise BackupWriteError(f"Invalid relative path for managed write: '{rel_posix}'")

    if not _is_under_dir(target_abs, root_abs):
        raise BackupWriteError(f"Refusing to write outside root boundary: '{target_abs}'")

    if target_abs.exists() and target_abs.is_dir():
        raise BackupWriteError(f"Target path is a directory, not a file: '{rel_posix}'")

    encoded = content.encode("utf-8")
    if len(encoded) > max_write_bytes:
        raise BackupWriteError(
            f"Content size ({len(encoded)} bytes) exceeds max_write_bytes ({max_write_bytes})."
        )

    backed_up = False
    backup_path: Path | None = None

    if target_abs.exists() and target_abs.is_file():
        backup_root = create_unique_backup_root(root_abs)
        backup_dest = backup_root.joinpath(*rel_posix.split("/"))
        if not _is_under_dir(backup_dest, backup_root):
            raise BackupWriteError(f"Backup destination escapes backup root: '{rel_posix}'")

        try:
            backup_dest.parent.mkdir(parents=True, exist_ok=True)
            if not backup_dest.parent.is_dir():
                raise BackupWriteError(f"Backup subdirectory verification failed: '{backup_dest.parent}'")
            orig_size = target_abs.stat().st_size
            shutil.copy2(str(target_abs), str(backup_dest))
            if not backup_dest.is_file() or backup_dest.stat().st_size != orig_size:
                raise BackupWriteError(f"Backup verification failed for '{rel_posix}'")
        except BackupWriteError:
            raise
        except Exception as exc:
            raise BackupWriteError(f"Backup creation failed; refusing to overwrite '{rel_posix}': {exc}") from exc

        backed_up = True
        backup_path = backup_dest

    target_abs.parent.mkdir(parents=True, exist_ok=True)

    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".rmcp-tmp-", dir=str(target_abs.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(encoded)
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
        os.replace(str(tmp_path), str(target_abs))
        tmp_path = None
    except Exception as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise BackupWriteError(f"Atomic write failed for '{rel_posix}': {exc}") from exc

    if backed_up:
        prune_old_backups(root_abs, max_backups)

    return WriteResult(
        abs_path=target_abs,
        rel_posix=rel_posix,
        bytes_written=len(encoded),
        backed_up=backed_up,
        backup_path=backup_path,
    )
