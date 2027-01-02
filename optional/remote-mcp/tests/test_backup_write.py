"""Unit tests for V1.1-grade atomic backup-before-write invariants, concurrency & retention (R2-M5)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from remote_mcp.security.backup import (
    BackupWriteError,
    create_unique_backup_root,
    safe_write_utf8_file,
)


def test_new_file_written_utf8_no_bom(tmp_path: Path) -> None:
    target = tmp_path / "outbox" / "summary.md"
    res = safe_write_utf8_file(
        root_abs=tmp_path,
        target_abs=target,
        rel_posix="outbox/summary.md",
        content="你好世界\nLine 2\n",
    )
    assert res.backed_up is False
    assert res.backup_path is None
    raw = target.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert raw.decode("utf-8") == "你好世界\nLine 2\n"


def test_overwrite_creates_distinct_same_second_backups(tmp_path: Path) -> None:
    target = tmp_path / "doc.md"
    safe_write_utf8_file(root_abs=tmp_path, target_abs=target, rel_posix="doc.md", content="VERSION_1")

    r1 = safe_write_utf8_file(root_abs=tmp_path, target_abs=target, rel_posix="doc.md", content="VERSION_2")
    assert r1.backed_up is True and r1.backup_path is not None
    assert r1.backup_path.read_text(encoding="utf-8") == "VERSION_1"

    r2 = safe_write_utf8_file(root_abs=tmp_path, target_abs=target, rel_posix="doc.md", content="VERSION_3")
    assert r2.backed_up is True and r2.backup_path is not None
    assert r2.backup_path != r1.backup_path
    assert r2.backup_path.read_text(encoding="utf-8") == "VERSION_2"
    assert target.read_text(encoding="utf-8") == "VERSION_3"


def test_backup_retention_prunes_oldest_snapshots(tmp_path: Path) -> None:
    target = tmp_path / "doc.md"
    safe_write_utf8_file(root_abs=tmp_path, target_abs=target, rel_posix="doc.md", content="V0")
    for i in range(1, 6):
        safe_write_utf8_file(
            root_abs=tmp_path,
            target_abs=target,
            rel_posix="doc.md",
            content=f"V{i}",
            max_backups=3,
        )
    snapshots = sorted([p for p in (tmp_path / ".backups").iterdir() if p.is_dir()], key=lambda p: p.name)
    assert len(snapshots) == 3
    contents = [s.joinpath("doc.md").read_text(encoding="utf-8") for s in snapshots]
    assert contents == ["V2", "V3", "V4"]


def test_concurrent_backup_directory_allocation_and_high_seq_no_deadlock(tmp_path: Path) -> None:
    """R2-M5: Thread-safe atomic mkdir + integer sequence handles high counters >9999 without looping."""
    backups_base = tmp_path / ".backups"
    backups_base.mkdir()
    (backups_base / "20261230-000000-000000-009999").mkdir()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: create_unique_backup_root(tmp_path), range(20)))

    assert len({str(p) for p in results}) == 20
    assert all(p.is_dir() for p in results)
    # Sequence advanced monotonically past 9999
    seqs = sorted(int(p.name.rsplit("-", 1)[-1]) for p in results)
    assert seqs[0] >= 10000


def test_backup_failure_blocks_overwrite_completely(tmp_path: Path) -> None:
    target = tmp_path / "important.md"
    target.write_text("KEEP_ORIGINAL_SAFE", encoding="utf-8")

    (tmp_path / ".backups").write_text("blocker", encoding="utf-8")

    with pytest.raises(BackupWriteError):
        safe_write_utf8_file(
            root_abs=tmp_path,
            target_abs=target,
            rel_posix="important.md",
            content="CORRUPTED_NEW",
        )

    assert target.read_text(encoding="utf-8") == "KEEP_ORIGINAL_SAFE"


def test_refuses_to_overwrite_directory(tmp_path: Path) -> None:
    folder = tmp_path / "my_dir"
    folder.mkdir()
    keep = folder / "keep.txt"
    keep.write_text("STAY", encoding="utf-8")

    with pytest.raises(BackupWriteError, match="is a directory"):
        safe_write_utf8_file(
            root_abs=tmp_path,
            target_abs=folder,
            rel_posix="my_dir",
            content="nope",
        )
    assert keep.read_text(encoding="utf-8") == "STAY"


def test_max_write_bytes_enforced(tmp_path: Path) -> None:
    target = tmp_path / "big.txt"
    with pytest.raises(BackupWriteError, match="max_write_bytes"):
        safe_write_utf8_file(
            root_abs=tmp_path,
            target_abs=target,
            rel_posix="big.txt",
            content="x" * 2048,
            max_write_bytes=1024,
        )
    assert not target.exists()
