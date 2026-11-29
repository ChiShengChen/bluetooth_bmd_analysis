"""Disk-backed session: archived original capture + append-only normalized JSONL history.

The GUI only keeps a bounded window of recent rows in memory; the full history lives here.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import shutil
import stat
import threading
import time
from collections.abc import Iterable, Iterator
from pathlib import Path

from bt_analyzer.models import PacketRecord

log = logging.getLogger(__name__)


def sha256_file(path: str | os.PathLike[str]) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def archive_original(src: str | os.PathLike[str], dest_dir: str | os.PathLike[str]) -> tuple[Path, str]:
    """Copy a capture byte-for-byte into ``dest_dir`` and make the copy read-only."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / Path(src).name
    shutil.copy2(src, dest)
    dest.chmod(stat.S_IRUSR | stat.S_IRGRP)
    digest = sha256_file(dest)
    if digest != sha256_file(src):
        raise OSError(f"archive verification failed for {src}")
    return dest, digest


class Session:
    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self.dir = Path(directory)
        self.records_path = self.dir / "records.jsonl"
        self.meta_path = self.dir / "session.json"
        self._fh = None
        self.count = 0
        self._q: queue.Queue[list[PacketRecord] | None] | None = None
        self._writer: threading.Thread | None = None
        self.write_error: str | None = None

    def start_writer(self) -> None:
        """Serialize appended records on a background thread (keeps the GUI thread free)."""
        if self._writer is None:
            self._q = queue.Queue()
            self._writer = threading.Thread(target=self._write_loop, name="session-writer", daemon=True)
            self._writer.start()

    def _write_loop(self) -> None:
        assert self._q is not None
        while True:
            batch = self._q.get()
            try:
                if batch is None:
                    return
                self._write(batch)
            except OSError as exc:
                self.write_error = str(exc)
                log.error("session write failed: %s", exc)
            finally:
                self._q.task_done()

    def flush(self) -> None:
        if self._q is not None:
            self._q.join()
        if self._fh is not None:
            self._fh.flush()

    @classmethod
    def create(cls, root: str | os.PathLike[str], label: str = "session", original: str | os.PathLike[str] | None = None) -> Session:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in label)[:60]
        d = Path(root) / f"{time.strftime('%Y%m%d-%H%M%S')}_{safe}"
        n = 1
        while d.exists():
            d = Path(root) / f"{time.strftime('%Y%m%d-%H%M%S')}_{safe}_{n}"
            n += 1
        d.mkdir(parents=True)
        s = cls(d)
        meta: dict = {"created": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "label": label, "original_capture": None}
        if original is not None:
            path, digest = archive_original(original, d / "original")
            meta["original_capture"] = {"path": str(path.relative_to(d)), "source": str(original), "sha256": digest}
        s.meta_path.write_text(json.dumps(meta, indent=2))
        return s

    @property
    def meta(self) -> dict:
        return json.loads(self.meta_path.read_text()) if self.meta_path.exists() else {}

    @property
    def original_capture(self) -> Path | None:
        oc = self.meta.get("original_capture")
        return self.dir / oc["path"] if oc else None

    def set_original(self, path: str | os.PathLike[str]) -> None:
        """Record a capture file produced during the session (e.g. live capture output)."""
        meta = self.meta
        p = Path(path)
        meta["original_capture"] = {
            "path": str(p.relative_to(self.dir)) if p.is_relative_to(self.dir) else str(p),
            "source": str(p),
            "sha256": sha256_file(p) if p.exists() else None,
        }
        self.meta_path.write_text(json.dumps(meta, indent=2))

    def append(self, records: Iterable[PacketRecord], persisted_elsewhere: bool = False) -> int:
        """Record a batch. ``persisted_elsewhere``: a producer process already wrote it to records.jsonl."""
        batch = list(records)
        self.count += len(batch)
        if persisted_elsewhere:
            return len(batch)
        if self._q is not None:
            self._q.put(batch)
        else:
            self._write(batch)
        return len(batch)

    def _write(self, batch: list[PacketRecord]) -> None:
        if self._fh is None:
            self._fh = open(self.records_path, "a", encoding="utf-8")  # noqa: SIM115
        self._fh.write("".join(json.dumps(r.to_dict(), separators=(",", ":")) + "\n" for r in batch))
        self._fh.flush()

    def iter_records(self) -> Iterator[PacketRecord]:
        self.flush()
        if not self.records_path.exists():
            return
        with open(self.records_path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield PacketRecord.from_dict(json.loads(line))

    def close(self) -> None:
        if self._writer is not None and self._q is not None:
            self._q.put(None)
            self._writer.join()
            self._writer = None
            self._q = None
        if self._fh is not None:
            self._fh.close()
            self._fh = None
