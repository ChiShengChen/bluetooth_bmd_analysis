"""Capture backend interface: start()/stop()/status() plus a bounded record queue.

Backends produce ``PacketRecord`` objects on a worker thread. Consumers (CLI, GUI timer) call
``drain()`` in batches so the GUI never blocks on capture I/O.

Two kinds of loss are kept apart:
* ``queue_drops``  – records this application discarded because the consumer fell behind
                     (only for live sources using the "drop" policy; offline sources block instead).
* ``source_drops`` – drops reported by the capture source itself (e.g. btsnoop/btmon drop counter).
Neither is device/RF packet loss; that can only be inferred from a configured payload counter.
"""

from __future__ import annotations

import enum
import logging
import queue
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from bt_analyzer.models import PacketRecord

log = logging.getLogger(__name__)


class CaptureState(enum.StrEnum):
    IDLE = "idle"
    RUNNING = "running"
    STOPPING = "stopping"
    FINISHED = "finished"  # source exhausted normally (offline file)
    STOPPED = "stopped"  # stopped by user
    ERROR = "error"


@dataclass
class CaptureStatus:
    state: CaptureState = CaptureState.IDLE
    message: str = ""
    records_emitted: int = 0
    queue_drops: int = 0
    source_drops: int = 0
    capture_path: str | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def done(self) -> bool:
        return self.state in (CaptureState.FINISHED, CaptureState.STOPPED, CaptureState.ERROR)


Emit = Callable[[PacketRecord], bool]


class CaptureBackend(ABC):
    name = "base"

    @abstractmethod
    def start(self) -> None: ...

    @abstractmethod
    def stop(self, timeout: float = 5.0) -> None: ...

    @abstractmethod
    def status(self) -> CaptureStatus: ...

    @abstractmethod
    def drain(self, max_items: int = 1000, timeout: float = 0.0) -> list[PacketRecord]: ...

    def iter_records(self, poll: float = 0.1) -> Iterator[PacketRecord]:
        """Blocking iterator for CLI use: yields until the backend is done and the queue empty."""
        while True:
            batch = self.drain(1000, timeout=poll)
            yield from batch
            if not batch and self.status().done:
                yield from self.drain(1_000_000)
                return


class ThreadedBackend(CaptureBackend):
    """Runs ``_run(emit, stop_event)`` on a daemon thread."""

    def __init__(self, queue_size: int = 10_000, overflow: str = "block") -> None:
        if overflow not in ("block", "drop"):
            raise ValueError("overflow must be 'block' or 'drop'")
        self._queue: queue.Queue[PacketRecord] = queue.Queue(maxsize=queue_size)
        self._overflow = overflow
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._status = CaptureStatus()
        self._lock = threading.Lock()

    # -------------------------------------------------------------- lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            raise RuntimeError(f"{self.name} backend already running")
        self._stop.clear()
        self._set(CaptureState.RUNNING, "running")
        self._thread = threading.Thread(target=self._worker, name=f"capture-{self.name}", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        if not self._thread:
            return
        with self._lock:
            if self._status.state is CaptureState.RUNNING:
                self._status.state = CaptureState.STOPPING
        self._stop.set()
        self._thread.join(timeout)
        if self._thread.is_alive():
            log.warning("%s worker did not stop within %.1fs", self.name, timeout)
        with self._lock:
            if self._status.state is CaptureState.STOPPING:
                self._status.state = CaptureState.STOPPED
                self._status.message = "stopped by user"

    def status(self) -> CaptureStatus:
        with self._lock:
            s = self._status
            return CaptureStatus(
                s.state, s.message, s.records_emitted, s.queue_drops, s.source_drops, s.capture_path, list(s.warnings)
            )

    def drain(self, max_items: int = 1000, timeout: float = 0.0) -> list[PacketRecord]:
        out: list[PacketRecord] = []
        try:
            if timeout > 0:
                out.append(self._queue.get(timeout=timeout))
            while len(out) < max_items:
                out.append(self._queue.get_nowait())
        except queue.Empty:
            pass
        return out

    # -------------------------------------------------------------- worker helpers
    def _worker(self) -> None:
        try:
            self._run(self._emit, self._stop)
        except Exception as exc:  # noqa: BLE001 - report every failure to the UI
            log.exception("%s backend failed", self.name)
            self._set(CaptureState.ERROR, f"{type(exc).__name__}: {exc}")
            return
        with self._lock:
            if self._status.state in (CaptureState.RUNNING,):
                self._status.state = CaptureState.FINISHED
                self._status.message = self._status.message if self._status.message != "running" else "finished"
            elif self._status.state is CaptureState.STOPPING:
                self._status.state = CaptureState.STOPPED
                self._status.message = "stopped by user"

    def _emit(self, rec: PacketRecord) -> bool:
        """Queue a record. Returns False if the backend should stop producing."""
        if rec.capture_drops:
            with self._lock:
                self._status.source_drops = max(self._status.source_drops, rec.capture_drops)
        if self._overflow == "drop":
            try:
                self._queue.put_nowait(rec)
            except queue.Full:
                with self._lock:
                    self._status.queue_drops += 1
                return not self._stop.is_set()
        else:
            while not self._stop.is_set():
                try:
                    self._queue.put(rec, timeout=0.1)
                    break
                except queue.Full:
                    continue
            else:
                return False
        with self._lock:
            self._status.records_emitted += 1
        return not self._stop.is_set()

    def _set(self, state: CaptureState, message: str) -> None:
        with self._lock:
            self._status.state = state
            self._status.message = message

    def _warn(self, msg: str) -> None:
        log.warning("%s: %s", self.name, msg)
        with self._lock:
            self._status.warnings.append(msg)

    @abstractmethod
    def _run(self, emit: Emit, stop: threading.Event) -> None: ...
