"""Offline import and timed replay of a capture file through the normal record pipeline."""

from __future__ import annotations

import collections
import multiprocessing as mp
import threading
import time
from pathlib import Path

from bt_analyzer.capture.base import CaptureBackend, CaptureState, CaptureStatus, Emit, ThreadedBackend
from bt_analyzer.capture.tshark import PopenFactory, default_popen
from bt_analyzer.models import PacketRecord
from bt_analyzer.protocol.normalize import decode_capture


class ReplayBackend(ThreadedBackend):
    """Decode a capture file and emit its records.

    ``speed=None`` imports as fast as the consumer allows (back-pressure, nothing dropped).
    ``speed=1.0`` replays with the original inter-packet timing, ``2.0`` twice as fast, etc.
    """

    name = "replay"

    def __init__(
        self,
        path: str | Path,
        decoder: str = "auto",
        speed: float | None = None,
        tshark: str | None = None,
        popen: PopenFactory = default_popen,
        queue_size: int = 10_000,
    ) -> None:
        super().__init__(queue_size=queue_size, overflow="block")
        if speed is not None and speed <= 0:
            raise ValueError("speed must be > 0")
        self.path = Path(path)
        self.decoder = decoder
        self.speed = speed
        self.tshark = tshark
        self._popen = popen
        self._status.capture_path = str(self.path)

    def _run(self, emit: Emit, stop: threading.Event) -> None:
        warnings: list[str] = []
        t_wall0 = None
        t_cap0 = None
        for rec in decode_capture(self.path, self.decoder, self.tshark, self._popen, stop, warnings):
            if self.speed is not None and rec.capture_timestamp_ns is not None:
                if t_wall0 is None:
                    t_wall0, t_cap0 = time.monotonic(), rec.capture_timestamp_ns
                else:
                    due = t_wall0 + (rec.capture_timestamp_ns - t_cap0) / 1e9 / self.speed
                    delay = due - time.monotonic()
                    if delay > 0 and stop.wait(delay):
                        break
            if not emit(rec):
                break
        for w in warnings:
            self._warn(w)


# ----------------------------------------------------------------------------- process-based variant
def _process_worker(
    path: str, decoder: str, speed: float | None, tshark: str | None, conn, stop, batch_size: int, records_path: str | None
) -> None:
    """Child-process body: decode, persist (JSONL) and send record batches over a pipe.

    Batches are written synchronously from this thread (no multiprocessing.Queue feeder thread,
    which the decoder would starve through the child's own GIL). A full pipe blocks here, which
    gives back-pressure when the GUI falls behind.
    """
    import json
    import pickle

    out_fh = open(records_path, "a", encoding="utf-8") if records_path else None  # noqa: SIM115

    def send(kind: str, payload) -> bool:
        if kind == "records":
            if out_fh is not None:
                out_fh.write("".join(json.dumps(r.to_dict(), separators=(",", ":")) + "\n" for r in payload))
                out_fh.flush()
            if stop.is_set():
                return False
        try:
            conn.send_bytes(pickle.dumps((kind, payload), protocol=pickle.HIGHEST_PROTOCOL))
        except (BrokenPipeError, OSError):
            return False
        return True

    try:
        warnings: list[str] = []
        batch: list = []
        last = time.monotonic()
        t_wall0 = t_cap0 = None
        for rec in decode_capture(path, decoder, tshark, stop=stop, warnings=warnings):
            if speed is not None and rec.capture_timestamp_ns is not None:
                if t_wall0 is None:
                    t_wall0, t_cap0 = time.monotonic(), rec.capture_timestamp_ns
                else:
                    delay = t_wall0 + (rec.capture_timestamp_ns - t_cap0) / 1e9 / speed - time.monotonic()
                    if delay > 0:
                        if batch and not send("records", batch):
                            return
                        batch, last = [], time.monotonic()
                        if stop.wait(delay):
                            return
            batch.append(rec)
            if len(batch) >= batch_size or (speed is not None and time.monotonic() - last > 0.05):
                if not send("records", batch):
                    return
                batch, last = [], time.monotonic()
        if batch and not send("records", batch):
            return
        send("done", warnings)
    except Exception as exc:  # noqa: BLE001 - reported to the parent
        send("error", f"{type(exc).__name__}: {exc}")
    finally:
        if out_fh is not None:
            out_fh.close()
        conn.close()


class ProcessReplayBackend(CaptureBackend):
    """Same contract as ReplayBackend, but decoding runs in a child process.

    Used by the GUI: a CPU-bound decoder *thread* starves Qt's Python callbacks through the
    GIL (measured: 0.4-0.6 s event-loop stalls on a 100k-packet import). In the parent, a
    receiver thread blocks on the pipe (I/O, GIL released) and unpickles; ``drain`` never blocks
    on a partially transferred batch.
    """

    name = "replay-process"

    def __init__(
        self,
        path: str | Path,
        decoder: str = "auto",
        speed: float | None = None,
        tshark: str | None = None,
        batch_size: int = 200,
        max_buffered: int = 20_000,
        records_path: str | Path | None = None,
    ) -> None:
        """``records_path``: if given, the child appends normalized JSONL there (``persists_records``)."""
        if speed is not None and speed <= 0:
            raise ValueError("speed must be > 0")
        self.path, self.decoder, self.speed, self.tshark = Path(path), decoder, speed, tshark
        self.records_path = str(records_path) if records_path else None
        self.persists_records = records_path is not None
        self._ctx = mp.get_context("spawn")
        self._stop = self._ctx.Event()
        self._proc = None
        self._reader = None
        self._rx_thread: threading.Thread | None = None
        self._batch_size = batch_size
        self._max_buffered = max_buffered
        self._buf: collections.deque[PacketRecord] = collections.deque()
        self._status = CaptureStatus(capture_path=str(self.path))
        self._lock = threading.Lock()
        self._got_final = False

    def start(self) -> None:
        if self._proc is not None:
            raise RuntimeError("already started")
        reader, writer = self._ctx.Pipe(duplex=False)
        self._reader = reader
        self._proc = self._ctx.Process(
            target=_process_worker,
            args=(str(self.path), self.decoder, self.speed, self.tshark, writer, self._stop, self._batch_size, self.records_path),
            name="bt-analyzer-decode",
            daemon=True,
        )
        self._status.state, self._status.message = CaptureState.RUNNING, "running"
        self._proc.start()
        writer.close()  # parent keeps only the read end, so EOF is seen when the child exits
        self._rx_thread = threading.Thread(target=self._receive, name="replay-receiver", daemon=True)
        self._rx_thread.start()

    def _receive(self) -> None:
        import pickle

        assert self._reader is not None
        while True:
            if not self._stop.is_set():
                while len(self._buf) > self._max_buffered and not self._stop.is_set():
                    time.sleep(0.01)  # back-pressure: stop reading, the child blocks on a full pipe
            try:
                data = self._reader.recv_bytes()
            except (EOFError, OSError):
                break
            if self._stop.is_set():
                continue  # keep reading so a blocked child can observe stop and exit
            kind, payload = pickle.loads(data)
            with self._lock:
                self._handle(kind, payload)
        with self._lock:
            if self._status.state is CaptureState.RUNNING and not self._got_final:
                if self._proc is not None:
                    self._proc.join(1.0)
                code = self._proc.exitcode if self._proc is not None else None
                self._status.state = CaptureState.ERROR
                self._status.message = f"decoder process exited unexpectedly (code {code})"

    def _handle(self, kind: str, payload) -> None:
        if kind == "records":
            self._buf.extend(payload)
            self._status.records_emitted += len(payload)
            drops = max((r.capture_drops or 0 for r in payload), default=0)
            self._status.source_drops = max(self._status.source_drops, drops)
        elif kind == "done":
            self._got_final = True
            self._status.warnings.extend(payload)
            if self._status.state is CaptureState.RUNNING:
                self._status.state, self._status.message = CaptureState.FINISHED, "finished"
        elif kind == "error":
            self._got_final = True
            self._status.state, self._status.message = CaptureState.ERROR, payload

    def drain(self, max_items: int = 1000, timeout: float = 0.0) -> list[PacketRecord]:
        if timeout > 0 and not self._buf:
            end = time.monotonic() + timeout
            while not self._buf and time.monotonic() < end and not self.status().done:
                time.sleep(0.005)
        with self._lock:
            n = min(max_items, len(self._buf))
            return [self._buf.popleft() for _ in range(n)]

    def stop(self, timeout: float = 5.0) -> None:
        if self._proc is None:
            return
        self._stop.set()
        self._proc.join(timeout)
        if self._proc.is_alive():
            self._proc.terminate()
            self._proc.join(timeout)
        if self._rx_thread is not None:
            self._rx_thread.join(timeout)
        with self._lock:
            if self._status.state in (CaptureState.RUNNING, CaptureState.ERROR) and not self._got_final:
                self._status.state, self._status.message = CaptureState.STOPPED, "stopped by user"

    def status(self) -> CaptureStatus:
        with self._lock:
            s = self._status
            st = CaptureStatus(s.state, s.message, s.records_emitted, s.queue_drops, s.source_drops, s.capture_path, list(s.warnings))
            if st.done and self._buf:
                st.state = CaptureState.RUNNING  # records still buffered for the consumer
        return st
