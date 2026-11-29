"""Benchmark streaming decode memory and GUI responsiveness on a large SYNTHETIC capture.

Usage: python scripts/benchmark.py [N_PACKETS]   (results are measurements on this machine only)
"""

from __future__ import annotations

import os
import resource
import struct
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

import numpy as np

from bt_analyzer.models import Direction
from bt_analyzer.protocol.normalize import decode_capture
from bt_analyzer.synthetic import att, write_btsnoop_h4


def make_capture(path: Path, n: int) -> None:
    rng = np.random.default_rng(0)
    t0 = 1_700_000_000 * 10**9
    pk = []
    for i in range(n):
        value = b"\xa5\x5a" + struct.pack("<H", i & 0xFFFF) + rng.bytes(40)
        pk.append((t0 + i * 1_250_000, Direction.RX, att(0x40, b"\x1b\x12\x00" + value)))
    write_btsnoop_h4(path, pk)


def bench_decode(path: Path) -> None:
    tracemalloc.start()
    t = time.perf_counter()
    n = sum(1 for _ in decode_capture(path, "builtin"))
    dt = time.perf_counter() - t
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"streaming decode: {n} records in {dt:.2f}s ({n / dt:,.0f} rec/s), python peak alloc {peak / 1e6:.1f} MB "
          f"(file {path.stat().st_size / 1e6:.1f} MB)")


def bench_gui(path: Path, max_rows: int) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    from bt_analyzer.gui.main import MainWindow

    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as td:
        w = MainWindow(session_root=td, auto_probe=False, max_rows=max_rows)
        w.show()
        ticks: list[float] = []
        probe = QTimer()
        probe.setInterval(20)
        probe.timeout.connect(lambda: ticks.append(time.perf_counter()))
        probe.start()
        t = time.perf_counter()
        w.open_file(path)
        while not (w.backend.status().done and w.session.count == w.backend.status().records_emitted):
            app.processEvents()
            time.sleep(0.001)
        app.processEvents()
        dt = time.perf_counter() - t
        gaps = np.diff(ticks) * 1e3 if len(ticks) > 1 else np.array([0.0])
        print(f"GUI import: {w.session.count} records in {dt:.2f}s; in-memory rows {len(w.model.all_records())} (bound {max_rows}); "
              f"event-loop tick interval ms: median {np.median(gaps):.1f}, p99 {np.percentile(gaps, 99):.1f}, max {gaps.max():.1f}")
        w.close()
    print(f"process max RSS: {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1e6 if sys.platform == 'darwin' else 1e3):.0f} MB")


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 200_000
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "SYNTHETIC_bench.btsnoop"
        make_capture(p, n)
        bench_decode(p)
        bench_gui(p, max_rows=50_000)
