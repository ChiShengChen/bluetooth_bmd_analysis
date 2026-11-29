"""Backend lifecycle tests. A child Python process stands in for btmon/tshark (labelled fake)."""

from __future__ import annotations

import subprocess
import sys
import textwrap
import time

import pytest

from bt_analyzer.capture.base import CaptureState
from bt_analyzer.capture.btmon import btmon_backend
from bt_analyzer.capture.replay import ReplayBackend
from bt_analyzer.capture.tshark import SubprocessTailBackend
from bt_analyzer.models import Direction

FAKE_WRITER = textwrap.dedent(
    """
    import sys, time
    src, dst, rest = sys.argv[1], sys.argv[2], sys.argv[3]
    data = open(src, 'rb').read()
    with open(dst, 'wb') as fh:
        for i in range(0, len(data), 997):
            fh.write(data[i:i+997]); fh.flush(); time.sleep(0.002)
    if rest == 'forever':
        while True:
            time.sleep(0.1)
    """
)


def _wait(backend, pred, timeout=10.0):
    got = []
    t = time.monotonic()
    while time.monotonic() - t < timeout:
        got += backend.drain(1000, timeout=0.05)
        if pred(got):
            break
    return got


def test_replay_backend_imports_everything(synth_files):
    b = ReplayBackend(synth_files["pcapng"], decoder="builtin")
    b.start()
    recs = list(b.iter_records())
    assert len(recs) == 427
    assert b.status().state is CaptureState.FINISHED


def test_replay_backend_paced_and_stoppable(synth_files):
    b = ReplayBackend(synth_files["btsnoop_h4"], decoder="builtin", speed=0.05)
    b.start()
    time.sleep(0.3)
    b.stop()
    assert b.status().state is CaptureState.STOPPED
    assert 0 < b.status().records_emitted < 427


def test_replay_error_reported(tmp_path):
    bad = tmp_path / "x.bin"
    bad.write_bytes(b"\x00" * 100)
    b = ReplayBackend(bad, decoder="builtin")
    b.start()
    list(b.iter_records())
    assert b.status().state is CaptureState.ERROR and "unrecognised" in b.status().message


def test_tail_backend_live_file_and_clean_stop(tmp_path, synth_files):
    procs = []

    def popen(args):
        p = subprocess.Popen([sys.executable, "-c", FAKE_WRITER, synth_files["btsnoop_monitor"], args[2], "forever"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.append(p)
        return p

    out = tmp_path / "live.btsnoop"
    b = btmon_backend(out, btmon="/fake/btmon", popen=popen)
    b.start()
    recs = _wait(b, lambda g: len(g) >= 428)
    b.stop()
    assert len(recs) == 428
    assert recs[1].direction is Direction.TX and recs[1].interface == "hci0"
    assert procs[0].poll() is not None  # child terminated on stop
    assert out.exists() and out.stat().st_size > 0  # capture file preserved
    assert b.status().state is CaptureState.STOPPED


def test_tail_backend_permission_failure_keeps_file(tmp_path):
    out = tmp_path / "cap.btsnoop"
    script = f"open({str(out)!r}, 'wb').write(b'btsnoop\\x00\\x00\\x00\\x00\\x01\\x00\\x00\\x07\\xd1'); import sys; sys.stderr.write('Failed to open channel: Permission denied'); sys.exit(1)"
    b = SubprocessTailBackend([sys.executable, "-c", script], out, "fake")
    b._popen = lambda args: subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    b.start()
    t = time.monotonic()
    while not b.status().done and time.monotonic() - t < 10:
        time.sleep(0.05)
    st = b.status()
    assert st.state is CaptureState.ERROR
    assert "Permission denied" in st.message
    assert out.exists()


def test_btmon_missing_binary(monkeypatch, tmp_path):
    monkeypatch.setattr("bt_analyzer.capture.btmon.find_btmon", lambda: None)
    with pytest.raises(RuntimeError, match="btmon not found"):
        btmon_backend(tmp_path / "x")


def test_drop_policy_counts_queue_drops(tmp_path, synth_files):
    def popen(args):
        return subprocess.Popen([sys.executable, "-c", FAKE_WRITER, synth_files["btsnoop_h4"], args[2], "exit"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    b = btmon_backend(tmp_path / "o.btsnoop", btmon="/fake/btmon", popen=popen)
    b._queue.maxsize = 50  # consumer deliberately not draining
    b.start()
    t = time.monotonic()
    while not b.status().done and time.monotonic() - t < 10:
        time.sleep(0.05)
    st = b.status()
    assert st.state is CaptureState.FINISHED
    assert st.records_emitted == 50 and st.queue_drops == 427 - 50


# ----------------------------------------------------------------------------- process backend (used by the GUI)
def _drain_all(b, timeout=20.0):
    got = []
    t = time.monotonic()
    while time.monotonic() - t < timeout:
        got += b.drain(1000, timeout=0.05)
        if b.status().done:
            break
    return got


def test_process_backend_imports_and_persists(tmp_path, synth_files):
    from bt_analyzer.capture.replay import ProcessReplayBackend

    out = tmp_path / "records.jsonl"
    b = ProcessReplayBackend(synth_files["pklg"], decoder="builtin", records_path=out)
    b.start()
    recs = _drain_all(b)
    b.stop()
    assert len(recs) == 428 and b.status().state is CaptureState.FINISHED
    assert len(out.read_text().splitlines()) == 428  # persisted by the child process


def test_process_backend_matches_thread_backend(synth_files):
    from bt_analyzer.capture.replay import ProcessReplayBackend

    a = ReplayBackend(synth_files["btsnoop_h4"], decoder="builtin")
    a.start()
    ta = list(a.iter_records())
    b = ProcessReplayBackend(synth_files["btsnoop_h4"], decoder="builtin")
    b.start()
    tb = _drain_all(b)
    b.stop()
    assert [r.to_dict() for r in ta] == [r.to_dict() for r in tb]


def test_process_backend_stop_and_error(tmp_path, synth_files):
    from bt_analyzer.capture.replay import ProcessReplayBackend

    b = ProcessReplayBackend(synth_files["btsnoop_h4"], decoder="builtin", speed=0.05)
    b.start()
    time.sleep(1.0)
    b.stop()
    b.drain(10_000)  # records received before stop are kept until consumed
    assert b.status().state is CaptureState.STOPPED
    assert not b._proc.is_alive()

    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"\x00" * 64)
    e = ProcessReplayBackend(bad, decoder="builtin")
    e.start()
    _drain_all(e)
    e.stop()
    assert e.status().state is CaptureState.ERROR and "unrecognised" in e.status().message
