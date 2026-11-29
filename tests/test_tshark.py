"""TShark integration tests with injected fake subprocesses (TShark is not required).

The JSON used here is SYNTHETIC, hand-built to Wireshark's documented layout; real-TShark
agreement must be checked with `bt_analyzer inspect FILE --compare` on a machine with TShark.
"""

from __future__ import annotations

import io
import json
import subprocess

from bt_analyzer.capture import tshark as ts
from bt_analyzer.capture.probe import run_probe
from bt_analyzer.models import Direction
from bt_analyzer.protocol.normalize import decode_capture, parse_epoch_ns, tshark_packet_to_record
from bt_analyzer.synthetic import tshark_like_json

D_OUTPUT = """1. en0
2. bluetooth-monitor (Bluetooth Linux Monitor)
3. lo0 (Loopback)
"""
FIELDS = "\n".join(f"F\tdesc\t{f}\tFT_UINT8\t{f.split('.')[0]}\t\t" for f in ts.REQUIRED_FIELDS if f != "btatt.value")


def fake_runner(calls):
    def run(args, timeout):
        calls.append(args)
        if args[1] == "--version":
            return subprocess.CompletedProcess(args, 0, "TShark (Wireshark) 4.2.5 (synthetic)\n", "")
        if args[1] == "-D":
            return subprocess.CompletedProcess(args, 0, D_OUTPUT, "")
        if args[1:3] == ["-G", "fields"]:
            return subprocess.CompletedProcess(args, 0, FIELDS, "")
        return subprocess.CompletedProcess(args, 1, "", "unexpected")

    return run


def test_list_interfaces_parsing():
    ifaces, _ = ts.list_interfaces("tshark", fake_runner([]))
    assert [i.name for i in ifaces] == ["en0", "bluetooth-monitor", "lo0"]
    assert [i.name for i in ifaces if i.looks_bluetooth] == ["bluetooth-monitor"]


def test_verify_fields_reports_missing():
    assert ts.verify_fields("tshark", fake_runner([])) == ["btatt.value"]


def test_probe_with_fake_tshark(tmp_path):
    exe = tmp_path / "tshark"
    exe.write_text("")
    calls: list = []
    rep = run_probe(runner=fake_runner(calls), tshark=str(exe))
    assert rep.tshark_version.startswith("TShark")
    assert rep.bluetooth_interfaces == ["bluetooth-monitor"]
    assert rep.missing_tshark_fields == ["btatt.value"]
    assert rep.capabilities["live_tshark"] == "unverified"
    assert all(isinstance(c, list) for c in calls)  # argument arrays, never shell strings


def test_json_array_stream_chunked():
    objs = [{"a": i, "s": 'x}"]{\\'} for i in range(5)]
    text = json.dumps(objs, indent=1)
    p = ts.JsonArrayStream()
    got = []
    for i in range(0, len(text), 3):
        got += p.feed(text[i : i + 3])
    assert got == objs


def test_parse_epoch_formats():
    assert parse_epoch_ns("1700000000.123456789") == 1_700_000_000_123_456_789
    assert parse_epoch_ns("2023-11-14T22:13:20.123456789Z") == 1_700_000_000_123_456_789
    assert parse_epoch_ns(None) is None


def test_normalize_matches_builtin(scenario, synth_files):
    pkts = tshark_like_json(scenario.packets, limit=40)
    t_recs = [tshark_packet_to_record(p, i + 1, "tshark:x") for i, p in enumerate(pkts)]
    b_recs = list(decode_capture(synth_files["btsnoop_h4"], decoder="builtin"))[:40]
    for t, b in zip(t_recs, b_recs, strict=True):
        assert t.direction == b.direction
        assert t.raw_bytes == b.raw_bytes
        assert t.capture_timestamp_ns == scenario.packets[t.id - 1][0]
        if b.payload_bytes is not None and b.protocol == "ATT" and b.summary.startswith("ATT Handle Value"):
            assert t.payload_bytes == b.payload_bytes
            assert t.stream_id == b.stream_id


def test_missing_raw_and_direction_are_flagged():
    rec = tshark_packet_to_record({"_source": {"layers": {"frame": {"frame.protocols": "bluetooth"}}}}, 1, "t")
    assert rec.raw_bytes is None and rec.direction is Direction.UNKNOWN
    assert any("raw" in w for w in rec.warnings) and any("direction" in w for w in rec.warnings)


class FakeProc:
    def __init__(self, out: bytes, rc: int = 0, err: bytes = b""):
        self.stdout, self.stderr, self.returncode, self._rc = io.BytesIO(out), io.BytesIO(err), None, rc

    def poll(self):
        self.returncode = self._rc
        return self._rc

    def wait(self, timeout=None):
        self.returncode = self._rc
        return self._rc

    def terminate(self):
        pass

    def kill(self):
        pass


def test_decode_capture_via_fake_tshark(scenario, synth_files):
    out = json.dumps(tshark_like_json(scenario.packets, limit=25)).encode()
    seen = []

    def popen(args):
        seen.append(args)
        return FakeProc(out)

    recs = list(decode_capture(synth_files["btsnoop_h4"], decoder="tshark", tshark="tshark", popen=popen))
    assert len(recs) == 25
    assert seen[0][:3] == ["tshark", "-r", synth_files["btsnoop_h4"]] and "-x" in seen[0]


def test_tshark_failure_raises(synth_files):
    import pytest

    with pytest.raises(RuntimeError, match="exited with 2"):
        list(decode_capture(synth_files["btsnoop_h4"], "tshark", "tshark", popen=lambda a: FakeProc(b"", 2, b"boom")))


def test_auto_falls_back_when_tshark_cannot_read(synth_files):
    """Ubuntu's AppArmor profile makes TShark refuse files in home folders; auto mode must still work."""
    err = b'tshark: You don\'t have permission to read the file "x".'
    warnings: list[str] = []
    recs = list(decode_capture(synth_files["btsnoop_h4"], "auto", "tshark", popen=lambda a: FakeProc(b"", 2, err), warnings=warnings))
    assert len(recs) == 427 and not recs[0].source.startswith("tshark:")
    assert any("built-in decoder" in w and "AppArmor" in w for w in warnings)
