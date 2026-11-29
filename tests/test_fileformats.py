from __future__ import annotations

import io
import struct
from pathlib import Path

import pytest

from bt_analyzer.capture.fileformats import (
    BtsnoopReader,
    FormatError,
    HciType,
    PacketLoggerReader,
    detect_format,
    iter_frames,
    read_frames,
)
from bt_analyzer.models import Direction
from bt_analyzer.synthetic import write_pklg

KINDS = ["btsnoop_h4", "btsnoop_monitor", "pklg", "pcap", "pcapng"]


@pytest.mark.parametrize("kind", KINDS)
def test_all_containers_yield_same_hci_packets(synth_files, scenario, kind):
    frames, warnings, _ = read_frames(synth_files[kind])
    hci = [f for f in frames if f.packet_type is not None]
    assert warnings == []
    assert len(hci) == len(scenario.packets)
    for f, (ts, d, pkt) in zip(hci, scenario.packets, strict=True):
        assert f.direction is d
        assert f.packet_type == HciType(pkt[0])
        assert f.hci_bytes == pkt[1:]  # HCI bytes preserved exactly
        # pcapng fixture uses if_tsresol=9 (ns); the other containers store µs
        assert f.timestamp_ns == (ts if kind == "pcapng" else ts // 1000 * 1000)


def test_detect_format(synth_files):
    expected = {"btsnoop_h4": "btsnoop", "btsnoop_monitor": "btsnoop", "pklg": "pklg", "pcap": "pcap", "pcapng": "pcapng"}
    for kind, fmt in expected.items():
        with open(synth_files[kind], "rb") as fh:
            assert detect_format(fh.read(4096)) == fmt
    with pytest.raises(FormatError):
        detect_format(b"\x00" * 64)


def test_pcapng_nanosecond_resolution(synth_files, scenario):
    frames, _, _ = read_frames(synth_files["pcapng"])
    assert frames[0].timestamp_ns == scenario.packets[0][0]  # if_tsresol=9 keeps ns
    assert frames[0].interface == "synthetic-hci0"


def test_big_endian_pklg(tmp_path, scenario):
    p = tmp_path / "be.pklg"
    write_pklg(p, scenario.packets[:10], endian=">")
    frames, _, fmt = read_frames(p)
    assert fmt == "pklg"
    hci = [f for f in frames if f.packet_type is not None]
    assert [f.hci_bytes for f in hci] == [pkt[1:] for _, _, pkt in scenario.packets[:10]]


def test_monitor_metadata(synth_files):
    frames, _, _ = read_frames(synth_files["btsnoop_monitor"])
    assert frames[0].meta_kind == "MONITOR_SYSTEM_NOTE"
    assert frames[0].direction is Direction.UNKNOWN
    assert frames[1].interface == "hci0"


def test_truncated_file_reports_warning(synth_files):
    data = Path(synth_files["btsnoop_h4"]).read_bytes()
    warnings: list[str] = []
    frames = list(iter_frames(io.BytesIO(data[:-5]), warnings=warnings))
    assert len(frames) > 0
    assert any("truncated" in w for w in warnings)


def test_incremental_feed_byte_by_byte(synth_files):
    data = Path(synth_files["btsnoop_h4"]).read_bytes()[:2000]
    whole = BtsnoopReader().feed(data)
    r = BtsnoopReader()
    pieces = []
    for i in range(0, len(data), 7):
        pieces += r.feed(data[i : i + 7])
    assert [f.data for f in pieces] == [f.data for f in whole]


def test_btsnoop_h1_flags_and_drops():
    hdr = b"btsnoop\x00" + struct.pack(">II", 1, 1001)
    evt = bytes([0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00])
    rec = struct.pack(">IIIIq", len(evt), len(evt), 0x3, 7, 0x00DCDDB30F2F8000) + evt
    frames = BtsnoopReader().feed(hdr + rec)
    assert frames[0].packet_type is HciType.EVENT
    assert frames[0].direction is Direction.RX
    assert frames[0].drops == 7
    assert frames[0].timestamp_ns == 0


def test_pklg_garbage_rejected():
    with pytest.raises(FormatError):
        PacketLoggerReader().feed(b"\xff" * 32)
