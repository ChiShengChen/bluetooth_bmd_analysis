"""Built-in decoder vs TShark comparison.

The unit tests need no TShark. ``test_real_tshark_agrees`` runs only when a real ``tshark``
is found, and decodes the SYNTHETIC fixtures with both decoders.
"""

from __future__ import annotations

import copy
import struct

import pytest

from bt_analyzer.capture.fileformats import HciType, RawFrame
from bt_analyzer.capture.tshark import find_tshark
from bt_analyzer.cli import compare_records
from bt_analyzer.models import Direction
from bt_analyzer.protocol.hci import HciDecoder
from bt_analyzer.protocol.normalize import decode_capture, tshark_packet_to_record
from bt_analyzer.synthetic import hci_evt


def _builtin(path):
    return list(decode_capture(path, decoder="builtin"))


def test_identical_records_agree(synth_files):
    recs = _builtin(synth_files["btsnoop_h4"])
    problems, notes = compare_records(recs, copy.deepcopy(recs))
    assert problems == [] and notes == []


def test_stripped_pseudo_header_is_a_note_not_a_difference(synth_files):
    b = _builtin(synth_files["pcap"])  # LINKTYPE 201: 4-byte direction header + H4
    t = copy.deepcopy(b)
    for r in t:
        r.raw_bytes = r.raw_bytes[4:]  # what TShark's frame bytes contain
    problems, notes = compare_records(b, t)
    assert problems == []
    assert notes and str(len(b)) in notes[0]


def test_real_differences_are_reported(synth_files):
    b = _builtin(synth_files["btsnoop_h4"])
    t = copy.deepcopy(b)
    t[20].raw_bytes = t[20].raw_bytes[:-1] + bytes([t[20].raw_bytes[-1] ^ 0xFF])
    t[21].raw_bytes = t[21].raw_bytes[-3:]  # suffix that no longer covers the HCI packet
    t[22].direction = Direction.TX if t[22].direction is Direction.RX else Direction.RX
    t[23].capture_timestamp_ns += 1
    t[24].protocol = "BTCOMMON"
    t[25].connection_handle = 0x0123
    problems, _ = compare_records(b, t[:-1])
    text = "\n".join(problems)
    assert "packet count" in text
    for rid, what in [(21, "HCI bytes"), (22, "HCI bytes"), (23, "direction"), (24, "timestamp"),
                      (25, "protocol"), (26, "connection handle")]:
        assert f"#{rid} {what}" in text, (rid, what, text)


def test_number_of_completed_packets_handle():
    one = hci_evt(0x13, struct.pack("<BHH", 1, 0x0040, 1))
    two = hci_evt(0x13, struct.pack("<BHHHH", 2, 0x0040, 1, 0x0041, 1))
    dec = HciDecoder("t")
    r1 = dec.decode(RawFrame(1, 0, Direction.RX, HciType.EVENT, one, 1), 1)
    r2 = dec.decode(RawFrame(2, 0, Direction.RX, HciType.EVENT, two, 1), 2)
    assert r1.connection_handle == 0x0040
    assert r2.connection_handle is None  # several handles: no single connection


def _layers(protocols: str, **fields):
    return {"_source": {"layers": {"frame": {"frame.protocols": protocols}, "x": fields}}}


def test_normalizer_skips_helper_dissector_and_reads_command_handle():
    adv = tshark_packet_to_record(_layers("bluetooth:hci_h4:bthci_evt:btcommon"), 1, "t")
    assert adv.protocol == "HCI_EVT"
    disc = tshark_packet_to_record(_layers("bluetooth:hci_h4:bthci_cmd", **{"bthci_cmd.connection_handle": "0x0040"}), 2, "t")
    assert disc.connection_handle == 0x0040
    nocp = tshark_packet_to_record(
        _layers("bluetooth:hci_h4:bthci_evt", **{"bthci_evt.num_handles": "2", "bthci_evt.connection_handle": "0x0040"}), 3, "t"
    )
    assert nocp.connection_handle is None


TSHARK = find_tshark(None)


@pytest.mark.skipif(TSHARK is None, reason="real TShark not installed")
@pytest.mark.parametrize("kind", ["btsnoop_h4", "btsnoop_monitor", "pklg", "pcap", "pcapng"])
def test_real_tshark_agrees(synth_files, kind):
    path = synth_files[kind]
    b = _builtin(path)
    t = list(decode_capture(path, decoder="tshark", tshark=TSHARK))
    problems, _ = compare_records(b, t)
    assert problems == [], problems[:10]


def test_normalizer_summary_uses_readable_names():
    att = tshark_packet_to_record(_layers("bluetooth:hci_h4:bthci_acl:btl2cap:btatt", **{"btatt.opcode": "0x1b", "btatt.handle": "0x0012"}), 1, "t")
    assert att.summary == "ATT Handle Value Notification handle 0x0012"
    adv = tshark_packet_to_record(_layers("bluetooth:hci_h4:bthci_evt", **{"bthci_evt.code": "0x3e", "bthci_evt.le_meta_subevent": "0x02"}), 2, "t")
    assert adv.summary == "Event: LE Advertising Report"
    cmd = tshark_packet_to_record(_layers("bluetooth:hci_h4:bthci_cmd", **{"bthci_cmd.opcode": "0x0c03"}), 3, "t")
    assert cmd.summary == "Command: Reset"
